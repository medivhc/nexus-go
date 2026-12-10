// Package agent implements M9, the Agent runtime (DESIGN §5 M9,
// SCOPE G06/R76/R139): long tasks with a tool sandbox, budgets,
// cancellable execution, replayable artifacts, an MCP compatibility
// layer on top, and ask_human.
//
// # What a task is
//
// A task is a goal plus a declared tool set plus a budget:
//
//	Task{Goal, Tools, Budget}
//
// The goal is a small plan in a documented dialect: one step per
// line. A line is either a shell command (run through the
// terminal_exec tool, as `sh -c <line>`) or a tool call:
//
//	tool:<name> <json-args>
//
// Blank lines and lines starting with `#` are skipped and do not
// count as steps. Steps run in order and stop at the first failure
// (a non-zero shell exit, or a tool error). Examples:
//
//	echo hello; sleep 5; echo done          (three shell steps)
//	tool:file_read {"path": "notes.txt"}
//	tool:terminal_exec {"device": "nu-sh-1217", "argv": ["make", "test"]}
//	tool:ask_human {"kind": "single", "question": "Ship it?", "options": ["yes", "no"]}
//
// The plan lives with the driving agent (the MCP client, or the human
// at the CLI): the runtime is the executor, not the planner. There is
// no LLM inside the daemon in V1 — a multi-step plan is authored by
// the caller (one task, or sequential tasks chained on the previous
// task's output). What the runtime owns is the lifecycle: sandbox,
// budget, progress, cancel, and replay. That is the honest scope of
// "Agent 基础运行".
//
// # Tool sandbox
//
// A task may only call tools it declares. The check runs twice:
// Submit rejects a task whose plan names a tool it does not declare
// (fail-fast, InvalidArgument), and the runner re-checks every step
// before running it — a denied call is recorded as a tool_denied
// event and fails the task. Tool names must be registered; an
// unknown tool name is rejected at Submit. The sandbox is about
// which tools, not which paths: file_read reads any file the daemon
// can read, terminal_exec runs any argv — the trust model (SCOPE §2)
// has no roles inside the network, and the daemon runs as the user.
// Path scoping per task is future work, not a V1 claim.
//
// # Budget
//
// Budget{MaxSteps, Timeout, MaxCostCents}. MaxSteps caps the plan
// length (Submit counts the lines and rejects an over-long plan);
// Timeout bounds the whole task (the step's process group is killed
// on expiry, like a terminal Exec timeout); MaxCostCents bounds the
// metered cost in cents (meter.go): after every step the runner adds
// the step's reported cost to the task's meter, and a total over the
// limit ends the task as budget_exceeded. Zero means no cost limit.
// No V1 tool reports a cost, so V1 tasks meter zero and a cost
// budget can never trip — the framework is real and enforced, the
// zero is honest ("nothing reported a cost", never an estimate), and
// the budget starts tripping the day a metered tool lands. The cost
// actually incurred is recorded in task.json as cost_cents, and
// `nexus agent replay` prints it next to the budget.
//
// # Cancel
//
// Cancel cancels the task's context and waits (up to 10s) for the
// runner to finish. A running shell step is killed as a process
// group (the terminal executor's watchdog), so cancel returns
// promptly and the remote process group is dead within the 30s
// grace at the latest — that is the acceptance test, run against
// the live process table, not a unit-test assertion. Cancel on a
// finished task is an error.
//
// # Artifacts and replay
//
// Every task persists under <dir>/tasks/<id>/:
//
//	task.json      goal, tools, budget, status, timestamps
//	events.jsonl   every event, one JSON object per line, Seq-ordered
//	transcript.txt step outputs, in order, with step headers
//
// The event log is the replay source: TaskEvents replays the stored
// events first, then streams live ones; `nexus agent replay` reads
// the files directly, so a finished task replays even when the
// daemon is down. Nothing about a task lives only in memory.
// Ordering invariant: an event is appended to the stored log before
// it is delivered to live subscribers, so a reader that learns
// "done" from the stream and immediately replays already finds it
// in the log — the reverse order lost the terminal event to a fast
// replay under -race. finish() likewise writes the task record
// before emitting the terminal event.
//
// # ask_human (R139)
//
// AskHuman is a structured question to the owner: kind confirm |
// single | multi | text, with options for single/multi. The answer
// is data only — the runtime never interprets it beyond validation
// (confirm must be yes/no, single must be one option, multi a
// comma-separated subset, text anything). A question is a file in
// <dir>/questions/<qid>.json (pending, then answered): the AskHuman
// RPC blocks on it, and the AnswerQuestion RPC answers it —
// `nexus agent answer` calls that RPC, with the file write as its
// fallback when the daemon is down (the daemon's watcher notices
// the file on restart). The wake-up is a push, not a poll: when a
// question is asked, the asking daemon dials every roster member
// and delivers it over the control plane (NotifyQuestion — the
// manager dial-out pattern, the same shape as the vault push), and
// each member's QuestionStore records it as a remote notice and
// fans it out to its own WatchQuestions subscribers (console and
// `nexus agent watch` get the prompt at once, without polling).
// A member that is offline learns nothing new; its periodic
// ListQuestions (or a re-ask) is the backstop. The daemon log line
// ("ASK_HUMAN <qid> ...") and `nexus agent questions` remain as
// the local, always-available view. Caveat: a WatchQuestions call
// blocks until the first event is sent (connect-go only flushes
// the stream head on the first Send), so a subscriber must do its
// setup before calling, not after the call returns.
//
// V1 limitation: a waiting ask does not survive a daemon restart —
// the waiter exits with "unavailable: unexpected EOF" and the ask
// must be re-run (the re-run asks again as a new question, with a
// new id). The original question stays pending in its file and can
// still be answered with `nexus agent answer <qid>`; the answer is
// stored, but the exited waiter never sees it. (Fix deferred: the
// client generating the question id, or a re-attach path — a
// protocol change, not a V1 fix.)
//
// # MCP compatibility layer (R76)
//
// MCP is a compatibility layer on top of AgentService, not a second
// service: `nexus agent mcp` speaks MCP (JSON-RPC 2.0 over stdio —
// initialize, tools/list, tools/call, ping) and every tools/call
// becomes a task submitted through AgentService, with exactly the
// called tool declared. No new port is opened. The exposed tools
// are the common subset: terminal_exec, file_read, service_query,
// ask_human.
//
// # Layering
//
// The package depends on internal/terminal (ExecStream) and
// internal/core (Service shape) through narrow interfaces —
// ExecRunner and ServiceLister — so tests drive it with fakes and
// the daemon wires the real Manager and routing Engine. It never
// imports transport, relay, or identity.
package agent
