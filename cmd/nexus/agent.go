package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/agent"
	"github.com/medivhc/nexus-go/internal/control"
	"github.com/medivhc/nexus-go/internal/identity"
)

func init() { Register("agent", cmdAgent) }

const agentUsage = `usage: nexus agent <subcommand> ...

Agent runtime (M9, G06): long tasks with a tool sandbox, budgets,
cancellable execution, and replayable artifacts. The daemon runs the
task; this CLI only talks to the daemon's AgentService (like every
other nexus command, it never runs the task itself).

Subcommands:
  submit   submit a task and print its id
  events   stream a task's events (replay, then live) until it ends
  cancel   stop a running task (its processes are killed as a group)
  list     list tasks (newest first)
  replay   print a finished task's record, events, and transcript
  ask      ask the owner a structured question and wait for the answer
  answer   answer a pending question (by id; --device <name> answers
           a question asked on another device, over the control plane)
  questions
           list pending questions (own + notices from other devices)
  watch    stream questions as they arrive — push, no polling
           (replays pending first, then each ask/notice/answer live)
  mcp      run the MCP compatibility server on stdio (R76)

A task is a goal: one step per line. A line is either a shell
command (run as sh -c <line> on this daemon) or a tool call:

  tool:<name> <json-args>

Blank lines and lines starting with # are skipped. Steps run in
order and stop at the first failure. A task may only call tools it
declares (--tools): a step naming an undeclared tool is rejected
before anything runs, and the rejection is in the task's event log.

EXAMPLES — an agent that reads only this help can do the job (R21).
One argument is one step: quote the whole step, or the words become
separate steps (sh, then -c, then the command — which fails). Run a
command on this daemon and watch it finish:

  nexus agent submit --tools terminal_exec -- "sh -c 'uname -a'"
  nexus agent events task-<id>          # prints progress, exits 0 when done

Run a long command and stop it mid-way (no stray process survives;
check with ps on the daemon's machine):

  nexus agent submit --tools terminal_exec --timeout 10m -- "sh -c 'sleep 600'"
  nexus agent cancel task-<id>

A task with two steps (a command, then a file read):

  nexus agent submit --tools terminal_exec,file_read --goal-file plan.txt

where plan.txt holds:

  sh -c 'make test > /tmp/test.log 2>&1'
  tool:file_read {"path": "/tmp/test.log"}

Ask the owner something (blocks until answered, or --timeout):

  nexus agent ask --kind single --options yes,no "Ship it?"
  nexus agent questions                # what is still waiting
  nexus agent answer q-<id> yes        # from another terminal

A waiting ask does not survive a daemon restart: it exits with
"unavailable: unexpected EOF" and must be re-run (as a new
question). The original question stays pending and can still be
answered with nexus agent answer <qid>; the answer is stored, but
the exited waiter never sees it.

Flags for submit:
  --tools <a,b>     declared tools, comma-separated
                    (default: terminal_exec)
  --timeout <dur>   whole-task budget (Go duration, e.g. 5m; a bare
                    number means seconds; default 30m, max 24h)
  --max-steps <n>   step budget (default 10, max 1000)
  --max-cost-cents <n>
                    cost budget in cents (default 0 = no limit; no V1
                    tool reports a cost, so it trips only when a
                    metered tool lands — see nexus agent replay,
                    which prints the cost actually incurred)
  --goal-file <f>   read the goal from a file instead of the arguments
  --follow          stream events after submitting (like events)

Remote execution: a task runs on the daemon that receives it. To run
a step on another device, name the device in the step itself:

  tool:terminal_exec {"device": "nu-sh-1217", "argv": ["uname", "-a"]}

For a single command on another device, nexus run is the shorter
path: nexus run nu-sh-1217 uname -a. The same --help rule (R21)
applies there: nexus run --help shows the whole call form.
`

func cmdAgent(args []string) error {
	if hasHelp(args) {
		fmt.Print(agentUsage)
		return nil
	}
	if len(args) == 0 {
		fmt.Print(agentUsage)
		return nil
	}
	switch args[0] {
	case "submit":
		return cmdAgentSubmit(args[1:])
	case "events":
		return cmdAgentEvents(args[1:])
	case "cancel":
		return cmdAgentCancel(args[1:])
	case "list":
		return cmdAgentList(args[1:])
	case "replay":
		return cmdAgentReplay(args[1:])
	case "ask":
		return cmdAgentAsk(args[1:])
	case "answer":
		return cmdAgentAnswer(args[1:])
	case "questions":
		return cmdAgentQuestions(args[1:])
	case "watch":
		return cmdAgentWatch(args[1:])
	case "mcp":
		return cmdAgentMCP(args[1:])
	case "--help", "-h", "help":
		fmt.Print(agentUsage)
		return nil
	default:
		return fmt.Errorf("unknown agent subcommand %q (see `nexus agent --help`)", args[0])
	}
}

// agentDir returns the daemon's agent state directory
// (<nexus-home>/agent). The CLI reads task/question files from here
// directly (list/replay/answer/questions) — the daemon and the CLI
// share the machine, the same way the CLI reads daemon.json.
func agentDir() (string, error) {
	dir, err := identity.DefaultDir()
	if err != nil {
		return "", err
	}
	return dir + "/agent", nil
}

func cmdAgentSubmit(args []string) error {
	if hasHelp(args) {
		fmt.Print(agentUsage)
		return nil
	}
	tools := "terminal_exec"
	timeout := 30 * time.Minute
	maxSteps := 0
	maxCostCents := int64(0)
	goalFile := ""
	follow := false
	var goalArgs []string
	i := 0
	for i < len(args) {
		a := args[i]
		switch {
		case a == "--":
			goalArgs = append(goalArgs, args[i+1:]...)
			i = len(args)
		case a == "--follow":
			follow = true
			i++
		case a == "--tools" || strings.HasPrefix(a, "--tools="):
			v, n, err := flagValue(args, i, "tools")
			if err != nil {
				return err
			}
			tools, i = v, n
		case a == "--timeout" || strings.HasPrefix(a, "--timeout="):
			v, n, err := flagValue(args, i, "timeout")
			if err != nil {
				return err
			}
			d, err := parseTimeout(v)
			if err != nil {
				return fmt.Errorf("--timeout %q: %w", v, err)
			}
			timeout, i = d, n
		case a == "--max-steps" || strings.HasPrefix(a, "--max-steps="):
			v, n, err := flagValue(args, i, "max-steps")
			if err != nil {
				return err
			}
			var n2 int
			if _, err := fmt.Sscanf(v, "%d", &n2); err != nil || n2 < 0 {
				return fmt.Errorf("--max-steps %q: needs a non-negative number", v)
			}
			maxSteps, i = n2, n
		case a == "--max-cost-cents" || strings.HasPrefix(a, "--max-cost-cents="):
			v, n, err := flagValue(args, i, "max-cost-cents")
			if err != nil {
				return err
			}
			var n2 int64
			if _, err := fmt.Sscanf(v, "%d", &n2); err != nil || n2 < 0 {
				return fmt.Errorf("--max-cost-cents %q: needs a non-negative number of cents", v)
			}
			maxCostCents, i = n2, n
		case a == "--goal-file" || strings.HasPrefix(a, "--goal-file="):
			v, n, err := flagValue(args, i, "goal-file")
			if err != nil {
				return err
			}
			goalFile, i = v, n
		case strings.HasPrefix(a, "--"):
			return fmt.Errorf("unknown flag %q (see `nexus agent --help`)", a)
		default:
			goalArgs = append(goalArgs, a)
			i++
		}
	}
	var goal string
	if goalFile != "" {
		raw, err := os.ReadFile(goalFile)
		if err != nil {
			return fmt.Errorf("read goal file: %w", err)
		}
		goal = string(raw)
	} else if len(goalArgs) > 0 {
		// One argument per step: `submit -- sh -c 'a' 'b'` would be
		// two steps only if passed as two args; a single arg holds
		// its newlines as written. Join with newlines so both
		// shapes work.
		goal = strings.Join(goalArgs, "\n")
	} else {
		return fmt.Errorf("usage: nexus agent submit [--tools a,b] [--timeout 5m] [--max-steps N] [--goal-file f] [--follow] -- <goal...>")
	}
	var toolList []string
	for _, t := range strings.Split(tools, ",") {
		t = strings.TrimSpace(t)
		if t != "" {
			toolList = append(toolList, t)
		}
	}
	if len(toolList) == 0 {
		return fmt.Errorf("--tools must name at least one tool")
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	resp, err := c.Agent.SubmitTask(context.Background(), connect.NewRequest(&nexusv1.SubmitTaskRequest{
		Task: &nexusv1.Task{
			Goal:         goal,
			Tools:        toolList,
			MaxSteps:     int32(maxSteps),
			TimeoutMs:    timeout.Milliseconds(),
			MaxCostCents: maxCostCents,
		},
	}))
	if err != nil {
		return err
	}
	fmt.Printf("task %s\n", resp.Msg.TaskId)
	if follow {
		return streamTaskEvents(c.Agent, resp.Msg.TaskId)
	}
	return nil
}

// streamTaskEvents streams a task's events to stdout until the
// terminal one and returns nil for done, an error otherwise. A
// stream that ends without a terminal event is re-opened (the
// runtime closes a slow subscriber's channel rather than blocking
// the task; the stored log has the terminal event by then).
func streamTaskEvents(client agentServiceClient, id string) error {
	for attempt := 0; attempt < 3; attempt++ {
		ctx, cancel := context.WithCancel(context.Background())
		stream, err := client.TaskEvents(ctx, connect.NewRequest(&nexusv1.TaskEventsRequest{TaskId: id}))
		if err != nil {
			cancel()
			return err
		}
		var terminal *nexusv1.TaskEvent
		for stream.Receive() {
			e := stream.Msg().Event
			fmt.Printf("[%s] %s\n", e.Type, e.Detail)
			if e.Type == "done" || e.Type == "failed" || e.Type == "cancelled" {
				terminal = e
				break
			}
		}
		serr := stream.Err()
		cancel()
		if terminal != nil {
			if terminal.Type == "done" {
				return nil
			}
			return fmt.Errorf("task %s %s: %s", id, terminal.Type, terminal.Detail)
		}
		if serr != nil {
			return serr
		}
		// Stream ended without a terminal event: the task may have
		// finished between the replay and the live handoff. Re-open
		// once more; the stored log now holds the ending.
	}
	return fmt.Errorf("task %s: events ended without a terminal event (see `nexus agent replay %s`)", id, id)
}

func cmdAgentEvents(args []string) error {
	if hasHelp(args) {
		fmt.Print(agentUsage)
		return nil
	}
	if len(args) != 1 {
		return fmt.Errorf("usage: nexus agent events <task-id>")
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	return streamTaskEvents(c.Agent, args[0])
}

func cmdAgentCancel(args []string) error {
	if hasHelp(args) {
		fmt.Print(agentUsage)
		return nil
	}
	if len(args) != 1 {
		return fmt.Errorf("usage: nexus agent cancel <task-id>")
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	if _, err := c.Agent.CancelTask(context.Background(), connect.NewRequest(&nexusv1.CancelTaskRequest{TaskId: args[0]})); err != nil {
		return err
	}
	fmt.Printf("cancelled %s\n", args[0])
	return nil
}

func cmdAgentList(args []string) error {
	if hasHelp(args) {
		fmt.Print(agentUsage)
		return nil
	}
	if len(args) != 0 {
		return fmt.Errorf("usage: nexus agent list")
	}
	dir, err := agentDir()
	if err != nil {
		return err
	}
	recs, err := agent.ListTasks(dir)
	if err != nil {
		return err
	}
	if len(recs) == 0 {
		fmt.Println("no tasks")
		return nil
	}
	for _, r := range recs {
		line := fmt.Sprintf("%s  %s  %s  %s", r.ID, r.Status, r.CreatedAt.Format(time.RFC3339), firstLine(r.Goal))
		if r.Error != "" {
			line += "  (" + firstLine(r.Error) + ")"
		}
		fmt.Println(line)
	}
	return nil
}

func firstLine(s string) string {
	if i := strings.Index(s, "\n"); i >= 0 {
		return s[:i]
	}
	return s
}

func cmdAgentReplay(args []string) error {
	if hasHelp(args) {
		fmt.Print(agentUsage)
		return nil
	}
	if len(args) != 1 {
		return fmt.Errorf("usage: nexus agent replay <task-id>")
	}
	dir, err := agentDir()
	if err != nil {
		return err
	}
	sum, err := agent.LoadTask(dir, agent.TaskID(args[0]))
	if err != nil {
		return err
	}
	rec := sum.Record
	fmt.Printf("task %s  status %s\n", rec.ID, rec.Status)
	fmt.Printf("goal:\n%s\n", rec.Goal)
	fmt.Printf("tools: %s  max_steps %d  timeout %dms  max_cost_cents %d  cost_cents %d\n", strings.Join(toolStrings(rec.Tools), ","), rec.MaxSteps, rec.TimeoutMs, rec.MaxCostCents, rec.CostCents)
	fmt.Printf("created %s", rec.CreatedAt.Format(time.RFC3339))
	if !rec.FinishedAt.IsZero() {
		fmt.Printf("  finished %s", rec.FinishedAt.Format(time.RFC3339))
	}
	fmt.Println()
	if rec.Error != "" {
		fmt.Printf("error: %s\n", rec.Error)
	}
	fmt.Println("events:")
	for _, e := range sum.Events {
		fmt.Printf("  [%d %s] %s\n", e.Seq, e.Type, e.Detail)
	}
	fmt.Println("transcript:")
	fmt.Print(sum.Transcript)
	return nil
}

func toolStrings(tools []agent.ToolRef) []string {
	out := make([]string, 0, len(tools))
	for _, t := range tools {
		out = append(out, string(t))
	}
	return out
}

func cmdAgentAsk(args []string) error {
	if hasHelp(args) {
		fmt.Print(agentUsage)
		return nil
	}
	kind := ""
	var options []string
	timeout := time.Duration(0)
	var question []string
	i := 0
	for i < len(args) {
		a := args[i]
		switch {
		case a == "--":
			question = append(question, args[i+1:]...)
			i = len(args)
		case a == "--kind" || strings.HasPrefix(a, "--kind="):
			v, n, err := flagValue(args, i, "kind")
			if err != nil {
				return err
			}
			kind, i = v, n
		case a == "--options" || strings.HasPrefix(a, "--options="):
			v, n, err := flagValue(args, i, "options")
			if err != nil {
				return err
			}
			for _, o := range strings.Split(v, ",") {
				o = strings.TrimSpace(o)
				if o != "" {
					options = append(options, o)
				}
			}
			i = n
		case a == "--timeout" || strings.HasPrefix(a, "--timeout="):
			v, n, err := flagValue(args, i, "timeout")
			if err != nil {
				return err
			}
			d, err := parseTimeout(v)
			if err != nil {
				return fmt.Errorf("--timeout %q: %w", v, err)
			}
			timeout, i = d, n
		case strings.HasPrefix(a, "--"):
			return fmt.Errorf("unknown flag %q (see `nexus agent --help`)", a)
		default:
			question = append(question, a)
			i++
		}
	}
	if kind == "" {
		return fmt.Errorf("usage: nexus agent ask --kind confirm|single|multi|text [--options a,b] [--timeout 5m] <question>")
	}
	if len(question) == 0 {
		return fmt.Errorf("nexus agent ask needs a question")
	}
	if err := agent.ValidateQuestion(kind, options); err != nil {
		return err
	}
	ctx := context.Background()
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	resp, err := c.Agent.AskHuman(ctx, connect.NewRequest(&nexusv1.AskHumanRequest{
		Question: strings.Join(question, " "),
		Kind:     kind,
		Options:  options,
	}))
	if err != nil {
		return err
	}
	fmt.Println(resp.Msg.Answer)
	return nil
}

func cmdAgentAnswer(args []string) error {
	if hasHelp(args) {
		fmt.Print(agentUsage)
		return nil
	}
	// --device <name> answers a question asked on another device
	// (I5 C1, m8 push): the local daemon forwards the answer over
	// the control plane to the origin, where the waiter listens.
	device := ""
	var pos []string
	i := 0
	for i < len(args) {
		a := args[i]
		switch {
		case a == "--device" || strings.HasPrefix(a, "--device="):
			v, n, err := flagValue(args, i, "device")
			if err != nil {
				return err
			}
			device, i = v, n
		case strings.HasPrefix(a, "--"):
			return fmt.Errorf("unknown flag %q (see `nexus agent --help`)", a)
		default:
			pos = append(pos, a)
			i++
		}
	}
	if len(pos) < 2 {
		return fmt.Errorf("usage: nexus agent answer [--device <name>] <question-id> <answer...>")
	}
	answer := strings.Join(pos[1:], " ")
	// Answer over the RPC first (I5 A3, proto proposal P2): the
	// daemon validates with the same rules as the file path and
	// wakes the waiter at once, instead of waiting for the 1s
	// Watch poll. An RPC error is the daemon's verdict (unknown
	// question, invalid answer, already answered) — report it,
	// do not fall back to the file and disagree with the store.
	// Only a dial failure (no daemon to talk to) falls back to
	// writing the answer file, which the daemon picks up on
	// restart via QuestionStore.Watch. A remote answer has no
	// file fallback: the origin daemon is the only place the
	// question exists.
	c, err := control.DialLocal()
	if err == nil {
		resp, err := c.Agent.AnswerQuestion(context.Background(), connect.NewRequest(&nexusv1.AnswerQuestionRequest{
			QuestionId: pos[0],
			Answer:     answer,
			Device:     device,
		}))
		if err != nil {
			return err
		}
		fmt.Printf("answered %s: %s\n", pos[0], resp.Msg.NormalizedAnswer)
		return nil
	}
	if device != "" {
		return fmt.Errorf("cannot answer a question on %q: the local daemon is unreachable (%v) and a remote answer has no file fallback", device, err)
	}
	dir, err := agentDir()
	if err != nil {
		return err
	}
	norm, err := agent.AnswerFile(dir+"/questions", pos[0], answer)
	if err != nil {
		return err
	}
	fmt.Printf("answered %s: %s (daemon unreachable; wrote the answer file, it will be picked up on restart)\n", pos[0], norm)
	return nil
}

// cmdAgentWatch subscribes to the daemon's question stream (I5 C1,
// m8 push) and prints each question as it arrives — the push the
// console and the CLI share, not a poll. Pending questions replay
// first; the command runs until interrupted.
func cmdAgentWatch(args []string) error {
	if hasHelp(args) {
		fmt.Print(agentUsage)
		return nil
	}
	if len(args) != 0 {
		return fmt.Errorf("usage: nexus agent watch")
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	stream, err := c.Agent.WatchQuestions(context.Background(), connect.NewRequest(&nexusv1.WatchQuestionsRequest{}))
	if err != nil {
		return err
	}
	for stream.Receive() {
		msg := stream.Msg()
		q := msg.GetQuestion()
		if q == nil {
			continue
		}
		opts := ""
		if len(q.GetOptions()) > 0 {
			opts = " [" + strings.Join(q.GetOptions(), ", ") + "]"
		}
		from := ""
		if q.GetRemote() {
			from = " (from " + q.GetOriginDevice() + ")"
		}
		switch msg.GetEvent() {
		case "answered":
			fmt.Printf("[answered] %s%s -> %s\n", q.GetId(), from, q.GetAnswer())
		default:
			fmt.Printf("[%s] %s [%s]%s %s%s\n", msg.GetEvent(), q.GetId(), q.GetKind(), opts, q.GetQuestion(), from)
		}
	}
	return stream.Err()
}

func cmdAgentQuestions(args []string) error {
	if hasHelp(args) {
		fmt.Print(agentUsage)
		return nil
	}
	if len(args) != 0 {
		return fmt.Errorf("usage: nexus agent questions")
	}
	// List over the daemon RPC, not the files: the RPC returns
	// ListAll (owned questions plus remote notices), while the
	// files hold only owned ones — the old file read never showed
	// a notice from another device, though the help promised
	// "own + notices" (M2). If the daemon cannot be dialed at
	// all, fall back to the files (own questions only): the
	// command stays usable with the daemon down, when there are
	// no live notices to show anyway.
	if c, err := control.DialLocal(); err == nil {
		list, err := c.Agent.ListQuestions(context.Background(), connect.NewRequest(&nexusv1.ListQuestionsRequest{}))
		if err != nil {
			return err
		}
		if len(list.Msg.Questions) == 0 {
			fmt.Println("no questions")
			return nil
		}
		for _, q := range list.Msg.Questions {
			opts := ""
			if len(q.GetOptions()) > 0 {
				opts = " [" + strings.Join(q.GetOptions(), ", ") + "]"
			}
			fmt.Printf("%s  %s  [%s]%s  %s", q.GetId(), q.GetStatus(), q.GetKind(), opts, q.GetQuestion())
			if q.GetRemote() {
				fmt.Printf("  (from %s)", q.GetOriginDevice())
			}
			if q.GetStatus() == "answered" {
				fmt.Printf("  -> %s", q.GetAnswer())
			}
			fmt.Println()
		}
		return nil
	}
	dir, err := agentDir()
	if err != nil {
		return err
	}
	qs, err := agent.ListQuestions(dir + "/questions")
	if err != nil {
		return err
	}
	if len(qs) == 0 {
		fmt.Println("no questions")
		return nil
	}
	for _, q := range qs {
		opts := ""
		if len(q.Options) > 0 {
			opts = " [" + strings.Join(q.Options, ", ") + "]"
		}
		fmt.Printf("%s  %s  [%s]%s  %s", q.ID, q.Status, q.Kind, opts, q.Question)
		if q.Status == "answered" {
			fmt.Printf("  -> %s", q.Answer)
		}
		fmt.Println()
	}
	return nil
}
