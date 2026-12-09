package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/terminal"
)

// ToolRef names a tool (DESIGN M9: Task.Tools is []ToolRef).
type ToolRef string

// Tool names. The MCP layer exposes exactly this set (R76).
const (
	ToolTerminalExec = "terminal_exec"
	ToolFileRead     = "file_read"
	ToolServiceQuery = "service_query"
	ToolAskHuman     = "ask_human"
)

// Budget bounds a task (DESIGN M9). MaxSteps caps the plan length;
// Timeout bounds the whole task; MaxCostCents bounds the metered
// cost in cents (see meter.go). Zero means no cost limit — the same
// convention as a zero MaxSteps/Timeout meaning "default" — so a
// task that never sets a cost budget is never tripped by one.
type Budget struct {
	MaxSteps     int
	Timeout      time.Duration
	MaxCostCents int64
}

// Defaults and caps. The numbers are the same shape as the terminal
// package's: a bound the daemon can reason about, not a guess at the
// user's patience. MaxSteps 1000 keeps a pathological goal (a
// megabyte of one-liners) from becoming a pathological task.
const (
	DefaultMaxSteps = 10
	MaxMaxSteps     = 1000
	DefaultTimeout  = 30 * time.Minute
	MaxTimeout      = 24 * time.Hour
)

// Task is one submitted task (DESIGN M9: Task{Goal, Tools, Budget}).
type Task struct {
	Goal   string
	Tools  []ToolRef
	Budget Budget
}

// TaskID identifies a task: "task-" + 16 hex chars.
type TaskID string

// TaskEvent is one progress record. Type is one of the proto's five
// (started | progress | done | failed | cancelled) plus the runtime's
// own refinements (tool_call | tool_result | tool_denied | question
// | answer | budget_exceeded); the AgentService maps the refinements
// onto progress for the wire, while the stored log keeps the full
// type so replay is faithful.
type TaskEvent struct {
	Seq    int64     `json:"seq"`
	TaskID TaskID    `json:"task_id"`
	Type   string    `json:"type"`
	Detail string    `json:"detail"`
	At     time.Time `json:"at"`
}

// Event types.
const (
	EventStarted        = "started"
	EventProgress       = "progress"
	EventToolCall       = "tool_call"
	EventToolResult     = "tool_result"
	EventToolDenied     = "tool_denied"
	EventQuestion       = "question"
	EventAnswer         = "answer"
	EventDone           = "done"
	EventFailed         = "failed"
	EventCancelled      = "cancelled"
	EventBudgetExceeded = "budget_exceeded"
)

// IsTerminal reports whether the event type ends a task.
func (e TaskEvent) IsTerminal() bool {
	switch e.Type {
	case EventDone, EventFailed, EventCancelled, EventBudgetExceeded:
		return true
	}
	return false
}

// Runtime is the M9 interface (DESIGN §5 M9). Submit starts a task
// and returns its ID at once; Events replays the stored log then
// streams live events until the terminal one; Cancel stops a running
// task (and its processes) and waits for it to finish.
type Runtime interface {
	Submit(ctx context.Context, task Task) (TaskID, error)
	Events(id TaskID) (<-chan TaskEvent, error)
	Cancel(id TaskID) error
}

// ExecRunner runs one structured command with live output. It is the
// narrow interface the runtime needs from the terminal Manager —
// *terminal.Manager satisfies it — so tests can drive the runtime
// with a fake.
type ExecRunner interface {
	ExecStream(ctx context.Context, req terminal.ExecRequest, onChunk func(stream string, data []byte)) (terminal.ExecResult, error)
}

// ServiceLister lists published services for the service_query tool.
// *routing.Engine satisfies it.
type ServiceLister interface {
	ListServices() ([]core.Service, error)
}

// Step is one parsed goal line: a tool call with JSON args.
type Step struct {
	Tool ToolRef
	Args map[string]any
	// Shell is the raw shell line for a terminal_exec step written
	// as a plain command (not a tool: line). Empty for tool: lines.
	Shell string
	// Raw is the goal line, for the transcript header.
	Raw string
}

// parseSteps parses a goal into steps (see doc.go for the dialect).
// It reports the step count without running anything, so Submit can
// enforce the step budget fail-fast.
func parseSteps(goal string) ([]Step, error) {
	var steps []Step
	for _, line := range strings.Split(goal, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "tool:"); ok {
			name, argText, _ := strings.Cut(rest, " ")
			if name == "" {
				return nil, fmt.Errorf("agent: bad tool step %q: needs a tool name", line)
			}
			args := map[string]any{}
			if strings.TrimSpace(argText) != "" {
				if err := json.Unmarshal([]byte(argText), &args); err != nil {
					return nil, fmt.Errorf("agent: bad tool step %q: args are not a JSON object: %w", line, err)
				}
			}
			steps = append(steps, Step{Tool: ToolRef(name), Args: args, Raw: line})
			continue
		}
		// A goal line that already is `sh -c '<cmd>'` would otherwise
		// be wrapped again (obs 4: the log showed `sh -c sh -c
		// 'sleep 600'`). Collapse the redundant wrapper, but only
		// when the line tokenises to exactly ["sh", "-c", cmd]: the
		// inner command is then passed verbatim as the -c argument,
		// so the executed command is identical (one fewer sh).
		// Any other shape (extra words, unparseable quoting) keeps
		// the wrapper — still correct, just one extra fork. Shell
		// records the command actually executed; Raw keeps the
		// goal line as written.
		shell := line
		if words, err := splitShellWords(line); err == nil && len(words) == 3 && words[0] == "sh" && words[1] == "-c" {
			shell = words[2]
		}
		steps = append(steps, Step{
			Tool:  ToolTerminalExec,
			Args:  map[string]any{"argv": []any{"sh", "-c", shell}},
			Shell: shell,
			Raw:   line,
		})
	}
	if len(steps) == 0 {
		return nil, fmt.Errorf("agent: goal has no steps (empty, or only blank lines and # comments)")
	}
	return steps, nil
}

// splitShellWords splits s into words the way a POSIX shell would,
// for the narrow purpose of recognising a redundant `sh -c` wrapper
// in parseSteps: single quotes (literal), double quotes (a backslash
// keeps its meaning only before $, `, ", \ and newline), backslash
// escapes outside quotes, whitespace separation. Anything it cannot
// parse (an unterminated quote, a trailing backslash) is an error,
// and the caller must not collapse — the wrapper stays, which is
// always correct. It is deliberately not a general shell parser:
// no expansions, no operators, no comments.
func splitShellWords(s string) ([]string, error) {
	var words []string
	var cur strings.Builder
	inWord := false
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n':
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
			i++
		case c == '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return nil, fmt.Errorf("agent: unterminated single quote in %q", s)
			}
			cur.WriteString(s[i+1 : i+1+j])
			inWord = true
			i += 1 + j + 1
		case c == '"':
			i++
			closed := false
			for i < len(s) {
				if s[i] == '"' {
					closed = true
					i++
					break
				}
				if s[i] == '\\' && i+1 < len(s) && strings.IndexByte("$`\"\\\n", s[i+1]) >= 0 {
					if s[i+1] != '\n' {
						cur.WriteByte(s[i+1])
					}
					i += 2
					continue
				}
				cur.WriteByte(s[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("agent: unterminated double quote in %q", s)
			}
			inWord = true
		case c == '\\':
			if i+1 >= len(s) {
				return nil, fmt.Errorf("agent: trailing backslash in %q", s)
			}
			if s[i+1] == '\n' {
				i += 2
				continue
			}
			cur.WriteByte(s[i+1])
			inWord = true
			i += 2
		default:
			cur.WriteByte(c)
			inWord = true
			i++
		}
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words, nil
}

// normalizeBudget fills defaults and rejects absurd budgets.
func normalizeBudget(b Budget) (Budget, error) {
	if b.MaxSteps == 0 {
		b.MaxSteps = DefaultMaxSteps
	}
	if b.MaxSteps < 0 {
		return b, fmt.Errorf("agent: max_steps must be >= 0, got %d", b.MaxSteps)
	}
	if b.MaxSteps > MaxMaxSteps {
		return b, fmt.Errorf("agent: max_steps %d exceeds the %d cap", b.MaxSteps, MaxMaxSteps)
	}
	if b.Timeout == 0 {
		b.Timeout = DefaultTimeout
	}
	if b.Timeout < 0 {
		return b, fmt.Errorf("agent: timeout must be >= 0, got %v", b.Timeout)
	}
	if b.Timeout > MaxTimeout {
		return b, fmt.Errorf("agent: timeout %v exceeds the %v cap", b.Timeout, MaxTimeout)
	}
	if b.MaxCostCents < 0 {
		return b, fmt.Errorf("agent: max cost must be >= 0, got %d", b.MaxCostCents)
	}
	return b, nil
}

// taskDir is <agent-dir>/tasks/<id>.
func taskDir(dir string, id TaskID) string {
	return filepath.Join(dir, "tasks", string(id))
}

// taskFile is the persisted task record (task.json).
type taskFile struct {
	ID           TaskID    `json:"id"`
	Goal         string    `json:"goal"`
	Tools        []ToolRef `json:"tools"`
	MaxSteps     int       `json:"max_steps"`
	TimeoutMs    int64     `json:"timeout_ms"`
	MaxCostCents int64     `json:"max_cost_cents"`
	// CostCents is the metered cost actually incurred, in cents
	// (M2). V1 tasks meter zero — no V1 tool reports a cost — and a
	// zero here means "nothing reported a cost", never an estimate.
	CostCents  int64     `json:"cost_cents"`
	Status     string    `json:"status"` // running | done | failed | cancelled
	Error      string    `json:"error,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	FinishedAt time.Time `json:"finished_at,omitempty"`
}

// TaskSummary is what List/replay read back: the record plus its
// artifacts, for `nexus agent replay` and `nexus agent list`.
type TaskSummary struct {
	Record     taskFile
	Events     []TaskEvent
	Transcript string
}

// LoadTask reads a finished (or running) task's persisted artifacts.
// It works even when the daemon is down: replay is a file read, not
// an RPC.
func LoadTask(dir string, id TaskID) (*TaskSummary, error) {
	d := taskDir(dir, id)
	raw, err := os.ReadFile(filepath.Join(d, "task.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("agent: unknown task %q", id)
		}
		return nil, fmt.Errorf("agent: read task record: %w", err)
	}
	var rec taskFile
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("agent: corrupt task record: %w", err)
	}
	events, err := readEventsFile(filepath.Join(d, "events.jsonl"))
	if err != nil {
		return nil, err
	}
	transcript, err := os.ReadFile(filepath.Join(d, "transcript.txt"))
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("agent: read transcript: %w", err)
	}
	return &TaskSummary{Record: rec, Events: events, Transcript: string(transcript)}, nil
}

// ListTasks returns the persisted task records newest first, by
// creation time. It scans the tasks directory, so it sees tasks from
// previous daemon runs too.
func ListTasks(dir string) ([]taskFile, error) {
	entries, err := os.ReadDir(filepath.Join(dir, "tasks"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("agent: list tasks: %w", err)
	}
	var out []taskFile
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		s, err := LoadTask(dir, TaskID(e.Name()))
		if err != nil {
			continue // a half-written task dir is skipped, not fatal
		}
		out = append(out, s.Record)
	}
	// Newest first.
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].CreatedAt.After(out[i].CreatedAt) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out, nil
}

// readEventsFile reads an events.jsonl file. A missing file means
// "no events yet".
func readEventsFile(path string) ([]TaskEvent, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("agent: read events: %w", err)
	}
	var out []TaskEvent
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var e TaskEvent
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, fmt.Errorf("agent: corrupt events log: %w", err)
		}
		out = append(out, e)
	}
	return out, nil
}
