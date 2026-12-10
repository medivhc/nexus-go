package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/terminal"
)

// fakeExec runs shell steps in-process: it understands
// `sh -c "echo ..."` and `sh -c "sleep N"` well enough to exercise
// the runner (streaming, cancel, timeout) without spawning a real
// daemon. Anything else returns a canned result.
type fakeExec struct {
	mu      sync.Mutex
	started []string
	// sleepSeen records that a sleep step started (for the cancel test).
	sleepStarted chan struct{}
}

func (f *fakeExec) ExecStream(ctx context.Context, req terminal.ExecRequest, onChunk func(stream string, data []byte)) (terminal.ExecResult, error) {
	f.mu.Lock()
	f.started = append(f.started, strings.Join(req.Argv, " "))
	f.mu.Unlock()
	argv := req.Argv
	if len(argv) >= 3 && argv[0] == "sh" && argv[1] == "-c" {
		cmd := argv[2]
		if strings.HasPrefix(cmd, "sleep ") {
			var secs int
			_, _ = fmt.Sscanf(cmd, "sleep %d", &secs)
			if f.sleepStarted != nil {
				select {
				case f.sleepStarted <- struct{}{}:
				default:
				}
			}
			select {
			case <-time.After(time.Duration(secs) * time.Second):
				if onChunk != nil {
					onChunk("stdout", []byte("slept\n"))
				}
				return terminal.ExecResult{Stdout: []byte("slept\n"), ExitCode: 0}, nil
			case <-ctx.Done():
				return terminal.ExecResult{ExitCode: -1, Timeout: ctx.Err() == context.DeadlineExceeded}, ctx.Err()
			}
		}
		if strings.HasPrefix(cmd, "echo ") {
			out := strings.TrimPrefix(cmd, "echo ") + "\n"
			if onChunk != nil {
				onChunk("stdout", []byte(out))
			}
			return terminal.ExecResult{Stdout: []byte(out), ExitCode: 0}, nil
		}
		if strings.HasPrefix(cmd, "false") {
			return terminal.ExecResult{ExitCode: 1}, nil
		}
	}
	if onChunk != nil {
		onChunk("stdout", []byte("fake-exec\n"))
	}
	return terminal.ExecResult{Stdout: []byte("fake-exec\n"), ExitCode: 0}, nil
}

type fakeLister struct {
	svcs []core.Service
	err  error
}

func (f *fakeLister) ListServices() ([]core.Service, error) { return f.svcs, f.err }

func newTestRunner(t *testing.T) *Runner {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "agent")
	qs := NewQuestionStore(filepath.Join(dir, "questions"))
	r, err := NewRunner(dir, &fakeExec{}, &fakeLister{svcs: []core.Service{
		{Name: "demo.xc-pc-linux", Device: "xc-pc-linux", Proto: "tcp", Port: 18080},
	}}, qs)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// waitTerminal drains events until the terminal one and returns it.
func waitTerminal(t *testing.T, ch <-chan TaskEvent) TaskEvent {
	t.Helper()
	deadline := time.After(15 * time.Second)
	for {
		select {
		case e, ok := <-ch:
			if !ok {
				t.Fatal("events closed without a terminal event")
			}
			if e.IsTerminal() {
				return e
			}
		case <-deadline:
			t.Fatal("timed out waiting for the terminal event")
		}
	}
}

func TestSubmitRunsShellSteps(t *testing.T) {
	r := newTestRunner(t)
	id, err := r.Submit(context.Background(), Task{
		Goal:  "echo hello-agent\n# a comment\n\necho second",
		Tools: []ToolRef{ToolTerminalExec},
	})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := r.Events(id)
	if err != nil {
		t.Fatal(err)
	}
	end := waitTerminal(t, ch)
	if end.Type != EventDone {
		t.Fatalf("terminal event = %s (%s), want done", end.Type, end.Detail)
	}
	sum, err := LoadTask(r.Dir, id)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Record.Status != "done" {
		t.Fatalf("status = %s, want done", sum.Record.Status)
	}
	if !strings.Contains(sum.Transcript, "hello-agent") || !strings.Contains(sum.Transcript, "second") {
		t.Fatalf("transcript %q misses a step output", sum.Transcript)
	}
	// Replay: the stored events alone tell the whole story.
	types := []string{}
	for _, e := range sum.Events {
		types = append(types, e.Type)
	}
	joined := strings.Join(types, ",")
	for _, want := range []string{EventStarted, EventToolCall, EventToolResult, EventDone} {
		if !strings.Contains(joined, want) {
			t.Fatalf("event types %q miss %s", joined, want)
		}
	}
}

func TestSubmitRejectsUndeclaredTool(t *testing.T) {
	r := newTestRunner(t)
	_, err := r.Submit(context.Background(), Task{
		Goal:  "tool:file_read {\"path\": \"/etc/hostname\"}",
		Tools: []ToolRef{ToolTerminalExec}, // file_read not declared
	})
	if err == nil || !strings.Contains(err.Error(), "does not declare") {
		t.Fatalf("err = %v, want a sandbox rejection naming the undeclared tool", err)
	}
}

func TestSubmitRejectsUnknownTool(t *testing.T) {
	r := newTestRunner(t)
	_, err := r.Submit(context.Background(), Task{
		Goal:  "tool:nope {}",
		Tools: []ToolRef{"nope"},
	})
	if err == nil || !strings.Contains(err.Error(), "unknown tool") {
		t.Fatalf("err = %v, want an unknown-tool rejection", err)
	}
}

func TestSubmitRejectsOverlongPlan(t *testing.T) {
	r := newTestRunner(t)
	_, err := r.Submit(context.Background(), Task{
		Goal:   "echo one\necho two\necho three",
		Tools:  []ToolRef{ToolTerminalExec},
		Budget: Budget{MaxSteps: 2},
	})
	if err == nil || !strings.Contains(err.Error(), "budget allows 2") {
		t.Fatalf("err = %v, want a step-budget rejection", err)
	}
}

func TestStepFailureFailsTask(t *testing.T) {
	r := newTestRunner(t)
	id, err := r.Submit(context.Background(), Task{
		Goal:  "echo before\nfalse\necho after",
		Tools: []ToolRef{ToolTerminalExec},
	})
	if err != nil {
		t.Fatal(err)
	}
	end := waitTerminal(t, mustEvents(t, r, id))
	if end.Type != EventFailed {
		t.Fatalf("terminal event = %s, want failed", end.Type)
	}
	sum, err := LoadTask(r.Dir, id)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sum.Transcript, "after") {
		t.Fatalf("transcript %q ran past the failing step", sum.Transcript)
	}
}

func mustEvents(t *testing.T, r *Runner, id TaskID) <-chan TaskEvent {
	t.Helper()
	ch, err := r.Events(id)
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

func TestCancelStopsSleepStep(t *testing.T) {
	exec := &fakeExec{sleepStarted: make(chan struct{}, 1)}
	dir := filepath.Join(t.TempDir(), "agent")
	qs := NewQuestionStore(filepath.Join(dir, "questions"))
	r, err := NewRunner(dir, exec, &fakeLister{}, qs)
	if err != nil {
		t.Fatal(err)
	}
	id, err := r.Submit(context.Background(), Task{
		Goal:   "sleep 300",
		Tools:  []ToolRef{ToolTerminalExec},
		Budget: Budget{Timeout: 10 * time.Minute},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Wait until the sleep step is really running, then cancel.
	select {
	case <-exec.sleepStarted:
	case <-time.After(10 * time.Second):
		t.Fatal("sleep step never started")
	}
	start := time.Now()
	if err := r.Cancel(id); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("cancel took %v; the sleep was not killed promptly", time.Since(start))
	}
	sum, err := LoadTask(r.Dir, id)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Record.Status != "cancelled" {
		t.Fatalf("status = %s, want cancelled", sum.Record.Status)
	}
}

// TestCloseStopsAndWaitsForRunningTasks (v0.1.1, m4): Close must end
// a running task and return only after its goroutine has written the
// record — a caller that removes the state directory right after
// Close must not race a late write (the CI TempDir flake). It also
// proves the task is not left "running" behind a gone runner.
func TestCloseStopsAndWaitsForRunningTasks(t *testing.T) {
	exec := &fakeExec{sleepStarted: make(chan struct{}, 1)}
	dir := filepath.Join(t.TempDir(), "agent")
	qs := NewQuestionStore(filepath.Join(dir, "questions"))
	r, err := NewRunner(dir, exec, &fakeLister{}, qs)
	if err != nil {
		t.Fatal(err)
	}
	id, err := r.Submit(context.Background(), Task{
		Goal:   "sleep 300",
		Tools:  []ToolRef{ToolTerminalExec},
		Budget: Budget{Timeout: 10 * time.Minute},
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-exec.sleepStarted:
	case <-time.After(10 * time.Second):
		t.Fatal("sleep step never started")
	}
	start := time.Now()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("close took %v; the sleep was not stopped promptly", time.Since(start))
	}
	sum, err := LoadTask(r.Dir, id)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Record.Status != "cancelled" {
		t.Fatalf("status = %s, want cancelled", sum.Record.Status)
	}
	// The record written by the goroutine is the last write Close waits
	// for; a file left dirty here is what RemoveAll used to trip on.
	for _, name := range []string{"task.json", "events.jsonl", "transcript.txt"} {
		if _, err := os.Stat(filepath.Join(taskDir(r.Dir, id), name)); err != nil {
			t.Fatalf("task artifact %s missing after Close: %v", name, err)
		}
	}
}

func TestTimeoutIsBudgetExceeded(t *testing.T) {
	r := newTestRunner(t)
	id, err := r.Submit(context.Background(), Task{
		Goal:   "sleep 30",
		Tools:  []ToolRef{ToolTerminalExec},
		Budget: Budget{Timeout: 200 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	end := waitTerminal(t, mustEvents(t, r, id))
	if end.Type != EventBudgetExceeded {
		t.Fatalf("terminal event = %s (%s), want budget_exceeded", end.Type, end.Detail)
	}
}

func TestToolStepsFileReadAndServiceQuery(t *testing.T) {
	r := newTestRunner(t)
	f, err := os.CreateTemp(t.TempDir(), "note-*.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("read-me-content"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	id, err := r.Submit(context.Background(), Task{
		Goal:  "tool:file_read {\"path\": " + "\"" + f.Name() + "\"}\ntool:service_query {}",
		Tools: []ToolRef{ToolFileRead, ToolServiceQuery},
	})
	if err != nil {
		t.Fatal(err)
	}
	end := waitTerminal(t, mustEvents(t, r, id))
	if end.Type != EventDone {
		t.Fatalf("terminal event = %s (%s), want done", end.Type, end.Detail)
	}
	sum, err := LoadTask(r.Dir, id)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sum.Transcript, "read-me-content") {
		t.Fatalf("transcript misses the file content: %q", sum.Transcript)
	}
	if !strings.Contains(sum.Transcript, "demo.xc-pc-linux") {
		t.Fatalf("transcript misses the service listing: %q", sum.Transcript)
	}
}

func TestEventsUnknownTask(t *testing.T) {
	r := newTestRunner(t)
	if _, err := r.Events("task-does-not-exist"); err == nil {
		t.Fatal("expected an error for an unknown task")
	}
	if err := r.Cancel("task-does-not-exist"); err == nil {
		t.Fatal("expected an error cancelling an unknown task")
	}
}

func TestRestartReconcilesRunningTask(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "agent")
	qs := NewQuestionStore(filepath.Join(dir, "questions"))
	r1, err := NewRunner(dir, &fakeExec{}, &fakeLister{}, qs)
	if err != nil {
		t.Fatal(err)
	}
	id, err := r1.Submit(context.Background(), Task{
		Goal:  "sleep 300",
		Tools: []ToolRef{ToolTerminalExec},
	})
	if err != nil {
		t.Fatal(err)
	}
	// No Cancel, no finish: simulate the daemon dying by building a
	// second Runner over the same dir (as a restart would).
	r2, err := NewRunner(dir, &fakeExec{}, &fakeLister{}, qs)
	if err != nil {
		t.Fatal(err)
	}
	sum, err := LoadTask(r2.Dir, id)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Record.Status != "failed" {
		t.Fatalf("status = %s, want failed after restart", sum.Record.Status)
	}
	if !strings.Contains(sum.Record.Error, "daemon restarted") {
		t.Fatalf("error = %q, want the honest restart note", sum.Record.Error)
	}
}
