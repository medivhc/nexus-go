package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// maxEventDetailBytes caps one event's detail: a chunk of command
// output rides as one progress event, and the proto carries it as a
// string — 32 KiB keeps events small and replay fast.
const maxEventDetailBytes = 32 << 10

// cancelWait is how long Cancel waits for the runner to finish after
// cancelling its context. A process-group SIGKILL lands in
// milliseconds; 10s means something is genuinely stuck, and the
// caller deserves to know.
const cancelWait = 10 * time.Second

// Runner is the concrete Runtime: it executes tasks, persists their
// artifacts, and serves their events. One Runner per daemon; tasks
// from a previous daemon run are reconciled at construction (see
// NewRunner).
type Runner struct {
	Dir       string
	Questions *QuestionStore
	Logger    interface {
		Printf(format string, args ...any)
	}

	exec ExecRunner
	tool tools

	mu    sync.Mutex
	tasks map[TaskID]*taskState
}

// taskState is one live task.
type taskState struct {
	id     TaskID
	task   Task
	steps  []Step
	cancel context.CancelFunc
	done   chan struct{}
	// meter is the task's cost ledger (M2): every step's reported
	// cost lands here, and finish() records its total.
	meter *Meter

	mu     sync.Mutex
	status string // running | done | failed | cancelled
	seq    int64
	subs   map[chan TaskEvent]struct{}
}

func (r *Runner) logf(format string, args ...any) {
	if r.Logger != nil {
		r.Logger.Printf(format, args...)
	}
}

// NewRunner builds a Runner over dir (<nexus-home>/agent) and
// reconciles tasks the previous daemon left behind: a task whose
// record still says "running" after a daemon restart has lost its
// runner — its process may or may not still be alive (an exec
// orphaned by a killed daemon keeps running), and the runtime no
// longer owns it. The record is closed honestly as failed, with the
// error saying exactly that, instead of pretending the task is
// still running under a runner that no longer exists.
func NewRunner(dir string, exec ExecRunner, lister ServiceLister, qs *QuestionStore) (*Runner, error) {
	if err := os.MkdirAll(filepath.Join(dir, "tasks"), 0o700); err != nil {
		return nil, fmt.Errorf("agent: create tasks dir: %w", err)
	}
	r := &Runner{
		Dir:       dir,
		Questions: qs,
		exec:      exec,
		tool:      defaultTools(exec, lister, qs),
		tasks:     map[TaskID]*taskState{},
	}
	if qs == nil {
		qs = NewQuestionStore(filepath.Join(dir, "questions"))
		r.Questions = qs
	}
	recs, err := ListTasks(dir)
	if err != nil {
		return nil, err
	}
	for _, rec := range recs {
		if rec.Status != "running" {
			continue
		}
		st := &taskState{id: rec.ID, status: "failed", done: make(chan struct{})}
		close(st.done)
		r.tasks[rec.ID] = st
		// Close the record in the log, so replay shows the failure.
		// The Seq continues past the stored events, so a later
		// replay keeps its order.
		prior, _ := readEventsFile(filepath.Join(taskDir(dir, rec.ID), "events.jsonl"))
		r.appendStoredEvent(rec.ID, TaskEvent{
			Seq:    int64(len(prior)) + 1,
			TaskID: rec.ID,
			Type:   EventFailed,
			Detail: "daemon restarted: the task's runner is gone and its process (if any) is no longer owned by this daemon; check the process table",
			At:     time.Now(),
		})
		r.writeTaskRecord(rec.ID, "failed", "daemon restarted: the task's runner is gone and its process (if any) is no longer owned by this daemon; check the process table", true, -1)
	}
	return r, nil
}

// Submit validates a task and starts it. Validation is fail-fast:
// an unknown tool, a step naming a tool the task does not declare,
// a plan longer than the step budget, or an absurd budget are all
// rejected here, before any process starts.
func (r *Runner) Submit(ctx context.Context, task Task) (TaskID, error) {
	steps, err := parseSteps(task.Goal)
	if err != nil {
		return "", err
	}
	budget, err := normalizeBudget(task.Budget)
	if err != nil {
		return "", err
	}
	task.Budget = budget
	declared := map[ToolRef]bool{}
	for _, t := range task.Tools {
		if _, ok := r.tool[t]; !ok {
			return "", fmt.Errorf("agent: unknown tool %q (registered tools: %s)", t, r.registeredTools())
		}
		declared[t] = true
	}
	if len(task.Tools) == 0 {
		return "", fmt.Errorf("agent: task declares no tools; a task must declare at least the tools its plan uses")
	}
	for _, s := range steps {
		if !declared[s.Tool] {
			return "", fmt.Errorf("agent: step %q uses tool %q, which the task does not declare (declared: %s)", s.Raw, s.Tool, r.declaredTools(task.Tools))
		}
	}
	if len(steps) > budget.MaxSteps {
		return "", fmt.Errorf("agent: goal has %d steps, budget allows %d", len(steps), budget.MaxSteps)
	}

	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("agent: new task id: %w", err)
	}
	id := TaskID("task-" + hex.EncodeToString(b[:]))
	d := taskDir(r.Dir, id)
	if err := os.MkdirAll(d, 0o700); err != nil {
		return "", fmt.Errorf("agent: create task dir: %w", err)
	}
	rec := taskFile{
		ID: id, Goal: task.Goal, Tools: task.Tools,
		MaxSteps: budget.MaxSteps, TimeoutMs: budget.Timeout.Milliseconds(),
		MaxCostCents: budget.MaxCostCents, Status: "running",
		CreatedAt: time.Now(),
	}
	if err := writeJSONFile(filepath.Join(d, "task.json"), rec, 0o600); err != nil {
		return "", err
	}
	if f, err := os.OpenFile(filepath.Join(d, "transcript.txt"), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600); err == nil {
		_ = f.Close()
	}

	runCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), budget.Timeout)
	st := &taskState{
		id: id, task: task, steps: steps, cancel: cancel,
		done: make(chan struct{}), status: "running",
		meter: &Meter{},
		subs:  map[chan TaskEvent]struct{}{},
	}
	r.mu.Lock()
	r.tasks[id] = st
	r.mu.Unlock()
	go r.run(runCtx, st)
	return id, nil
}

func (r *Runner) registeredTools() string {
	names := make([]string, 0, len(r.tool))
	for n := range r.tool {
		names = append(names, string(n))
	}
	// Stable order for error messages.
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			if names[j] < names[i] {
				names[i], names[j] = names[j], names[i]
			}
		}
	}
	return strings.Join(names, ", ")
}

func (r *Runner) declaredTools(tools []ToolRef) string {
	names := make([]string, 0, len(tools))
	for _, t := range tools {
		names = append(names, string(t))
	}
	return strings.Join(names, ", ")
}

// run executes the plan, step by step, until it finishes, fails, is
// cancelled, or the budget runs out. It owns the task's terminal
// event: exactly one of done/failed/cancelled/budget_exceeded is
// emitted, the record is closed, and the done channel closes.
func (r *Runner) run(ctx context.Context, st *taskState) {
	defer close(st.done)
	r.emit(st, EventStarted, fmt.Sprintf("task %s started: %d step(s), timeout %v", st.id, len(st.steps), st.task.Budget.Timeout))
	for i, step := range st.steps {
		if err := ctx.Err(); err != nil {
			typ, detail := endReason(ctx, err.Error())
			r.finish(st, typ, detail)
			return
		}
		if i >= st.task.Budget.MaxSteps {
			r.finish(st, EventBudgetExceeded, fmt.Sprintf("budget exceeded: max_steps %d", st.task.Budget.MaxSteps))
			return
		}
		tool, ok := r.tool[step.Tool]
		if !ok {
			// Cannot happen after Submit's check; the backstop
			// keeps a registry change mid-task from silently
			// running an unregistered tool.
			r.emit(st, EventToolDenied, fmt.Sprintf("tool %q is not registered", step.Tool))
			r.finish(st, EventFailed, fmt.Sprintf("tool %q is not registered", step.Tool))
			return
		}
		r.emit(st, EventToolCall, fmt.Sprintf("step %d: %s %s", i+1, step.Tool, step.Raw))
		r.appendTranscript(st.id, fmt.Sprintf("=== step %d: %s ===\n", i+1, step.Raw))
		// Live output becomes progress events (chunked) and
		// transcript bytes, in arrival order.
		onChunk := func(stream string, data []byte) {
			r.appendTranscriptBytes(st.id, data)
			for off := 0; off < len(data); off += maxEventDetailBytes {
				end := off + maxEventDetailBytes
				if end > len(data) {
					end = len(data)
				}
				r.emit(st, EventProgress, string(data[off:end]))
			}
		}
		result, err := tool.Run(ctx, step.Args, onChunk)
		if err != nil {
			if ctx.Err() != nil {
				typ, detail := endReason(ctx, "during step "+fmt.Sprint(i+1)+": "+err.Error())
				r.finish(st, typ, detail)
				return
			}
			r.emit(st, EventToolResult, fmt.Sprintf("step %d failed: %v", i+1, err))
			r.appendTranscript(st.id, fmt.Sprintf("--- step %d failed: %v ---\n", i+1, err))
			r.finish(st, EventFailed, err.Error())
			return
		}
		r.emit(st, EventToolResult, fmt.Sprintf("step %d: %s", i+1, result))
		r.appendTranscript(st.id, fmt.Sprintf("--- step %d: %s ---\n", i+1, result))
		// Meter the step (M2): a tool that reports a cost adds it
		// to the task's ledger, and a cost budget over its limit
		// ends the task now — before the next step starts. Zero
		// MaxCostCents means no cost limit; a cost over the limit
		// (strictly greater — at the limit is still allowed) ends
		// the task as budget_exceeded, like the step/time budgets.
		if cr, ok := tool.(CostReporter); ok {
			st.meter.Add(cr.CostCents())
		}
		if st.task.Budget.MaxCostCents > 0 && st.meter.Total() > st.task.Budget.MaxCostCents {
			r.finish(st, EventBudgetExceeded, fmt.Sprintf("budget exceeded: cost %d cents over max %d", st.meter.Total(), st.task.Budget.MaxCostCents))
			return
		}
	}
	r.finish(st, EventDone, fmt.Sprintf("task %s done: %d step(s)", st.id, len(st.steps)))
}

// endReason tells a task that ended because its context ended
// whether it was cancelled or its budget ran out: a deadline is a
// budget event, anything else is a cancel. The distinction matters
// for the record — "cancelled" means a human stopped it, "budget
// exceeded: timeout" means the task's own clock ran out.
func endReason(ctx context.Context, detail string) (string, string) {
	if ctx.Err() == context.DeadlineExceeded {
		return EventBudgetExceeded, "budget exceeded: timeout " + detail
	}
	return EventCancelled, "cancelled " + detail
}

// finish emits the terminal event, closes the record, and ends live
// delivery. It is called exactly once per task. The record is written
// BEFORE the terminal event is emitted: a reader that learns the
// task is done from the event stream must already find "done" in
// the record (the reverse order left a window where the event said
// done and the record still said running).
func (r *Runner) finish(st *taskState, typ, detail string) {
	status := "done"
	errMsg := ""
	switch typ {
	case EventDone:
		status = "done"
	case EventFailed, EventBudgetExceeded:
		status = "failed"
		errMsg = detail
	case EventCancelled:
		status = "cancelled"
		errMsg = detail
	}
	st.mu.Lock()
	st.status = status
	st.mu.Unlock()
	r.writeTaskRecord(st.id, status, errMsg, true, st.meter.Total())
	r.emit(st, typ, detail)
	st.mu.Lock()
	subs := make([]chan TaskEvent, 0, len(st.subs))
	for ch := range st.subs {
		subs = append(subs, ch)
	}
	st.subs = map[chan TaskEvent]struct{}{}
	st.mu.Unlock()
	// Closing the subscriber channels ends live delivery: the
	// Events() forwarders drain what is buffered (including the
	// terminal event) and then return.
	for _, ch := range subs {
		close(ch)
	}
}

// Events replays the stored log, then streams live events until the
// terminal one. A task from a previous daemon run (not in memory)
// replays from its files and closes — there is no live stream for a
// task whose runner is gone.
func (r *Runner) Events(id TaskID) (<-chan TaskEvent, error) {
	r.mu.Lock()
	st, ok := r.tasks[id]
	r.mu.Unlock()
	if !ok {
		// Not in memory: a task from a previous run, or unknown.
		// LoadTask errors for the unknown case.
		sum, err := LoadTask(r.Dir, id)
		if err != nil {
			return nil, err
		}
		ch := make(chan TaskEvent, 64)
		go func() {
			defer close(ch)
			for _, e := range sum.Events {
				ch <- e
			}
		}()
		return ch, nil
	}
	sub := make(chan TaskEvent, 1024)
	st.mu.Lock()
	st.subs[sub] = struct{}{}
	st.mu.Unlock()
	out := make(chan TaskEvent, 64)
	go func() {
		defer close(out)
		defer func() {
			st.mu.Lock()
			delete(st.subs, sub)
			st.mu.Unlock()
		}()
		// Replay first, then live, deduped by Seq: events emitted
		// between the subscribe above and this read are in both
		// the file and the subscription.
		stored, _ := readEventsFile(filepath.Join(taskDir(r.Dir, id), "events.jsonl"))
		lastSeq := int64(-1)
		for _, e := range stored {
			if !r.sendEvent(out, e) {
				return
			}
			lastSeq = e.Seq
			if e.IsTerminal() {
				return
			}
		}
		for e := range sub {
			if e.Seq <= lastSeq {
				continue
			}
			if !r.sendEvent(out, e) {
				return
			}
			lastSeq = e.Seq
			if e.IsTerminal() {
				return
			}
		}
	}()
	return out, nil
}

// sendEvent delivers one event to a consumer, giving up after 30s:
// a consumer that has not drained in 30s has abandoned the stream,
// and the forwarder must not leak forever on its behalf.
func (r *Runner) sendEvent(out chan<- TaskEvent, e TaskEvent) bool {
	select {
	case out <- e:
		return true
	case <-time.After(30 * time.Second):
		return false
	}
}

// Cancel stops a running task and waits for it to finish (up to
// cancelWait). Cancelling a finished task, or an unknown one, is an
// error — the caller should look at the task's status instead of
// guessing.
func (r *Runner) Cancel(id TaskID) error {
	r.mu.Lock()
	st, ok := r.tasks[id]
	r.mu.Unlock()
	if !ok {
		if _, err := LoadTask(r.Dir, id); err != nil {
			return err
		}
		return fmt.Errorf("agent: task %q already finished (its runner is gone); nothing to cancel", id)
	}
	st.mu.Lock()
	status := st.status
	st.mu.Unlock()
	if status != "running" {
		return fmt.Errorf("agent: task %q already %s", id, status)
	}
	st.cancel()
	select {
	case <-st.done:
		return nil
	case <-time.After(cancelWait):
		return fmt.Errorf("agent: task %q did not stop within %v after cancel; check the process table", id, cancelWait)
	}
}

// Close stops every running task and waits for its goroutine to
// finish writing the task record, events and transcript. Both the
// daemon shutdown and a test that removes the runner's directory
// must call it first: the task goroutine appends to files under Dir
// after the task's terminal event, and removing Dir while one is
// still winding down races those writes ("TempDir RemoveAll
// cleanup: ... directory not empty" was that race in CI). A task
// stopped here ends as cancelled, exactly like a CLI cancel. Tasks
// submitted after Close returns are not covered.
func (r *Runner) Close() error {
	r.mu.Lock()
	live := make([]*taskState, 0, len(r.tasks))
	for _, st := range r.tasks {
		live = append(live, st)
	}
	r.mu.Unlock()
	// Cancel first, then wait: a task that is still running must not
	// be waited on for its whole budget.
	for _, st := range live {
		st.mu.Lock()
		running := st.status == "running"
		st.mu.Unlock()
		if running {
			st.cancel()
		}
	}
	// Wait under one shared deadline, not one per task: a shutdown
	// must not take cancelWait x task count.
	deadline := time.Now().Add(cancelWait)
	for _, st := range live {
		select {
		case <-st.done:
		case <-time.After(time.Until(deadline)):
			return fmt.Errorf("agent: task %q did not stop within %v after close; check the process table", st.id, cancelWait)
		}
	}
	return nil
}

// emit persists one event and offers it to live subscribers. The
// offer is non-blocking: a slow subscriber's channel fills and the
// event is dropped for it (it can re-subscribe and replay from the
// log, which never drops). The terminal event is also what closes
// the subscribers — see finish.
func (r *Runner) emit(st *taskState, typ, detail string) {
	st.mu.Lock()
	st.seq++
	e := TaskEvent{Seq: st.seq, TaskID: st.id, Type: typ, Detail: detail, At: time.Now()}
	// Append to the stored log BEFORE forwarding to subscribers: a
	// reader that learns "done" from the stream and immediately
	// replays must already find it in the log. (The reverse order
	// lost the terminal event to a fast replay under -race.) The
	// whole emit stays under the one lock, so Seq order is the
	// delivery order for both the log and the subscribers.
	r.appendStoredEvent(st.id, e)
	for ch := range st.subs {
		select {
		case ch <- e:
		default:
			// Slow subscriber: drop for it, keep the task moving.
		}
	}
	st.mu.Unlock()
}

// appendStoredEvent appends one event to the task's events.jsonl.
// It is the persistence half of emit (and the only writer, so lines
// stay Seq-ordered).
func (r *Runner) appendStoredEvent(id TaskID, e TaskEvent) {
	line, err := json.Marshal(e)
	if err != nil {
		r.logf("agent: marshal event for task %s: %v", id, err)
		return
	}
	path := filepath.Join(taskDir(r.Dir, id), "events.jsonl")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		r.logf("agent: open events log for task %s: %v", id, err)
		return
	}
	_, werr := f.Write(append(line, '\n'))
	if cerr := f.Close(); cerr != nil && werr == nil {
		werr = cerr
	}
	if werr != nil {
		r.logf("agent: write event for task %s: %v", id, werr)
	}
}

// appendTranscript appends a header/footer line to the transcript.
func (r *Runner) appendTranscript(id TaskID, text string) {
	r.appendTranscriptBytes(id, []byte(text))
}

// appendTranscriptBytes appends raw bytes to the transcript.
func (r *Runner) appendTranscriptBytes(id TaskID, data []byte) {
	if len(data) == 0 {
		return
	}
	path := filepath.Join(taskDir(r.Dir, id), "transcript.txt")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		r.logf("agent: open transcript for task %s: %v", id, err)
		return
	}
	_, werr := f.Write(data)
	if cerr := f.Close(); cerr != nil && werr == nil {
		werr = cerr
	}
	if werr != nil {
		r.logf("agent: write transcript for task %s: %v", id, werr)
	}
}

// writeTaskRecord rewrites task.json with the given status. finished
// records the terminal timestamp; running records leave it zero.
// costCents is the task's metered total (M2): a negative value keeps
// the stored cost (the orphan-reconciliation path has no meter to
// read), any other value replaces it.
func (r *Runner) writeTaskRecord(id TaskID, status, errMsg string, finished bool, costCents int64) {
	sum, err := LoadTask(r.Dir, id)
	if err != nil {
		r.logf("agent: read task record for %s: %v", id, err)
		return
	}
	rec := sum.Record
	rec.Status = status
	rec.Error = errMsg
	if costCents >= 0 {
		rec.CostCents = costCents
	}
	if finished {
		rec.FinishedAt = time.Now()
	}
	if err := writeJSONFile(filepath.Join(taskDir(r.Dir, id), "task.json"), rec, 0o600); err != nil {
		r.logf("agent: write task record for %s: %v", id, err)
	}
}

// writeJSONFile writes JSON atomically (temp + rename, same dir).
func writeJSONFile(path string, v any, perm os.FileMode) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("agent: marshal %s: %w", path, err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("agent: create dir for %s: %w", path, err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return fmt.Errorf("agent: write %s: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("agent: commit %s: %w", path, err)
	}
	return nil
}

// Ensure Runner implements Runtime.
var _ Runtime = (*Runner)(nil)
