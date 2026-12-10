package control

import (
	"context"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/agent"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/terminal"
)

// fakeAgentExec is the ExecRunner the AgentService tests drive: echo
// steps return their text, sleep steps block on ctx (for the cancel
// test), everything else returns a canned result.
type fakeAgentExec struct {
	sleepStarted chan struct{}
}

func (f *fakeAgentExec) ExecStream(ctx context.Context, req terminal.ExecRequest, onChunk func(stream string, data []byte)) (terminal.ExecResult, error) {
	argv := req.Argv
	if len(argv) >= 3 && argv[0] == "sh" && argv[1] == "-c" {
		cmd := argv[2]
		if strings.HasPrefix(cmd, "sleep ") {
			if f.sleepStarted != nil {
				select {
				case f.sleepStarted <- struct{}{}:
				default:
				}
			}
			select {
			case <-time.After(5 * time.Minute):
				return terminal.ExecResult{Stdout: []byte("slept\n"), ExitCode: 0}, nil
			case <-ctx.Done():
				return terminal.ExecResult{ExitCode: -1}, ctx.Err()
			}
		}
		if strings.HasPrefix(cmd, "echo ") {
			out := strings.TrimPrefix(cmd, "echo ") + "\n"
			if onChunk != nil {
				onChunk("stdout", []byte(out))
			}
			return terminal.ExecResult{Stdout: []byte(out), ExitCode: 0}, nil
		}
	}
	return terminal.ExecResult{Stdout: []byte("fake-exec\n"), ExitCode: 0}, nil
}

// testAgentServer mounts only the AgentService on an httptest server
// (via the control Server's h2c handler) and returns a client for it.
func testAgentServer(t *testing.T) (nexusv1connect.AgentServiceClient, *agent.Runner, *agent.QuestionStore) {
	t.Helper()
	dir := t.TempDir()
	qs := agent.NewQuestionStore(dir + "/questions")
	exec := &fakeAgentExec{sleepStarted: make(chan struct{}, 1)}
	runner, err := agent.NewRunner(dir, exec, nil, qs)
	if err != nil {
		t.Fatalf("agent.NewRunner: %v", err)
	}
	srv := New()
	srv.RegisterAgent(NewAgentService(runner, qs))
	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(httpSrv.Close)
	// Stop and wait for the runner's task goroutines before t.TempDir
	// removes dir: a task still appending events/transcript to its
	// directory races the removal. Cleanups are LIFO, so this one runs
	// before the TempDir cleanup registered above.
	t.Cleanup(func() { _ = runner.Close() })
	return nexusv1connect.NewAgentServiceClient(httpSrv.Client(), httpSrv.URL), runner, qs
}

// TestAgentServiceSubmitAndEvents: a task submitted over Connect runs
// and its events stream to done, with the live output in the
// progress events.
func TestAgentServiceSubmitAndEvents(t *testing.T) {
	client, _, _ := testAgentServer(t)
	ctx := context.Background()
	resp, err := client.SubmitTask(ctx, connect.NewRequest(&nexusv1.SubmitTaskRequest{
		Task: &nexusv1.Task{Goal: "echo service-hello", Tools: []string{"terminal_exec"}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Msg.TaskId == "" {
		t.Fatal("empty task id")
	}
	stream, err := client.TaskEvents(ctx, connect.NewRequest(&nexusv1.TaskEventsRequest{TaskId: resp.Msg.TaskId}))
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	var sawOutput bool
	for stream.Receive() {
		e := stream.Msg().Event
		types = append(types, e.Type)
		if strings.Contains(e.Detail, "service-hello") {
			sawOutput = true
		}
		if e.Type == "done" {
			break
		}
	}
	if err := stream.Err(); err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	joined := strings.Join(types, ",")
	for _, want := range []string{"started", "progress", "done"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("event types %q miss %s", joined, want)
		}
	}
	if !sawOutput {
		t.Fatalf("event stream never carried the command output (types %q)", joined)
	}
}

// TestAgentServiceCancel: a long task cancelled over Connect ends
// cancelled, promptly.
func TestAgentServiceCancel(t *testing.T) {
	client, runner, _ := testAgentServer(t)
	ctx := context.Background()
	resp, err := client.SubmitTask(ctx, connect.NewRequest(&nexusv1.SubmitTaskRequest{
		Task: &nexusv1.Task{Goal: "sleep 300", Tools: []string{"terminal_exec"}, TimeoutMs: 600000},
	}))
	if err != nil {
		t.Fatal(err)
	}
	// Wait until the sleep step is really running (the fake signals
	// it), then cancel over the RPC.
	_ = runner // the fake's signal is the proof; poll the task dir instead
	deadline := time.Now().Add(10 * time.Second)
	for {
		sum, err := agent.LoadTask(runner.Dir, agent.TaskID(resp.Msg.TaskId))
		if err == nil && len(sum.Events) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("task never started")
		}
		time.Sleep(20 * time.Millisecond)
	}
	start := time.Now()
	if _, err := client.CancelTask(ctx, connect.NewRequest(&nexusv1.CancelTaskRequest{TaskId: resp.Msg.TaskId})); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("cancel took %v", time.Since(start))
	}
	sum, err := agent.LoadTask(runner.Dir, agent.TaskID(resp.Msg.TaskId))
	if err != nil {
		t.Fatal(err)
	}
	if sum.Record.Status != "cancelled" {
		t.Fatalf("status = %s, want cancelled", sum.Record.Status)
	}
}

// TestAgentServiceSubmitRejectsUndeclaredTool: the sandbox fails
// fast at the RPC, before any process starts.
func TestAgentServiceSubmitRejectsUndeclaredTool(t *testing.T) {
	client, _, _ := testAgentServer(t)
	_, err := client.SubmitTask(context.Background(), connect.NewRequest(&nexusv1.SubmitTaskRequest{
		Task: &nexusv1.Task{Goal: "tool:file_read {\"path\": \"/etc/hostname\"}", Tools: []string{"terminal_exec"}},
	}))
	if err == nil {
		t.Fatal("expected an InvalidArgument rejection")
	}
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("code = %v, want InvalidArgument", connect.CodeOf(err))
	}
}

// TestAgentServiceEventsUnknownTask: events for an unknown task are
// NotFound, not an empty stream.
func TestAgentServiceEventsUnknownTask(t *testing.T) {
	client, _, _ := testAgentServer(t)
	stream, err := client.TaskEvents(context.Background(), connect.NewRequest(&nexusv1.TaskEventsRequest{TaskId: "task-nope"}))
	if err != nil {
		t.Fatal(err)
	}
	// The error surfaces on Receive for a streaming call.
	if stream.Receive() {
		t.Fatal("expected no events for an unknown task")
	}
	if err := stream.Err(); err == nil {
		t.Fatal("expected an error for an unknown task")
	} else if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound", connect.CodeOf(err))
	}
}

// TestAgentServiceAskHuman: a question asked over the RPC is
// answered through the question file (the CLI path) and the RPC
// returns the answer.
func TestAgentServiceAskHuman(t *testing.T) {
	client, _, qs := testAgentServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go qs.Watch(ctx)
	ansCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		resp, err := client.AskHuman(context.Background(), connect.NewRequest(&nexusv1.AskHumanRequest{
			Question: "Deploy?",
			Kind:     "single",
			Options:  []string{"yes", "no"},
		}))
		if err != nil {
			errCh <- err
			return
		}
		ansCh <- resp.Msg.Answer
	}()
	var qid string
	deadline := time.Now().Add(10 * time.Second)
	for qid == "" {
		if time.Now().After(deadline) {
			t.Fatal("question never appeared")
		}
		list, _ := qs.List()
		for _, q := range list {
			if q.Status == "pending" {
				qid = q.ID
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := agent.AnswerFile(qs.Dir, qid, "yes"); err != nil {
		t.Fatal(err)
	}
	select {
	case ans := <-ansCh:
		if ans != "yes" {
			t.Fatalf("answer = %q, want yes", ans)
		}
	case err := <-errCh:
		t.Fatalf("AskHuman: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("AskHuman never returned")
	}
}

// TestAgentServiceSubmitPassesMaxCostCents (M2, I5 A3): the proto
// Task's max_cost_cents reaches the runner's budget and the task
// record — the wire form of the internal Budget field.
func TestAgentServiceSubmitPassesMaxCostCents(t *testing.T) {
	client, runner, _ := testAgentServer(t)
	ctx := context.Background()
	resp, err := client.SubmitTask(ctx, connect.NewRequest(&nexusv1.SubmitTaskRequest{
		Task: &nexusv1.Task{Goal: "echo cost-passthrough", Tools: []string{"terminal_exec"}, MaxCostCents: 250},
	}))
	if err != nil {
		t.Fatal(err)
	}
	sum, err := agent.LoadTask(runner.Dir, agent.TaskID(resp.Msg.TaskId))
	if err != nil {
		t.Fatal(err)
	}
	if sum.Record.MaxCostCents != 250 {
		t.Fatalf("record max_cost_cents = %d, want 250", sum.Record.MaxCostCents)
	}
}

// TestAgentServiceAnswerQuestion (m9 §3, I5 A3): a question asked
// over AskHuman is answered over the AnswerQuestion RPC, and the
// answer is normalized the same way the file path normalizes it
// (confirm "y" -> "yes").
func TestAgentServiceAnswerQuestion(t *testing.T) {
	client, _, qs := testAgentServer(t)
	ansCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		resp, err := client.AskHuman(context.Background(), connect.NewRequest(&nexusv1.AskHumanRequest{
			Question: "Deploy?",
			Kind:     "confirm",
		}))
		if err != nil {
			errCh <- err
			return
		}
		ansCh <- resp.Msg.Answer
	}()
	var qid string
	deadline := time.Now().Add(10 * time.Second)
	for qid == "" {
		if time.Now().After(deadline) {
			t.Fatal("question never appeared")
		}
		list, _ := qs.List()
		for _, q := range list {
			if q.Status == "pending" {
				qid = q.ID
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	resp, err := client.AnswerQuestion(context.Background(), connect.NewRequest(&nexusv1.AnswerQuestionRequest{
		QuestionId: qid,
		Answer:     "y",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Msg.NormalizedAnswer != "yes" {
		t.Fatalf("normalized answer = %q, want yes", resp.Msg.NormalizedAnswer)
	}
	select {
	case ans := <-ansCh:
		if ans != "yes" {
			t.Fatalf("AskHuman answer = %q, want yes", ans)
		}
	case err := <-errCh:
		t.Fatalf("AskHuman: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("AskHuman never returned")
	}
}

// TestAgentServiceAnswerQuestionErrors: the error codes are the ones
// the proposal promises — unknown question, invalid answer, and a
// second answer each map distinctly.
func TestAgentServiceAnswerQuestionErrors(t *testing.T) {
	client, _, qs := testAgentServer(t)
	ctx := context.Background()
	_, err := client.AnswerQuestion(ctx, connect.NewRequest(&nexusv1.AnswerQuestionRequest{
		QuestionId: "q-nope",
		Answer:     "yes",
	}))
	if err == nil || connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("unknown question err = %v, want NotFound", err)
	}
	// A real pending question, answered badly, then well, then again.
	askDone := make(chan struct{})
	go func() {
		defer close(askDone)
		_, _ = client.AskHuman(ctx, connect.NewRequest(&nexusv1.AskHumanRequest{
			Question: "Pick one",
			Kind:     "single",
			Options:  []string{"a", "b"},
		}))
	}()
	var qid string
	deadline := time.Now().Add(10 * time.Second)
	for qid == "" {
		if time.Now().After(deadline) {
			t.Fatal("question never appeared")
		}
		list, _ := qs.List()
		for _, q := range list {
			if q.Status == "pending" {
				qid = q.ID
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	_, err = client.AnswerQuestion(ctx, connect.NewRequest(&nexusv1.AnswerQuestionRequest{
		QuestionId: qid,
		Answer:     "c",
	}))
	if err == nil || connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("invalid answer err = %v, want InvalidArgument", err)
	}
	if _, err := client.AnswerQuestion(ctx, connect.NewRequest(&nexusv1.AnswerQuestionRequest{
		QuestionId: qid,
		Answer:     "a",
	})); err != nil {
		t.Fatal(err)
	}
	_, err = client.AnswerQuestion(ctx, connect.NewRequest(&nexusv1.AnswerQuestionRequest{
		QuestionId: qid,
		Answer:     "b",
	}))
	if err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("second answer err = %v, want FailedPrecondition", err)
	}
	<-askDone
}

// Ensure the fake satisfies the agent's ExecRunner.
var _ agent.ExecRunner = (*fakeAgentExec)(nil)
var _ = core.Service{}

// TestAgentWatchQuestions covers the m8 push at the RPC layer (I5
// C1): a subscriber hears an asked question live, and a
// NotifyQuestion from another device arrives as a notice.
func TestAgentWatchQuestions(t *testing.T) {
	client, _, qs := testAgentServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// Ask first: the WatchQuestions client call blocks until the
	// server sends its first event, so the question must already be
	// on its way before the call is made.
	go func() {
		_, _ = qs.Ask(context.Background(), "task-x", "Ship it?", agent.QuestionConfirm, nil)
	}()
	stream, err := client.WatchQuestions(ctx, connect.NewRequest(&nexusv1.WatchQuestionsRequest{}))
	if err != nil {
		t.Fatalf("WatchQuestions: %v", err)
	}
	var asked *nexusv1.WatchQuestionsResponse
	deadline := time.Now().Add(10 * time.Second)
	for asked == nil {
		if time.Now().After(deadline) {
			t.Fatal("subscriber never heard the question")
		}
		if !stream.Receive() {
			t.Fatalf("watch stream ended: %v", stream.Err())
		}
		if stream.Msg().GetEvent() == "asked" {
			asked = stream.Msg()
		}
	}
	if asked.GetQuestion().GetQuestion() != "Ship it?" {
		t.Fatalf("asked = %+v", asked)
	}
	// A notice from another device arrives as "notice".
	if _, err := client.NotifyQuestion(ctx, connect.NewRequest(&nexusv1.NotifyQuestionRequest{
		Question: &nexusv1.QuestionInfo{
			Id: "q-remote1", Question: "From elsewhere?", Kind: "text",
			Status: "pending", CreatedAtUnix: time.Now().Unix(), OriginDevice: "nu-sh-1217",
		},
	})); err != nil {
		t.Fatalf("NotifyQuestion: %v", err)
	}
	var notice *nexusv1.WatchQuestionsResponse
	deadline = time.Now().Add(10 * time.Second)
	for notice == nil {
		if time.Now().After(deadline) {
			t.Fatal("subscriber never heard the notice")
		}
		if !stream.Receive() {
			t.Fatalf("watch stream ended: %v", stream.Err())
		}
		if stream.Msg().GetEvent() == "notice" {
			notice = stream.Msg()
		}
	}
	if !notice.GetQuestion().GetRemote() || notice.GetQuestion().GetOriginDevice() != "nu-sh-1217" {
		t.Fatalf("notice = %+v", notice)
	}
	// ListQuestions shows both (the local one pending, the notice).
	list, err := client.ListQuestions(ctx, connect.NewRequest(&nexusv1.ListQuestionsRequest{}))
	if err != nil {
		t.Fatalf("ListQuestions: %v", err)
	}
	if len(list.Msg.Questions) != 2 {
		t.Fatalf("ListQuestions = %d, want 2", len(list.Msg.Questions))
	}
	// A bad-kind notice is refused.
	if _, err := client.NotifyQuestion(ctx, connect.NewRequest(&nexusv1.NotifyQuestionRequest{
		Question: &nexusv1.QuestionInfo{Id: "q-bad", Question: "?", Kind: "weird", OriginDevice: "nu-sh-1217"},
	})); err == nil {
		t.Fatal("NotifyQuestion with a bad kind must fail")
	}
	// Answer the local question; the waiter unblocks.
	if _, err := qs.Answer(asked.GetQuestion().GetId(), "yes"); err != nil {
		t.Fatal(err)
	}
}

// TestAgentRemoteAnswerEmitsAnswered (I5 fix waveC, M2): answering
// a remote notice forwards the answer to the origin AND marks the
// notice answered locally, so this daemon's watchers see the
// [answered] event and its questions list stops showing the notice
// as pending. Before the fix the forward happened but the local
// notice stayed pending forever and no answered event was emitted.
func TestAgentRemoteAnswerEmitsAnswered(t *testing.T) {
	dir := t.TempDir()
	qs := agent.NewQuestionStore(dir + "/questions")
	qs.Device = "dev-a"
	exec := &fakeAgentExec{sleepStarted: make(chan struct{}, 1)}
	runner, err := agent.NewRunner(dir, exec, nil, qs)
	if err != nil {
		t.Fatalf("agent.NewRunner: %v", err)
	}
	svc := NewAgentService(runner, qs)
	var forwarded struct {
		device, id, answer string
	}
	svc.RemoteAnswer = func(ctx context.Context, device, questionID, answer string) (string, error) {
		forwarded.device, forwarded.id, forwarded.answer = device, questionID, answer
		return answer, nil // origin accepted it (already normalized: text)
	}
	srv := New()
	srv.RegisterAgent(svc)
	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(httpSrv.Close)
	client := nexusv1connect.NewAgentServiceClient(httpSrv.Client(), httpSrv.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// A notice from another device arrives first.
	if _, err := client.NotifyQuestion(ctx, connect.NewRequest(&nexusv1.NotifyQuestionRequest{
		Question: &nexusv1.QuestionInfo{
			Id: "q-remote9", Question: "Proceed?", Kind: "text",
			Status: "pending", CreatedAtUnix: time.Now().Unix(), OriginDevice: "dev-b",
		},
	})); err != nil {
		t.Fatalf("NotifyQuestion: %v", err)
	}
	// Watch from now: the answered event must arrive on this stream.
	stream, err := client.WatchQuestions(ctx, connect.NewRequest(&nexusv1.WatchQuestionsRequest{}))
	if err != nil {
		t.Fatalf("WatchQuestions: %v", err)
	}
	// Answer it for the origin device.
	resp, err := client.AnswerQuestion(ctx, connect.NewRequest(&nexusv1.AnswerQuestionRequest{
		Device: "dev-b", QuestionId: "q-remote9", Answer: "yes, go",
	}))
	if err != nil {
		t.Fatalf("AnswerQuestion (remote): %v", err)
	}
	if resp.Msg.GetNormalizedAnswer() != "yes, go" || forwarded.device != "dev-b" || forwarded.id != "q-remote9" {
		t.Fatalf("forwarded = %+v, resp = %+v", forwarded, resp.Msg)
	}
	// The watch stream carries the answered event (replay may
	// deliver the notice first; skip to the answered event).
	deadline := time.Now().Add(10 * time.Second)
	var answered *nexusv1.WatchQuestionsResponse
	for answered == nil {
		if time.Now().After(deadline) {
			t.Fatal("watch stream never delivered the answered event for the remote notice")
		}
		if !stream.Receive() {
			t.Fatalf("watch stream ended: %v", stream.Err())
		}
		if stream.Msg().GetEvent() == "answered" {
			answered = stream.Msg()
		}
	}
	if answered.GetQuestion().GetId() != "q-remote9" || answered.GetQuestion().GetAnswer() != "yes, go" {
		t.Fatalf("answered event = %+v", answered)
	}
	// And the list shows the notice answered, not pending.
	list, err := client.ListQuestions(ctx, connect.NewRequest(&nexusv1.ListQuestionsRequest{}))
	if err != nil {
		t.Fatalf("ListQuestions: %v", err)
	}
	if len(list.Msg.Questions) != 1 || list.Msg.Questions[0].GetStatus() != "answered" {
		t.Fatalf("ListQuestions = %+v, want the notice answered", list.Msg.Questions)
	}
}
