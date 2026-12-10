package agent

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAskHumanAllFourKinds(t *testing.T) {
	qs := NewQuestionStore(filepath.Join(t.TempDir(), "questions"))
	cases := []struct {
		kind    string
		options []string
		answer  string
		want    string
	}{
		{QuestionConfirm, nil, "yes", "yes"},
		{QuestionSingle, []string{"alpha", "beta"}, "beta", "beta"},
		{QuestionMulti, []string{"a", "b", "c"}, "c,a", "c,a"},
		{QuestionText, nil, "some free text", "some free text"},
	}
	for _, c := range cases {
		// Ask in a goroutine: it blocks until answered.
		ansCh := make(chan string, 1)
		errCh := make(chan error, 1)
		go func() {
			ans, err := qs.Ask(context.Background(), "task-x", "test question?", c.kind, c.options)
			if err != nil {
				errCh <- err
				return
			}
			ansCh <- ans
		}()
		// Find the pending question and answer it through the
		// file-level path (the same path the CLI uses).
		var qid string
		deadline := time.Now().Add(10 * time.Second)
		for qid == "" {
			if time.Now().After(deadline) {
				t.Fatalf("kind %s: question never appeared", c.kind)
			}
			qs, err := qs.List()
			if err != nil {
				t.Fatal(err)
			}
			for _, q := range qs {
				if q.Status == "pending" {
					qid = q.ID
				}
			}
			if qid == "" {
				time.Sleep(50 * time.Millisecond)
			}
		}
		// The watcher is what wakes an Ask whose answer lands via
		// the file (CLI path): run it while we wait.
		ctx, cancel := context.WithCancel(context.Background())
		go qs.Watch(ctx)
		if _, err := AnswerFile(qs.Dir, qid, c.answer); err != nil {
			cancel()
			t.Fatalf("kind %s: answer: %v", c.kind, err)
		}
		select {
		case ans := <-ansCh:
			if ans != c.want {
				t.Fatalf("kind %s: answer = %q, want %q", c.kind, ans, c.want)
			}
		case err := <-errCh:
			t.Fatalf("kind %s: ask: %v", c.kind, err)
		case <-time.After(10 * time.Second):
			t.Fatalf("kind %s: answer never woke the waiter", c.kind)
		}
		cancel()
	}
}

func TestAskHumanValidation(t *testing.T) {
	// Bad answers are rejected, never stored.
	if _, err := ValidateAnswer(QuestionConfirm, nil, "maybe"); err == nil {
		t.Fatal("confirm accepted 'maybe'")
	}
	if _, err := ValidateAnswer(QuestionSingle, []string{"a", "b"}, "c"); err == nil {
		t.Fatal("single accepted an option that was not offered")
	}
	if _, err := ValidateAnswer(QuestionMulti, []string{"a", "b"}, "a,c"); err == nil {
		t.Fatal("multi accepted an option that was not offered")
	}
	if _, err := ValidateAnswer(QuestionMulti, []string{"a", "b"}, ""); err == nil {
		t.Fatal("multi accepted an empty answer")
	}
	if err := ValidateQuestion(QuestionSingle, nil); err == nil {
		t.Fatal("single without options was accepted")
	}
	if err := ValidateQuestion("weird", nil); err == nil {
		t.Fatal("unknown kind was accepted")
	}
	if err := ValidateQuestion(QuestionConfirm, []string{"x"}); err == nil {
		t.Fatal("confirm with options was accepted")
	}
}

func TestAnswerTwiceRejected(t *testing.T) {
	qs := NewQuestionStore(filepath.Join(t.TempDir(), "questions"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go qs.Watch(ctx)
	ansCh := make(chan string, 1)
	go func() {
		ans, _ := qs.Ask(context.Background(), "", "ship?", QuestionConfirm, nil)
		ansCh <- ans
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
	norm, err := qs.Answer(qid, "yes")
	if err != nil {
		t.Fatal(err)
	}
	if norm != "yes" {
		t.Fatalf("Answer returned %q, want yes (normalized)", norm)
	}
	if _, err := qs.Answer(qid, "no"); err == nil || !strings.Contains(err.Error(), "already answered") {
		t.Fatalf("second answer err = %v, want already-answered", err)
	}
	select {
	case ans := <-ansCh:
		if ans != "yes" {
			t.Fatalf("answer = %q, want yes", ans)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("first answer never arrived")
	}
}

func TestAskHumanToolStepBlocksTask(t *testing.T) {
	// A task with an ask_human step waits for the owner's answer,
	// then finishes with the answer in its transcript.
	r := newTestRunner(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Questions.Watch(ctx)
	id, err := r.Submit(context.Background(), Task{
		Goal:  "tool:ask_human {\"kind\": \"single\", \"question\": \"Go?\", \"options\": [\"yes\", \"no\"]}",
		Tools: []ToolRef{ToolAskHuman},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Answer the pending question through the file path.
	var qid string
	deadline := time.Now().Add(10 * time.Second)
	for qid == "" {
		if time.Now().After(deadline) {
			t.Fatal("question never appeared")
		}
		list, _ := r.Questions.List()
		for _, q := range list {
			if q.Status == "pending" {
				qid = q.ID
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := AnswerFile(r.Questions.Dir, qid, "yes"); err != nil {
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
	if !strings.Contains(sum.Transcript, "yes") {
		t.Fatalf("transcript %q misses the answer", sum.Transcript)
	}
}

// TestQuestionPushSubscribe covers the m8 push (I5 C1): a subscriber
// hears a question the moment it is asked (no polling), hears the
// answer once, and hears a remote notice from another device.
func TestQuestionPushSubscribe(t *testing.T) {
	qs := NewQuestionStore(filepath.Join(t.TempDir(), "questions"))
	qs.Device = "dev-a"
	ch, cancel := qs.Subscribe()
	defer cancel()

	// Ask in a goroutine: it blocks until answered.
	ansCh := make(chan string, 1)
	go func() {
		ans, err := qs.Ask(context.Background(), "task-x", "Ship it?", QuestionConfirm, nil)
		if err == nil {
			ansCh <- ans
		}
	}()
	// The subscriber hears "asked" without polling.
	var asked QuestionEvent
	select {
	case asked = <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("subscriber never heard the question")
	}
	if asked.Event != "asked" || asked.Question.Question != "Ship it?" || asked.Question.OriginDevice != "dev-a" {
		t.Fatalf("asked event = %+v", asked)
	}
	// Answering wakes the asker and emits "answered" once.
	if _, err := qs.Answer(asked.Question.ID, "yes"); err != nil {
		t.Fatal(err)
	}
	select {
	case ans := <-ansCh:
		if ans != "yes" {
			t.Fatalf("answer = %q, want yes", ans)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("answer never woke the asker")
	}
	var answered QuestionEvent
	select {
	case answered = <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("subscriber never heard the answer")
	}
	if answered.Event != "answered" || answered.Question.ID != asked.Question.ID {
		t.Fatalf("answered event = %+v", answered)
	}
	// A late subscriber replays nothing pending (the question is
	// answered) — but a remote notice is replayed as "notice".
	if err := qs.NoteRemote(Question{
		ID: "q-remote1", Question: "From elsewhere?", Kind: QuestionText,
		Options: nil, Status: "pending", CreatedAt: time.Now().Unix(),
	}, "dev-b"); err != nil {
		t.Fatal(err)
	}
	var notice QuestionEvent
	select {
	case notice = <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("subscriber never heard the remote notice")
	}
	if notice.Event != "notice" || !notice.Question.Remote || notice.Question.OriginDevice != "dev-b" {
		t.Fatalf("notice event = %+v", notice)
	}
	ch2, cancel2 := qs.Subscribe()
	defer cancel2()
	select {
	case ev := <-ch2:
		if ev.Event != "notice" || ev.Question.ID != "q-remote1" {
			t.Fatalf("replay event = %+v, want the remote notice", ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("late subscriber never got the replay")
	}
	// ListAll merges owned + remote, pending first.
	all, err := qs.ListAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || all[0].ID != "q-remote1" {
		t.Fatalf("ListAll = %v, want the remote notice first", all)
	}
}

func TestQuestionNoteRemoteValidation(t *testing.T) {
	qs := NewQuestionStore(filepath.Join(t.TempDir(), "questions"))
	if err := qs.NoteRemote(Question{ID: "q-x", Question: "?", Kind: "weird"}, "dev-b"); err == nil {
		t.Fatal("remote notice with a bad kind was accepted")
	}
	if err := qs.NoteRemote(Question{Question: "?", Kind: QuestionText}, "dev-b"); err == nil {
		t.Fatal("remote notice without an id was accepted")
	}
}

// TestQuestionNoteAnswered (I5 fix waveC, M2): answering a remote
// notice on this daemon (the answer is forwarded to the origin)
// must mark the notice answered locally and emit the [answered]
// event to live subscribers. Before the fix the notice stayed
// pending forever and `agent watch` on the answering side never
// printed the answer.
func TestQuestionNoteAnswered(t *testing.T) {
	qs := NewQuestionStore(filepath.Join(t.TempDir(), "questions"))
	qs.Device = "dev-a"
	ch, cancel := qs.Subscribe()
	defer cancel()
	if err := qs.NoteRemote(Question{
		ID: "q-remote1", Question: "From elsewhere?", Kind: QuestionText,
		Options: nil, Status: "pending", CreatedAt: time.Now().Unix(),
	}, "dev-b"); err != nil {
		t.Fatal(err)
	}
	// Drain the notice event.
	select {
	case ev := <-ch:
		if ev.Event != "notice" {
			t.Fatalf("first event = %q, want notice", ev.Event)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("subscriber never heard the remote notice")
	}
	qs.NoteAnswered("q-remote1", "the answer")
	var answered QuestionEvent
	select {
	case answered = <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("subscriber never heard the answer to the remote notice")
	}
	if answered.Event != "answered" || answered.Question.ID != "q-remote1" || answered.Question.Answer != "the answer" {
		t.Fatalf("answered event = %+v", answered)
	}
	// ListAll shows the notice as answered (not pending).
	all, err := qs.ListAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].Status != "answered" || all[0].Answer != "the answer" {
		t.Fatalf("ListAll = %+v, want the notice answered", all)
	}
	// Re-answering is a no-op: no second event.
	qs.NoteAnswered("q-remote1", "again")
	select {
	case ev := <-ch:
		t.Fatalf("second NoteAnswered emitted %+v, want silence", ev)
	case <-time.After(200 * time.Millisecond):
	}
	// Unknown ids are no-ops.
	qs.NoteAnswered("q-nope", "x")
}
