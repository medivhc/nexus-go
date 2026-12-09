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
