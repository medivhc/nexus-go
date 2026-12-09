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

// Question kinds (R139). The kind decides the validation, nothing
// else: the answer is data, and the runtime never interprets it.
const (
	QuestionConfirm = "confirm"
	QuestionSingle  = "single"
	QuestionMulti   = "multi"
	QuestionText    = "text"
)

// Question is one ask_human question, persisted as a file so it
// survives a daemon restart and so `nexus agent answer` (a separate
// process) can answer it by writing the same file.
type Question struct {
	ID         string   `json:"id"`
	TaskID     string   `json:"task_id,omitempty"`
	Question   string   `json:"question"`
	Kind       string   `json:"kind"`
	Options    []string `json:"options,omitempty"`
	Status     string   `json:"status"` // pending | answered
	Answer     string   `json:"answer,omitempty"`
	CreatedAt  int64    `json:"created_at_unix"`
	AnsweredAt int64    `json:"answered_at_unix,omitempty"`
}

// QuestionStore holds pending questions and their waiters. The files
// live in <agent-dir>/questions/<qid>.json (0600, atomic rename).
// The daemon's Ask registers a waiter; a CLI answer writes the file
// and the Watch loop (1s poll) wakes the waiter. No new transport:
// the file is the mailbox, the same pattern sessions.json already
// uses for daemon/CLI state sharing.
type QuestionStore struct {
	Dir string
	// Logger, when non-nil, gets the ASK_HUMAN wake line (the V1
	// push: the daemon log plus `nexus agent questions`).
	Logger interface {
		Printf(format string, args ...any)
	}

	mu      sync.Mutex
	waiters map[string]chan string
}

// NewQuestionStore builds a store over dir, creating it.
func NewQuestionStore(dir string) *QuestionStore {
	return &QuestionStore{Dir: dir, waiters: map[string]chan string{}}
}

func (s *QuestionStore) logf(format string, args ...any) {
	if s.Logger != nil {
		s.Logger.Printf(format, args...)
	}
}

// ValidateQuestion checks kind/options before a question is asked:
// single/multi need options, confirm/text must not carry them
// (options on a confirm would be meaningless data).
func ValidateQuestion(kind string, options []string) error {
	switch kind {
	case QuestionConfirm, QuestionText:
		if len(options) > 0 {
			return fmt.Errorf("agent: %s questions take no options", kind)
		}
	case QuestionSingle, QuestionMulti:
		if len(options) == 0 {
			return fmt.Errorf("agent: %s questions need options", kind)
		}
	default:
		return fmt.Errorf("agent: unknown question kind %q (confirm | single | multi | text)", kind)
	}
	return nil
}

// ValidateAnswer checks an answer against the question's kind and
// options. It is the single validator for both the daemon-side
// Answer and the CLI's answer-file write, so the two can never
// disagree about what counts as an answer.
func ValidateAnswer(kind string, options []string, answer string) (string, error) {
	switch kind {
	case QuestionConfirm:
		switch strings.ToLower(strings.TrimSpace(answer)) {
		case "yes", "y", "true":
			return "yes", nil
		case "no", "n", "false":
			return "no", nil
		default:
			return "", fmt.Errorf("agent: confirm answer must be yes or no, got %q", answer)
		}
	case QuestionSingle:
		a := strings.TrimSpace(answer)
		for _, o := range options {
			if a == o {
				return a, nil
			}
		}
		return "", fmt.Errorf("agent: single answer must be one of [%s], got %q", strings.Join(options, ", "), answer)
	case QuestionMulti:
		parts := strings.Split(answer, ",")
		var out []string
		seen := map[string]bool{}
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			ok := false
			for _, o := range options {
				if p == o {
					ok = true
					break
				}
			}
			if !ok {
				return "", fmt.Errorf("agent: multi answer %q is not one of [%s]", p, strings.Join(options, ", "))
			}
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
		if len(out) == 0 {
			return "", fmt.Errorf("agent: multi answer must name at least one of [%s]", strings.Join(options, ", "))
		}
		return strings.Join(out, ","), nil
	case QuestionText:
		return answer, nil
	default:
		return "", fmt.Errorf("agent: unknown question kind %q", kind)
	}
}

func newQuestionID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("agent: new question id: %w", err)
	}
	return "q-" + hex.EncodeToString(b[:]), nil
}

func (s *QuestionStore) path(id string) string {
	return filepath.Join(s.Dir, id+".json")
}

func (s *QuestionStore) writeFile(q Question) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return fmt.Errorf("agent: create questions dir: %w", err)
	}
	return writeJSONFile(s.path(q.ID), q, 0o600)
}

func (s *QuestionStore) readFile(id string) (Question, error) {
	raw, err := os.ReadFile(s.path(id))
	if err != nil {
		if os.IsNotExist(err) {
			return Question{}, fmt.Errorf("agent: unknown question %q", id)
		}
		return Question{}, fmt.Errorf("agent: read question: %w", err)
	}
	var q Question
	if err := json.Unmarshal(raw, &q); err != nil {
		return Question{}, fmt.Errorf("agent: corrupt question file: %w", err)
	}
	return q, nil
}

// Ask records a question and blocks until it is answered or ctx
// ends. The question stays pending in its file when ctx ends (a
// human may still answer it later); the caller learns the wait
// ended, not that the question died.
func (s *QuestionStore) Ask(ctx context.Context, taskID, question, kind string, options []string) (string, error) {
	if err := ValidateQuestion(kind, options); err != nil {
		return "", err
	}
	if strings.TrimSpace(question) == "" {
		return "", fmt.Errorf("agent: question must not be empty")
	}
	id, err := newQuestionID()
	if err != nil {
		return "", err
	}
	q := Question{
		ID: id, TaskID: taskID, Question: question, Kind: kind,
		Options: options, Status: "pending", CreatedAt: time.Now().Unix(),
	}
	if err := s.writeFile(q); err != nil {
		return "", err
	}
	// The wake-up (V1): a daemon log line the owner can see, plus
	// the pending question in `nexus agent questions`. The question
	// file itself is the durable record.
	s.logf("ASK_HUMAN %s [%s] %s", id, kind, question)
	wait := make(chan string, 1)
	s.mu.Lock()
	s.waiters[id] = wait
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.waiters, id)
		s.mu.Unlock()
	}()
	// A racing answer: the file may already be answered (answered
	// between writeFile and the waiter registering — only possible
	// if something else answers within microseconds, but check
	// anyway instead of waiting forever).
	if cur, err := s.readFile(id); err == nil && cur.Status == "answered" {
		return cur.Answer, nil
	}
	select {
	case ans := <-wait:
		return ans, nil
	case <-ctx.Done():
		return "", fmt.Errorf("agent: question %s wait ended: %w", id, ctx.Err())
	}
}

// Answer validates and records an answer, waking a waiter if one is
// registered. Answering twice is an error: the first answer stands.
// It returns the normalized answer (confirm "y" -> "yes", ...).
func (s *QuestionStore) Answer(id, answer string) (string, error) {
	norm, err := AnswerFile(s.Dir, id, answer)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	if wait, ok := s.waiters[id]; ok {
		select {
		case wait <- norm:
		default:
		}
	}
	s.mu.Unlock()
	return norm, nil
}

// AnswerFile is the file-level answer used by both the daemon store
// and the CLI (`nexus agent answer` runs in another process and
// cannot call QuestionStore.Answer). It reads the question, validates
// the answer against its kind, and atomically rewrites the file as
// answered. It returns the normalized answer.
func AnswerFile(dir, id, answer string) (string, error) {
	path := filepath.Join(dir, id+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("agent: unknown question %q", id)
		}
		return "", fmt.Errorf("agent: read question: %w", err)
	}
	var q Question
	if err := json.Unmarshal(raw, &q); err != nil {
		return "", fmt.Errorf("agent: corrupt question file: %w", err)
	}
	if q.Status == "answered" {
		return "", fmt.Errorf("agent: question %q was already answered", id)
	}
	norm, err := ValidateAnswer(q.Kind, q.Options, answer)
	if err != nil {
		return "", err
	}
	q.Status = "answered"
	q.Answer = norm
	q.AnsweredAt = time.Now().Unix()
	if err := writeJSONFile(path, q, 0o600); err != nil {
		return "", err
	}
	return norm, nil
}

// List returns all questions, pending first, newest first within
// each group.
func (s *QuestionStore) List() ([]Question, error) {
	return ListQuestions(s.Dir)
}

// ListQuestions reads a questions directory. It is exported for the
// CLI, which lists from the daemon's directory directly.
func ListQuestions(dir string) ([]Question, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("agent: list questions: %w", err)
	}
	var out []Question
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var q Question
		if err := json.Unmarshal(raw, &q); err != nil {
			continue
		}
		out = append(out, q)
	}
	// Pending first, then newest first.
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			pi, pj := 0, 0
			if out[i].Status != "pending" {
				pi = 1
			}
			if out[j].Status != "pending" {
				pj = 1
			}
			if pj < pi || (pj == pi && out[j].CreatedAt > out[i].CreatedAt) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out, nil
}

// Watch polls the questions directory and wakes waiters whose
// question file was answered by another process (the CLI). It runs
// until ctx ends; the daemon starts it once.
func (s *QuestionStore) Watch(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.pollOnce()
		}
	}
}

func (s *QuestionStore) pollOnce() {
	qs, err := s.List()
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, q := range qs {
		if q.Status != "answered" {
			continue
		}
		if wait, ok := s.waiters[q.ID]; ok {
			select {
			case wait <- q.Answer:
			default:
			}
			delete(s.waiters, q.ID)
		}
	}
}
