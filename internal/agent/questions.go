package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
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
	// OriginDevice names the device that asked (I5 C1, m8 push).
	// Remote is true when this daemon only holds a notice of a
	// question owned by another daemon: answering dials
	// AnswerQuestion there, it never writes a local file.
	OriginDevice string `json:"origin_device,omitempty"`
	Remote       bool   `json:"remote,omitempty"`
}

// QuestionEvent is one push event for WatchQuestions subscribers
// (I5 C1, m8): asked (a question was just asked here), notice (a
// question was asked on another device), answered (it got an
// answer, wherever the answer was given).
type QuestionEvent struct {
	Question Question
	Event    string // asked | answered | notice
}

// QuestionStore holds pending questions and their waiters. The files
// live in <agent-dir>/questions/<qid>.json (0600, atomic rename).
// The daemon's Ask registers a waiter; a CLI answer writes the file
// and the Watch loop (1s poll) wakes the waiter. No new transport:
// the file is the mailbox, the same pattern sessions.json already
// uses for daemon/CLI state sharing.
//
// Push (I5 C1, m8): Ask also fans out to live subscribers
// (Subscribe) and to the OnAsk hook (the daemon pushes the question
// to roster members over the QUIC control plane); NoteRemote records
// a question asked elsewhere and fans it out the same way. A slow
// subscriber never blocks the asker: event delivery is non-blocking
// and a subscriber that falls behind re-lists.
type QuestionStore struct {
	Dir string
	// Device names this daemon's device; Ask stamps it on the
	// question as OriginDevice. Empty means "unknown device".
	Device string
	// Logger, when non-nil, gets the ASK_HUMAN wake line (the V1
	// push: the daemon log plus `nexus agent questions`).
	Logger interface {
		Printf(format string, args ...any)
	}
	// OnAsk, when non-nil, is called for every question Ask records
	// (in its own goroutine — it must not block). The daemon wires
	// the roster push here.
	OnAsk func(q Question)
	// OnAnswered, when non-nil, is called for every answer (same
	// contract as OnAsk).
	OnAnswered func(q Question)

	mu           sync.Mutex
	waiters      map[string]chan string
	subs         map[*questionSub]struct{}
	remote       map[string]Question // notices of remote questions, by id
	seenAnswered map[string]bool     // answered events already broadcast, by id
}

type questionSub struct {
	ch chan QuestionEvent
}

// NewQuestionStore builds a store over dir, creating it.
func NewQuestionStore(dir string) *QuestionStore {
	return &QuestionStore{
		Dir:          dir,
		waiters:      map[string]chan string{},
		subs:         map[*questionSub]struct{}{},
		remote:       map[string]Question{},
		seenAnswered: map[string]bool{},
	}
}

// emit fans one event out to live subscribers (non-blocking: a slow
// subscriber misses live events and re-lists instead of stalling
// the asker). Callers hold no lock.
func (s *QuestionStore) emit(ev QuestionEvent) {
	s.mu.Lock()
	subs := make([]*questionSub, 0, len(s.subs))
	for sub := range s.subs {
		subs = append(subs, sub)
	}
	s.mu.Unlock()
	for _, sub := range subs {
		select {
		case sub.ch <- ev:
		default:
		}
	}
}

// emitAnswered broadcasts an answered event once per question id:
// Ask's Answer path and the Watch poll can both observe the same
// answer, and subscribers must not see it twice.
func (s *QuestionStore) emitAnswered(q Question) {
	s.mu.Lock()
	if s.seenAnswered[q.ID] {
		s.mu.Unlock()
		return
	}
	s.seenAnswered[q.ID] = true
	s.mu.Unlock()
	s.emit(QuestionEvent{Question: q, Event: "answered"})
	if s.OnAnswered != nil {
		go s.OnAnswered(q)
	}
}

// Subscribe returns a channel that first replays every currently
// pending question (owned as "asked", remote notices as "notice"),
// then streams live events. Cancel unsubscribes. The channel is
// buffered; a subscriber that does not keep up misses live events
// (it re-lists) rather than blocking the asker.
func (s *QuestionStore) Subscribe() (<-chan QuestionEvent, func()) {
	sub := &questionSub{ch: make(chan QuestionEvent, 64)}
	s.mu.Lock()
	s.subs[sub] = struct{}{}
	s.mu.Unlock()
	pending, _ := s.ListAll()
	go func() {
		for _, q := range pending {
			if q.Status != "pending" {
				continue
			}
			ev := "asked"
			if q.Remote {
				ev = "notice"
			}
			select {
			case sub.ch <- QuestionEvent{Question: q, Event: ev}:
			default:
			}
		}
	}()
	cancel := func() {
		s.mu.Lock()
		delete(s.subs, sub)
		s.mu.Unlock()
	}
	return sub.ch, cancel
}

// NoteRemote records a question asked on another device (m8 push):
// it is kept in memory only — the question lives on the asking
// daemon, and a restart here loses the notice (the owner re-asks,
// or the question is still listed on the origin). The notice is
// fanned out to live subscribers and logged like a local ask.
func (s *QuestionStore) NoteRemote(q Question, originDevice string) error {
	if err := ValidateQuestion(q.Kind, q.Options); err != nil {
		return err
	}
	if strings.TrimSpace(q.Question) == "" {
		return fmt.Errorf("agent: question must not be empty")
	}
	if q.ID == "" {
		return fmt.Errorf("agent: remote question needs an id")
	}
	q.Remote = true
	q.OriginDevice = originDevice
	if q.Status == "" {
		q.Status = "pending"
	}
	s.mu.Lock()
	s.remote[q.ID] = q
	s.mu.Unlock()
	s.logf("ASK_HUMAN %s [%s] (from %s) %s", q.ID, q.Kind, originDevice, q.Question)
	s.emit(QuestionEvent{Question: q, Event: "notice"})
	return nil
}

// NoteAnswered marks a remote notice answered (m8 push): the
// answer was given on this daemon and forwarded to the origin,
// which owns the question and wakes its waiter. The notice stays
// listed as answered, and live WatchQuestions subscribers get the
// [answered] event — without this the answering side never saw
// its own answer land (M2: `agent watch` printed no [answered]
// line after a remote answer, and `agent questions` kept the
// notice pending forever). Unknown ids and already-answered
// notices are no-ops.
func (s *QuestionStore) NoteAnswered(id, answer string) {
	s.mu.Lock()
	q, ok := s.remote[id]
	if !ok || q.Status == "answered" {
		s.mu.Unlock()
		return
	}
	q.Status = "answered"
	q.Answer = answer
	q.AnsweredAt = time.Now().Unix()
	s.remote[id] = q
	s.mu.Unlock()
	s.emitAnswered(q)
}

// ListAll returns owned questions (from the files) plus remote
// notices, pending first, newest first within each group.
func (s *QuestionStore) ListAll() ([]Question, error) {
	owned, err := s.List()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	remote := make([]Question, 0, len(s.remote))
	for _, q := range s.remote {
		remote = append(remote, q)
	}
	s.mu.Unlock()
	out := append(owned, remote...)
	sort.Slice(out, func(i, j int) bool {
		pi, pj := 0, 0
		if out[i].Status != "pending" {
			pi = 1
		}
		if out[j].Status != "pending" {
			pj = 1
		}
		if pi != pj {
			return pi < pj
		}
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out, nil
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
		OriginDevice: s.Device,
	}
	if err := s.writeFile(q); err != nil {
		return "", err
	}
	// The wake-up (V1): a daemon log line the owner can see, plus
	// the pending question in `nexus agent questions`. The question
	// file itself is the durable record.
	s.logf("ASK_HUMAN %s [%s] %s", id, kind, question)
	// Push (I5 C1, m8): live subscribers hear it at once, and the
	// OnAsk hook pushes it to the owner's other devices. Neither
	// blocks the asker.
	s.emit(QuestionEvent{Question: q, Event: "asked"})
	if s.OnAsk != nil {
		go s.OnAsk(q)
	}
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
	// The answered event goes to live subscribers (once per id —
	// the Watch poll may observe the same file later).
	if q, rerr := s.readFile(id); rerr == nil {
		s.emitAnswered(q)
	}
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
		// An answer written by another process (the CLI file path)
		// still reaches live subscribers — once per id.
		if !s.seenAnswered[q.ID] {
			s.seenAnswered[q.ID] = true
			qq := q
			go s.emit(QuestionEvent{Question: qq, Event: "answered"})
			if s.OnAnswered != nil {
				go s.OnAnswered(qq)
			}
		}
	}
}
