package observe

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Envelope is one recorded event: its type plus the event itself.
// The JSON-lines sink writes one envelope per line; the in-memory
// ring holds the same envelopes for inspection.
type Envelope struct {
	Type  string    `json:"type"`
	At    time.Time `json:"at"`
	Event any       `json:"event"`
}

// DefaultRingCap is how many recent envelopes the in-memory ring
// keeps. Old events age out of memory; the file sink (when wired)
// is the durable record.
const DefaultRingCap = 1024

// Recorder implements Observe: it redacts free-text fields, appends
// an envelope to the ring, and writes one JSON line per event to the
// sink (nil sink = memory only). All methods are safe for concurrent
// use; a slow or failing sink never blocks or fails the caller.
type Recorder struct {
	mu   sync.Mutex
	ring []Envelope
	cap  int
	sink io.Writer
}

// NewRecorder builds a Recorder. sink may be nil (memory only);
// cap <= 0 means DefaultRingCap.
func NewRecorder(sink io.Writer, cap int) *Recorder {
	if cap <= 0 {
		cap = DefaultRingCap
	}
	return &Recorder{cap: cap, sink: sink}
}

func (r *Recorder) record(typ string, at time.Time, ev any) {
	env := Envelope{Type: typ, At: at, Event: ev}
	r.mu.Lock()
	r.ring = append(r.ring, env)
	if len(r.ring) > r.cap {
		r.ring = append([]Envelope(nil), r.ring[len(r.ring)-r.cap:]...)
	}
	sink := r.sink
	r.mu.Unlock()
	if sink == nil {
		return
	}
	// Best-effort: a sink failure must never fail the observed
	// operation. Errors are swallowed, not logged (there is no
	// logger here by design — observe is the bottom layer).
	line, err := json.Marshal(env)
	if err != nil {
		return
	}
	_, _ = sink.Write(append(line, '\n'))
}

// Events returns a copy of the ring, oldest first.
func (r *Recorder) Events() []Envelope {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Envelope(nil), r.ring...)
}

// EventsOf returns the ring filtered to one type, oldest first.
func (r *Recorder) EventsOf(typ string) []Envelope {
	var out []Envelope
	for _, e := range r.Events() {
		if e.Type == typ {
			out = append(out, e)
		}
	}
	return out
}

// --- Observe implementation: every free-text field is redacted at
// record time, so a call site forwarding an error string cannot leak
// a secret into the record. Structured fields (peer IDs, names,
// addresses, ports) pass through: they are routing metadata.

func (r *Recorder) Connection(ev ConnectionEvent) {
	ev.Error = Redact(ev.Error)
	r.record("connection", ev.At, ev)
}

func (r *Recorder) RouteDecision(ev RouteDecision) {
	ev.Reason = Redact(ev.Reason)
	r.record("route-decision", ev.At, ev)
}

func (r *Recorder) RuleChange(ev RuleChange) {
	ev.Summary = Redact(ev.Summary)
	r.record("rule-change", ev.At, ev)
}

func (r *Recorder) TaskStart(ev TaskEvent) {
	ev.Name = Redact(ev.Name)
	r.record("task-start", ev.At, ev)
}

func (r *Recorder) TaskEnd(ev TaskEvent) {
	ev.Name = Redact(ev.Name)
	r.record("task-end", ev.At, ev)
}

func (r *Recorder) ServiceHealth(ev ServiceHealthEvent) {
	r.record("service-health", ev.At, ev)
}

func (r *Recorder) DNS(ev DNSEvent) {
	ev.Error = Redact(ev.Error)
	r.record("dns", ev.At, ev)
}

// --- File sink with rotation ---

// DefaultFileMaxBytes caps one connections.jsonl file at 8 MiB; the
// rotated copy keeps one generation (.1). Connection records are
// small and the daemon is long-lived, so an unbounded file would be
// a slow disk leak; rotation keeps the durable record bounded.
const DefaultFileMaxBytes = 8 << 20

// FileSink is an io.Writer appending JSON lines to path, rotating to
// path+".1" when the file would exceed maxBytes. It is safe for
// concurrent use.
type FileSink struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	f        *os.File
	size     int64
}

// NewFileSink opens (creating) path for append. A failure to open
// returns an error; the caller falls back to a memory-only Recorder
// and must not fail daemon start over it.
func NewFileSink(path string, maxBytes int64) (*FileSink, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultFileMaxBytes
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, fmt.Errorf("observe: open sink %s: %w", path, err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("observe: stat sink %s: %w", path, err)
	}
	return &FileSink{path: path, maxBytes: maxBytes, f: f, size: st.Size()}, nil
}

// Write appends p (one JSON line) to the file, rotating first when
// the write would exceed the cap.
func (s *FileSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return 0, fmt.Errorf("observe: sink closed")
	}
	if s.size+int64(len(p)) > s.maxBytes {
		if err := s.rotateLocked(); err != nil {
			// Rotation failed: keep appending rather than drop the
			// record — a large file is better than a lost one.
			_ = err
		}
	}
	n, err := s.f.Write(p)
	s.size += int64(n)
	return n, err
}

// Close closes the sink file.
func (s *FileSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return nil
	}
	err := s.f.Close()
	s.f = nil
	return err
}

func (s *FileSink) rotateLocked() error {
	if err := s.f.Close(); err != nil {
		return err
	}
	// Best-effort: a stale .1 is replaced, never fatal.
	_ = os.Rename(s.path, s.path+".1")
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		// Reopen for append on the old file so records keep flowing.
		f2, err2 := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err2 != nil {
			s.f = nil
			return err
		}
		s.f = f2
		st, _ := f2.Stat()
		if st != nil {
			s.size = st.Size()
		}
		return err
	}
	s.f = f
	s.size = 0
	return nil
}
