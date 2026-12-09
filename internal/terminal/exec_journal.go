package terminal

// Exec journal (§8.1 fix): the server-side record that makes a remote
// exec resumable across a dead path.
//
// A remote exec used to be a single 0x02 stream: when the stream died
// the server killed the command (write error -> cancelExec) and the
// client reported "outcome unknown". Under silent one-way loss
// (INPUT-DROP) the stream dies with no warning and the command's
// output is lost with it. The journal decouples the exec from any one
// stream, the same way a session's scrollback decouples a terminal
// session:
//
//   - the executor's output callback appends to the journal only; it
//     never writes to the wire, so a dead stream cannot kill the
//     command;
//   - each attached handler (the first "exec" stream, or a later
//     "resume-exec" stream) replays the journal from the client's
//     offset and then forwards live chunks until the exec finishes;
//   - chunks carry one global seq across both lanes (arrival order),
//     exactly like session scrollback, so a resuming client trims
//     overlap and jumps gaps the same way the attach pump does;
//   - when no handler is attached and the exec is still running, a
//     grace timer runs; if nobody resumes within execResumeGrace the
//     exec is cancelled, so an abandoned exec cannot run forever.
//     An explicit "cancel" frame still kills at once (see
//     watchExecClient): the grace only covers a client that may be
//     re-dialing, never a client that said it gave up.
//
// The journal is in-memory only and lives for one daemon lifetime: a
// daemon restart ends the exec, like it ends sessions' processes.
// Its bytes are capped (maxExecJournalBytes, oldest evicted first);
// a client that resumes past an eviction sees a seq gap and jumps,
// marking the result truncated — the same contract as session
// scrollback eviction.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

// maxExecJournalBytes caps one exec's journaled output (both lanes).
// Past it the oldest chunks are evicted; a resuming client sees a
// seq gap and jumps forward. 1 MiB matches the per-stream result cap
// (MaxExecOutputBytes): an exec whose output fits the result fits the
// journal, so the common case replays exactly.
const maxExecJournalBytes = MaxExecOutputBytes

// execJournal is one remote exec's journaled output plus its lifecycle.
type execJournal struct {
	mu       sync.Mutex
	id       string
	chunks   []chunk
	bytes    int64
	seq      int64 // next chunk's absolute offset
	done     bool
	res      ExecResult
	err      error // executor error: handlers report it, not a result
	notify   chan struct{}
	doneCh   chan struct{}
	cancel   context.CancelFunc
	attached int
	grace    *time.Timer
	// graceDur is the resume grace captured when the journal was
	// created (the Manager's resumeGrace at the time): detach arms
	// the timer with it, and the removal delay uses it too, so a
	// later change to the Manager cannot move a running exec's
	// deadline.
	graceDur time.Duration
	removed  bool
}

// newExecJournal returns an empty journal for id, with the resume
// grace it will enforce.
func newExecJournal(id string, graceDur time.Duration) *execJournal {
	return &execJournal{
		id:       id,
		graceDur: graceDur,
		notify:   make(chan struct{}, 1),
		doneCh:   make(chan struct{}),
	}
}

// newExecID returns a fresh exec id: 16 random bytes, hex. The client
// chooses it and sends it in the "exec" frame; it is the resume key,
// so it must be unguessable enough that another member cannot resume
// someone else's exec by guessing (membership is already required to
// open a 0x02 stream at all, and the id is never logged).
func newExecID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// rand.Read essentially never fails; fall back to time so an
		// exec id is still unique rather than failing the exec.
		return hex.EncodeToString([]byte(time.Now().Format(time.RFC3339Nano)))
	}
	return hex.EncodeToString(b[:])
}

// append records output on one lane, split at OutputChunkBytes, stamped
// with the global seq. It never blocks: a slow client is the handler's
// problem (it drains at its own pace), not the executor's. Eviction
// drops the oldest chunks first; the seq space never rewinds.
func (j *execJournal) append(stream string, data []byte) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for off := 0; off < len(data); off += OutputChunkBytes {
		end := off + OutputChunkBytes
		if end > len(data) {
			end = len(data)
		}
		part := data[off:end]
		c := chunk{Stream: stream, Seq: j.seq, Data: part}
		j.seq += int64(len(part))
		j.chunks = append(j.chunks, c)
		j.bytes += int64(len(part))
		for len(j.chunks) > 0 && j.bytes > maxExecJournalBytes {
			j.bytes -= int64(len(j.chunks[0].Data))
			j.chunks = j.chunks[1:]
		}
	}
	j.signalLocked()
}

// signalLocked wakes one waiter. Coalesced: a waiter drains everything
// available, so one token per burst is enough.
func (j *execJournal) signalLocked() {
	select {
	case j.notify <- struct{}{}:
	default:
	}
}

// snapshot returns the journaled chunks at or after from (the first
// chunk may straddle from; the caller trims it), plus the done state.
// The returned chunks share the journal's backing slices; the caller
// must not mutate them.
func (j *execJournal) snapshot(from int64) (chunks []chunk, done bool, res ExecResult, err error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, c := range j.chunks {
		if c.Seq+int64(len(c.Data)) > from {
			chunks = append(chunks, c)
		}
	}
	return chunks, j.done, j.res, j.err
}

// waitCh is the wakeup channel: signalled on append and on finish.
func (j *execJournal) waitCh() <-chan struct{} { return j.notify }

// doneChan closes when the exec finishes (result or executor error).
func (j *execJournal) doneChan() <-chan struct{} { return j.doneCh }

// finish records the exec's outcome and wakes every waiter. It is
// idempotent: the first call wins (the exec goroutine and the grace
// kill race to end the exec).
func (j *execJournal) finish(res ExecResult, err error) {
	j.mu.Lock()
	if j.done {
		j.mu.Unlock()
		return
	}
	j.done = true
	j.res = res
	j.err = err
	close(j.doneCh)
	j.signalLocked()
	j.mu.Unlock()
}

// setCancel records how to stop the running exec. Called once by the
// handler that started it.
func (j *execJournal) setCancel(cancel context.CancelFunc) {
	j.mu.Lock()
	j.cancel = cancel
	j.mu.Unlock()
}

// attach records a handler serving this exec on a live stream: the
// grace timer stops while anyone is attached.
func (j *execJournal) attach() {
	j.mu.Lock()
	j.attached++
	if j.grace != nil {
		j.grace.Stop()
		j.grace = nil
	}
	j.mu.Unlock()
}

// detach records a handler leaving. When the last handler leaves and
// the exec is still running, the grace timer starts: resume within
// execResumeGrace, or the exec is cancelled.
func (j *execJournal) detach() {
	j.mu.Lock()
	if j.attached > 0 {
		j.attached--
	}
	if j.attached == 0 && !j.done && j.grace == nil {
		cancel := j.cancel
		j.grace = time.AfterFunc(j.graceDur, func() {
			if cancel != nil {
				cancel()
			}
		})
	}
	j.mu.Unlock()
}

// execJournalFor returns the journal for id, creating it when new.
// The second return reports whether it was created here. Creating
// past MaxExecJournals is an error, not a new journal: exec ids are
// client-chosen, so an unbounded map is a memory lever for any
// member (m6, fix-i4-review1). An existing id is returned regardless
// of the cap (a resume must never be refused for being over it).
func (m *Manager) execJournalFor(id string) (*execJournal, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.execJournals == nil {
		m.execJournals = map[string]*execJournal{}
	}
	if j, ok := m.execJournals[id]; ok {
		return j, false, nil
	}
	if len(m.execJournals) >= MaxExecJournals {
		return nil, false, fmt.Errorf("terminal: too many concurrent execs (%d max)", MaxExecJournals)
	}
	j := newExecJournal(id, m.resumeGrace())
	m.execJournals[id] = j
	return j, true, nil
}

// execJournalGet returns the journal for id, if one is still held.
func (m *Manager) execJournalGet(id string) (*execJournal, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.execJournals[id]
	return j, ok
}

// dropExecJournal forgets id. Handlers holding the journal keep
// working on it; a later resume for a forgotten id is refused as
// "unknown exec".
func (m *Manager) dropExecJournal(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.execJournals, id)
}

// scheduleExecJournalRemoval forgets the journal `after` (the
// journal's own grace) once it finishes, so a late resume (client
// still re-dialing when the exec ended) still finds it, but a
// finished exec does not linger.
func (m *Manager) scheduleExecJournalRemoval(id string, after time.Duration) {
	time.AfterFunc(after, func() { m.dropExecJournal(id) })
}
