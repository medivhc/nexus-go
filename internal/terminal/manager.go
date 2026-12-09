package terminal

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/observe"
)

// Manager owns terminal sessions in one daemon: local sessions (the
// process runs here, in a pty) and remote refs (the process runs on
// another daemon; this Manager only remembers where). All state that
// must survive a daemon restart lives in sessions.json (see store.go).
type Manager struct {
	// Dir is the state directory holding sessions.json.
	Dir string
	// SelfName is this device's roster name; SelfPeer is its PeerID.
	SelfName core.NodeID
	SelfPeer core.PeerID
	// Roster resolves device names and checks membership/revocation.
	Roster Roster
	// Executor runs local commands (pty sessions, piped Exec).
	Executor Executor
	// Dialer dials remote peers for terminal exchanges. Nil means
	// "no remote devices" — remote Open/Attach/Exec fail clearly.
	Dialer *Dialer
	// Logger, if non-nil, receives one line per session lifecycle event.
	Logger interface {
		Printf(format string, args ...any)
	}
	// Observe, when set, receives M12 task events: TaskStart when a
	// session opens, TaskEnd when its process exits (M12). The
	// command is redacted before it is recorded. Nil means no
	// observation. Agent tasks (M9) call the same two methods with
	// Kind "agent-task".
	Observe observe.Observe

	mu       sync.Mutex
	sessions map[string]*session
	dirty    bool
	lastSave time.Time
	closed   bool
	// loadFailed is set when Load cannot read sessions.json (corrupt
	// file). While it is set, Save refuses to write: persisting the
	// (empty) in-memory state would overwrite the corrupt file and
	// destroy whatever is recoverable in it. The daemon keeps
	// running with no sessions; the operator fixes or moves the
	// file and restarts. See Load/Save.
	loadFailed bool
}

// observe returns the M12 observer, or the Nop when none is wired.
func (m *Manager) observe() observe.Observe {
	return observe.OrNop(m.Observe)
}

func (m *Manager) logf(format string, args ...any) {
	if m.Logger != nil {
		m.Logger.Printf(format, args...)
	}
}

// NewManager builds a Manager. Nothing is loaded until Load is called,
// so a caller can inspect the error from a corrupt sessions file.
func NewManager(dir string, selfName core.NodeID, selfPeer core.PeerID, roster Roster, exec Executor, dialer *Dialer) *Manager {
	return &Manager{
		Dir: dir, SelfName: selfName, SelfPeer: selfPeer,
		Roster: roster, Executor: exec, Dialer: dialer,
		sessions: map[string]*session{},
	}
}

// session is one live session: its persisted record plus runtime state.
// A session's mutex guards its scrollback and subscriber set; the
// Manager mutex guards the session map. Lock order is always Manager
// then session, never the reverse.
type session struct {
	rec    SessionRecord
	mu     sync.Mutex
	scroll []chunk
	bytes  int // scrollback bytes held (scroll is capped by bytes)
	seq    int64
	subs   map[*subscriber]struct{}
	handle SessionHandle // local sessions only
	dead   bool
	// ownerHex is rec.Owner (the peer that opened the session) as a
	// string, for TerminatePeer without re-parsing.
	ownerHex string
}

type subscriber struct {
	ch      chan chunk
	dropped int // chunks dropped for this client (queue full); the
	// client sees the gap in sequence numbers and re-attaches.
	closeOnce sync.Once
	// mu serialises send against close: a send on a closed channel
	// panics even inside a select, so the two must be atomic with
	// respect to each other. (Found 2026-12-09: once the test
	// harness stopped tearing the server stream down on Dial
	// return, the remote pump stayed live long enough for
	// Subscription.Close to race forward's send and panic.)
	mu     sync.Mutex
	closed bool
}

// send offers c to this subscriber without blocking. It reports
// false when the queue is full (dropped) or the subscriber is
// closed; true when the chunk was queued.
func (sub *subscriber) send(c chunk) bool {
	sub.mu.Lock()
	defer sub.mu.Unlock()
	if sub.closed {
		return false
	}
	select {
	case sub.ch <- c:
		return true
	default:
		sub.dropped++
		return false
	}
}

// close ends delivery to this subscriber. Idempotent: the remote pump,
// TerminatePeer, and unsubscribe can all race to end the same
// subscription, and a double close would panic.
func (sub *subscriber) close() {
	sub.closeOnce.Do(func() {
		sub.mu.Lock()
		sub.closed = true
		close(sub.ch)
		sub.mu.Unlock()
	})
}

func (s *session) isDead() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dead
}

// append adds an output chunk to the scrollback (evicting the oldest
// first while over the cap) and offers it to every subscriber without
// blocking (R08: a slow client never stalls the session or the others).
// The chunk's Seq is stamped here, from the session's absolute offset.
func (s *session) append(c chunk) {
	s.mu.Lock()
	c.Seq = s.seq
	s.seq += int64(len(c.Data))
	// A single chunk larger than the cap (possible from a scripted
	// writer; the pty pump never emits more than 32 KiB) keeps its
	// tail instead of being dropped whole: the newest output is what
	// a re-attaching client most needs.
	if len(c.Data) > MaxScrollbackBytes {
		trim := len(c.Data) - MaxScrollbackBytes
		c.Data = append([]byte(nil), c.Data[trim:]...)
		c.Seq += int64(trim)
	}
	s.scroll = append(s.scroll, c)
	s.bytes += len(c.Data)
	for len(s.scroll) > 0 && s.bytes > MaxScrollbackBytes {
		s.bytes -= len(s.scroll[0].Data)
		s.scroll = s.scroll[1:]
	}
	for sub := range s.subs {
		sub.send(c)
	}
	s.mu.Unlock()
}

// subscribe registers a subscriber and returns its channel plus the
// replay snapshot, atomically: no chunk can be both missed and
// duplicated across the snapshot/live boundary (see doc.go). A
// subscriber to a dead session is not registered — no more output
// will ever come — and its channel is closed at once, so the caller
// drains the replay and then sees the end instead of waiting forever.
func (s *session) subscribe(from int64) (*subscriber, []chunk, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sub := &subscriber{ch: make(chan chunk, SubscriberQueueCap)}
	if !s.dead {
		if s.subs == nil {
			s.subs = map[*subscriber]struct{}{}
		}
		s.subs[sub] = struct{}{}
	} else {
		sub.close()
	}
	var replay []chunk
	start := s.seq
	if len(s.scroll) > 0 {
		start = s.scroll[0].Seq
		if from < start {
			from = start
		}
		for _, c := range s.scroll {
			if c.Seq+int64(len(c.Data)) > from {
				replay = append(replay, c)
			}
		}
	}
	return sub, replay, start
}

func (s *session) unsubscribe(sub *subscriber) {
	s.mu.Lock()
	delete(s.subs, sub)
	s.mu.Unlock()
	// Ending delivery is part of unsubscribing: a consumer ranging
	// over the channel must see it end when it detaches.
	sub.close()
}

func (s *session) subCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.subs)
}

// newSessionID returns a random session ID: "sess-" + 16 hex chars
// (64 bits of entropy; IDs are unguessable capabilities — knowing one
// is what lets a caller attach, and only roster members can reach the
// daemon at all).
func newSessionID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "sess-" + hex.EncodeToString(b[:])
}

// Load reads sessions.json and rebirths the sessions it holds: local
// sessions that were not dead get their command re-run (a new process,
// same ID and scrollback, plus a restart marker — see doc.go), remote
// refs are just remembered. A session owned by a peer that is now
// revoked is not reborn: it is marked dead. Load is idempotent only in
// the sense that calling it twice re-reads the file; the daemon calls
// it once, at start.
func (m *Manager) Load() error {
	recs, err := loadSessions(m.Dir)
	if err != nil {
		// Do not start with silently dropped state, and do not let
		// a later Save overwrite the file we could not read.
		m.mu.Lock()
		m.loadFailed = true
		m.mu.Unlock()
		return err
	}
	m.mu.Lock()
	for _, rec := range recs {
		// Restore the persisted dead flag: a session whose process
		// exited before the restart is dead, and no pump will ever
		// run for it again. Without this, attachLocal/serveAttach
		// would register a live subscriber on a dead session and
		// an attach to it would hang forever after its scrollback
		// (A2: the subscriber channel is only ever closed by the
		// pump that no longer exists).
		s := &session{rec: rec, subs: map[*subscriber]struct{}{}, ownerHex: rec.Owner, dead: rec.State == core.SessionDead}
		if len(rec.Scrollback) > 0 {
			seq := int64(0)
			for _, sc := range rec.Scrollback {
				c := chunk{Stream: sc.Stream, Seq: seq, Data: sc.Data}
				seq += int64(len(sc.Data))
				s.scroll = append(s.scroll, c)
				s.bytes += len(sc.Data)
			}
			s.seq = seq
		}
		m.sessions[rec.ID] = s
	}
	// Rebirth runs after the map is populated, without holding m.mu
	// (it spawns processes). Collect the list first, then release
	// the lock BEFORE spawning: rebirth calls m.saveSoon(), which
	// needs m.mu — spawning under the lock would park every rebirth
	// goroutine on saveSoon until Load returns (and on any later
	// slow step added to Load).
	var locals []*session
	for _, s := range m.sessions {
		if !s.rec.Remote && s.rec.State != core.SessionDead {
			locals = append(locals, s)
		}
	}
	m.mu.Unlock()
	// (Go vet note: the loop variable is captured per-iteration by
	// the parameter, not by reference.)
	for _, s := range locals {
		go m.rebirth(s)
	}
	return nil
}

// rebirth re-runs a local session's command after a daemon restart and
// appends the restart marker to its scrollback.
func (m *Manager) rebirth(s *session) {
	ownerRevoked := false
	if s.rec.Owner != "" {
		if peer, err := hex.DecodeString(s.rec.Owner); err == nil && len(peer) == 32 {
			var id core.PeerID
			copy(id[:], peer)
			if m.Roster != nil && m.Roster.IsRevoked(id) {
				ownerRevoked = true
			}
		}
	}
	if ownerRevoked {
		s.mu.Lock()
		s.dead = true
		s.rec.State = core.SessionDead
		s.mu.Unlock()
		s.append(chunk{Stream: "stderr", Data: []byte("[nexus: session not respawned: owning peer has been revoked]\n")})
		m.saveSoon()
		return
	}
	handle, err := m.Executor.StartSession(context.Background(), s.rec.Command, s.rec.Cols, s.rec.Rows)
	s.mu.Lock()
	if err != nil {
		s.dead = true
		s.rec.State = core.SessionDead
		s.mu.Unlock()
		s.append(chunk{Stream: "stderr", Data: []byte(fmt.Sprintf("[nexus: session could not be respawned: %v]\n", err))})
		m.saveSoon()
		return
	}
	s.handle = handle
	s.dead = false
	s.rec.State = core.SessionDetached
	s.mu.Unlock()
	s.append(chunk{Stream: "stderr", Data: []byte("[nexus: session restarted, process respawned — the original process did not survive the daemon restart]\n")})
	m.logf("terminal: respawned session %s (%q)", s.rec.ID, s.rec.Command)
	m.saveSoon()
	go m.pumpSession(s, handle)
}

// pumpSession forwards one local session process's pty output into
// its scrollback and subscribers until the process exits, then marks
// it dead. The handle is passed in, not read from the session: the
// pump goroutine may start after TerminatePeer has already cleared
// s.handle, and reading it then would dereference nil.
func (m *Manager) pumpSession(s *session, h SessionHandle) {
	for c := range h.Out() {
		s.append(c)
		m.saveSoon()
	}
	waitErr := h.Wait()
	s.mu.Lock()
	s.dead = true
	s.rec.State = core.SessionDead
	if s.handle == h {
		s.handle = nil
	}
	s.mu.Unlock()
	s.append(chunk{Stream: "stderr", Data: []byte("[nexus: session process exited]\n")})
	// No more output will ever come: end every live delivery, so an
	// attached client exits its attach instead of waiting forever
	// on a dead session. The marker above was appended first, so
	// subscribers drain it from their (buffered) channels before
	// seeing the close.
	s.mu.Lock()
	subs := make([]*subscriber, 0, len(s.subs))
	for sub := range s.subs {
		subs = append(subs, sub)
	}
	s.subs = map[*subscriber]struct{}{}
	s.mu.Unlock()
	for _, sub := range subs {
		sub.close()
	}
	m.logf("terminal: session %s exited", s.rec.ID)
	status := "finished"
	exitCode := 0
	if waitErr != nil {
		status = "failed"
		exitCode = -1
	}
	m.observe().TaskEnd(observe.TaskEvent{
		At: time.Now(), ID: s.rec.ID, Kind: "terminal-session",
		Name: observe.Redact(s.rec.Command), Owner: s.ownerHex,
		Status: status, DurationMs: time.Since(s.rec.CreatedAt).Milliseconds(),
		ExitCode: exitCode,
	})
	m.saveSoon()
}

// StartFlush runs the periodic scrollback saver until ctx ends. The
// daemon starts it in a goroutine; tests call Save directly.
func (m *Manager) StartFlush(ctx context.Context) {
	t := time.NewTicker(persistThrottle)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.mu.Lock()
			dirty := m.dirty
			m.mu.Unlock()
			if dirty {
				_ = m.Save()
			}
		}
	}
}

// saveSoon persists the session records, throttled while a session is
// producing output: at most one save per persistThrottle, with the
// remainder picked up by StartFlush or by Close.
func (m *Manager) saveSoon() {
	m.mu.Lock()
	now := time.Now()
	if now.Sub(m.lastSave) < persistThrottle {
		m.dirty = true
		m.mu.Unlock()
		return
	}
	m.dirty = false
	m.lastSave = now
	m.mu.Unlock()
	_ = m.Save()
}

// Save writes sessions.json from the current records. It never fails
// the caller loudly: a save error is logged, because a session that
// runs is more useful than a daemon that dies over its history file —
// but the error is not swallowed silently either.
func (m *Manager) Save() error {
	m.mu.Lock()
	if m.loadFailed {
		m.mu.Unlock()
		return fmt.Errorf("terminal: refusing to save sessions: the sessions file failed to load (see the earlier error); fix or move %s, then restart the daemon", sessionsPath(m.Dir))
	}
	recs := make([]SessionRecord, 0, len(m.sessions))
	for _, s := range m.sessions {
		s.mu.Lock()
		rec := s.rec
		rec.Scrollback = nil
		for _, c := range s.scroll {
			rec.Scrollback = append(rec.Scrollback, scrollbackChunk{Stream: c.Stream, Data: c.Data})
		}
		s.mu.Unlock()
		recs = append(recs, rec)
	}
	m.dirty = false
	m.lastSave = time.Now()
	m.mu.Unlock()
	if err := saveSessions(m.Dir, recs); err != nil {
		m.logf("terminal: save sessions: %v", err)
		return err
	}
	return nil
}

// List returns the current session records (for diagnostics and the
// future NodeService surface). The scrollback is included; callers
// that only need IDs should ignore it.
func (m *Manager) List() []SessionRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SessionRecord, 0, len(m.sessions))
	for _, s := range m.sessions {
		s.mu.Lock()
		rec := s.rec
		rec.Scrollback = nil
		for _, c := range s.scroll {
			rec.Scrollback = append(rec.Scrollback, scrollbackChunk{Stream: c.Stream, Data: c.Data})
		}
		s.mu.Unlock()
		out = append(out, rec)
	}
	return out
}

// Close kills every local session process and saves the records. It is
// the daemon's graceful-shutdown path; a killed daemon loses at most
// persistThrottle of scrollback.
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	var locals []*session
	for _, s := range m.sessions {
		if !s.rec.Remote {
			locals = append(locals, s)
		}
	}
	m.mu.Unlock()
	for _, s := range locals {
		s.mu.Lock()
		h := s.handle
		s.mu.Unlock()
		if h != nil {
			_ = h.Kill()
		}
	}
	return m.Save()
}

// TerminatePeer ends every session owned by peer: local processes are
// killed, attach streams are closed, remote refs are marked dead. It
// is the session-layer half of revocation propagation (I2-TASK.md §1
// (b)), wired next to relay.Server.TerminatePeers on OnRevoked.
//
// What it cannot do: kill a process on the revoked peer itself. A
// session this daemon opened on a revoked peer is marked dead locally;
// the remote side refuses the next attach by its own admission check,
// and the process there is out of reach.
func (m *Manager) TerminatePeer(peer core.PeerID) {
	hexPeer := hex.EncodeToString(peer[:])
	m.mu.Lock()
	var targets []*session
	for _, s := range m.sessions {
		if s.ownerHex == hexPeer {
			targets = append(targets, s)
			continue
		}
		if m.Roster != nil {
			if dev, ok := m.Roster.LookupName(s.rec.Device); ok && dev.PeerID == peer {
				targets = append(targets, s)
			}
		}
	}
	m.mu.Unlock()
	for _, s := range targets {
		s.mu.Lock()
		h := s.handle
		s.handle = nil
		s.dead = true
		s.rec.State = core.SessionDead
		subs := make([]*subscriber, 0, len(s.subs))
		for sub := range s.subs {
			subs = append(subs, sub)
		}
		s.subs = map[*subscriber]struct{}{}
		s.mu.Unlock()
		if h != nil {
			_ = h.Kill()
		}
		for _, sub := range subs {
			sub.close()
		}
		s.append(chunk{Stream: "stderr", Data: []byte("[nexus: session terminated: owning peer has been revoked]\n")})
	}
	if len(targets) > 0 {
		m.logf("terminal: terminated %d session(s) of revoked peer %x", len(targets), peer)
		m.saveSoon()
	}
}
