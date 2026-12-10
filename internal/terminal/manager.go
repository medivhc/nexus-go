package terminal

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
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
	// execJournals holds remote execs' journals by client-chosen exec
	// id (§8.1: an exec survives its stream dying, so a re-dial can
	// resume it). Entries are removed execResumeGrace after the exec
	// finishes; a daemon restart drops them all (like sessions'
	// processes, an exec does not survive a restart).
	execJournals map[string]*execJournal
	// Per-Manager timing overrides (tests only; zero means the
	// package default in types.go). These exist because the timings
	// are package vars, and a test that mutates a package var races
	// any goroutine from another test still reading it — a leftover
	// exec finisher, a pump still draining. Tests set these fields
	// on the managers they build; production never sets them.
	hbInterval              time.Duration
	livenessTimeoutOverride time.Duration
	frameTimeoutOverride    time.Duration
	execGrace               time.Duration
	// closeMuTimeout bounds how long Close waits to acquire m.mu
	// (I5-D4, M6): zero means closeMuTimeoutDefault. A wedged
	// manager (a goroutine holding m.mu forever, as B1's
	// AttachRemote self-deadlock did) used to hang Close — and
	// therefore the daemon's whole SIGTERM shutdown — forever.
	closeMuTimeout time.Duration
	dirty          bool
	lastSave       time.Time
	closed         bool
	// closing is set by Close before it kills the sessions: a pump
	// whose process dies during shutdown must NOT mark its session
	// dead (see pumpSession) — the next Load rebirths it, and a
	// graceful restart that marked every session dead would silently
	// end the restart story the help text promises.
	closing bool
	// pumps tracks the pumpSession goroutines (one per live local
	// session). Close waits for them: a pump appends the "[nexus:
	// session process exited]" marker and saves after its process
	// dies, and Close must not return (and the daemon must not exit
	// and the test temp dir must not vanish) while a pump is still
	// writing. Pumps are bounded: killing the handle closes its
	// output, so a pump always ends after Close kills the sessions.
	//
	// This is a hand-rolled WaitGroup, not sync.WaitGroup: a rebirth
	// goroutine can register its pump while Close is already
	// waiting, and sync.WaitGroup forbids Add racing Wait at counter
	// zero (caught live under -race). pumpCount/pumpsDone are
	// guarded by m.mu; waitPumps re-reads after every close, so a
	// pump that registers after the count hit zero is still waited
	// for.
	pumpCount int
	pumpsDone chan struct{}
	// rebirthCount/rebirthsDone track the rebirth goroutines Load
	// spawns (one per local session; see rebirth). Close waits for
	// them, bounded (rebirthCloseWait) — the same hand-rolled
	// pattern as the pumps, for the same reason (a rebirth can
	// register while Close is already waiting). Without it Close
	// collected no handle and returned while a rebirth was still
	// spawning behind it, and the late pump then wrote to a gone
	// temp dir / leaked its process (I5-D4 flake in
	// TestJournalReplaysAfterCrash).
	rebirthCount int
	rebirthsDone chan struct{}
	// rebirthWaitTimeout bounds how long Close waits for in-flight
	// rebirths; zero means rebirthCloseWaitDefault. Tests only.
	rebirthWaitTimeout time.Duration
	// loadFailed is set when Load cannot read sessions.json (corrupt
	// file). While it is set, Save refuses to write: persisting the
	// (empty) in-memory state would overwrite the corrupt file and
	// destroy whatever is recoverable in it. The daemon keeps
	// running with no sessions; the operator fixes or moves the
	// file and restarts. See Load/Save.
	loadFailed bool

	// Migration wiring (I5 D1, M3): the watcher loop (see
	// migrate.go) and the pumps currently holding a live client
	// connection. migMu guards migPumps/migCancel/migLoopCtx/
	// migDone; egressForFn is the test seam for the egress
	// derivation (nil means the real UDP-connect trick).
	migMu       sync.Mutex
	migPumps    map[*remoteAttachPump]struct{}
	migCancel   context.CancelFunc
	migLoopCtx  context.Context
	migDone     chan struct{}
	egressForFn func(remote netip.AddrPort) (netip.Addr, error)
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

// Timing accessors: the per-Manager override when a test set one,
// else the package default. Every read of a §8.1 timing goes through
// one of these, never the package var directly — see the field
// comment above for why.
func (m *Manager) heartbeatInterval() time.Duration {
	if m.hbInterval != 0 {
		return m.hbInterval
	}
	return streamHeartbeatInterval
}

func (m *Manager) livenessTimeout() time.Duration {
	if m.livenessTimeoutOverride != 0 {
		return m.livenessTimeoutOverride
	}
	return streamLivenessTimeout
}

func (m *Manager) frameTimeout() time.Duration {
	if m.frameTimeoutOverride != 0 {
		return m.frameTimeoutOverride
	}
	return FrameTimeout
}

func (m *Manager) resumeGrace() time.Duration {
	if m.execGrace != 0 {
		return m.execGrace
	}
	return execResumeGrace
}

// closeMuTimeoutDefault bounds how long Close waits to acquire m.mu
// (I5-D4, M6). Basis: every legitimate m.mu hold in this package is
// a map/flag update or a bounded snapshot — the longest is Save's
// scrollback copy, at most MaxSessions (64) x MaxScrollbackBytes
// (64 KiB), single-digit milliseconds on any machine in the fleet —
// and no critical section does network I/O. 5s is >100x that worst
// case, so it never fires spuriously, and it keeps a wedged daemon's
// SIGTERM shutdown well inside systemd's 90s TimeoutStopSec and
// Docker's 10s stop grace.
const closeMuTimeoutDefault = 5 * time.Second

// closeLockTimeout returns the bound Close waits to acquire m.mu.
func (m *Manager) closeLockTimeout() time.Duration {
	if m.closeMuTimeout != 0 {
		return m.closeMuTimeout
	}
	return closeMuTimeoutDefault
}

// lockMuTimeout acquires m.mu, waiting at most d. It reports whether
// the lock was acquired; on false the caller must NOT touch
// m.mu-guarded state. Polling TryLock (instead of a goroutine
// blocked on Lock) leaves no goroutine behind that could acquire
// the lock after the caller gave up and hold it forever.
func (m *Manager) lockMuTimeout(d time.Duration) bool {
	deadline := time.Now().Add(d)
	for {
		if m.mu.TryLock() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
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
	// journal is the scrollback journal path for this session (see
	// journal.go); "" means journaling is off (tests that build a
	// session without a Manager). logf reports journal failures;
	// journalBroken stops retrying after the first failure.
	journal       string
	logf          func(format string, args ...any)
	journalBroken bool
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
// The chunk is also written to the scrollback journal (see
// journal.go), so a daemon crash loses nothing the kernel accepted —
// a journal failure is logged once and journaling stops for this
// session, but the session keeps running on the snapshot path.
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
	// The journal write stays under the session lock: it is the only
	// way concurrent appends cannot journal out of Seq order (replay
	// trusts file order). One open/write/close per chunk, on a lock
	// terminal output already serialises through.
	if s.journal != "" && !s.journalBroken {
		if err := appendJournal(s.journal, c); err != nil {
			s.journalBroken = true
			if s.logf != nil {
				// Log after unlocking: logf can call back into
				// the Manager, and the lock order is Manager
				// then session, never the reverse.
				defer func() {
					s.logf("terminal: journal for session %s failed (%v); scrollback now persists on the sessions.json snapshot path only", s.rec.ID, err)
				}()
			}
		}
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
		s := &session{rec: rec, subs: map[*subscriber]struct{}{}, ownerHex: rec.Owner, dead: rec.State == core.SessionDead, journal: journalPath(m.Dir, rec.ID), logf: m.logf}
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
	var all []*session
	for _, s := range m.sessions {
		all = append(all, s)
		if !s.rec.Remote && s.rec.State != core.SessionDead {
			locals = append(locals, s)
		}
	}
	m.mu.Unlock()
	// Replay each session's journal on top of its snapshot: entries
	// with Seq at or past the snapshot end are chunks the snapshot
	// never saw (written after the last Save, or since a crash). This
	// runs before rebirth spawns, so the restart marker lands after
	// the replayed output in Seq order. A corrupt journal is a Load
	// error, like a corrupt sessions file: silently dropping
	// scrollback would hide the loss the journal exists to prevent.
	// Journals with no session in the snapshot are orphans (their
	// session was evicted); they are removed.
	for _, s := range all {
		if err := s.replayJournal(); err != nil {
			return err
		}
	}
	if err := m.removeOrphanJournals(); err != nil {
		m.logf("terminal: remove orphan journals: %v", err)
	}
	// (Go vet note: the loop variable is captured per-iteration by
	// the parameter, not by reference.)
	for _, s := range locals {
		m.rebirthAdd()
		go m.rebirth(s)
	}
	return nil
}

// replayJournal appends journal entries at or past the snapshot end
// to the scrollback, in file order, under the same cap as append —
// without re-journaling them and without notifying subscribers (none
// exist yet at Load). Entries below the snapshot end are already in
// sessions.json and are skipped.
func (s *session) replayJournal() error {
	entries, err := readJournal(s.journal)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range entries {
		if e.Seq < s.seq {
			continue
		}
		c := chunk{Stream: e.Stream, Seq: e.Seq, Data: e.Data}
		// The entry's Seq is absolute; if it does not continue
		// exactly from s.seq (a torn tail from a crash mid-write
		// cannot happen — lines are single writes — but a
		// hand-edited journal could), re-stamp it at the end so
		// the scrollback stays contiguous.
		if c.Seq != s.seq {
			c.Seq = s.seq
		}
		if len(c.Data) > MaxScrollbackBytes {
			trim := len(c.Data) - MaxScrollbackBytes
			c.Data = append([]byte(nil), c.Data[trim:]...)
			c.Seq += int64(trim)
		}
		s.scroll = append(s.scroll, c)
		s.bytes += len(c.Data)
		s.seq += int64(len(c.Data))
		for len(s.scroll) > 0 && s.bytes > MaxScrollbackBytes {
			s.bytes -= len(s.scroll[0].Data)
			s.scroll = s.scroll[1:]
		}
	}
	return nil
}

// removeOrphanJournals deletes scroll-*.journal files with no session
// in the map (their session was evicted while the daemon was down).
func (m *Manager) removeOrphanJournals() error {
	matches, err := filepath.Glob(filepath.Join(m.Dir, "scroll-*.journal"))
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, path := range matches {
		base := filepath.Base(path)
		id := strings.TrimSuffix(strings.TrimPrefix(base, "scroll-"), ".journal")
		if _, ok := m.sessions[id]; !ok {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return nil
}

// rebirth re-runs a local session's command after a daemon restart and
// appends the restart marker to its scrollback.
func (m *Manager) rebirth(s *session) {
	defer m.rebirthDone()
	if m.isClosing() {
		// Close started while this rebirth was queued: do not
		// spawn a process the shutdown will never kill.
		return
	}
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
	if m.isClosing() {
		// Close started while StartSession was running: its kill
		// loop already collected handles (this one was not there
		// yet), so kill it here instead of registering a pump
		// Close will never wait for. (isClosing takes m.mu, so
		// it runs after s.mu is released — never hold both.)
		_ = handle.Kill()
		s.mu.Lock()
		if s.handle == handle {
			s.handle = nil
		}
		s.mu.Unlock()
		return
	}
	s.append(chunk{Stream: "stderr", Data: []byte("[nexus: session restarted, process respawned — the original process did not survive the daemon restart]\n")})
	m.logf("terminal: respawned session %s (%q)", s.rec.ID, s.rec.Command)
	m.saveSoon()
	m.pumpAdd()
	go m.pumpSession(s, handle)
}

// pumpSession forwards one local session process's pty output into
// its scrollback and subscribers until the process exits, then marks
// it dead. The handle is passed in, not read from the session: the
// pump goroutine may start after TerminatePeer has already cleared
// s.handle, and reading it then would dereference nil.
func (m *Manager) pumpSession(s *session, h SessionHandle) {
	defer m.pumpDone()
	for c := range h.Out() {
		s.append(c)
		m.saveSoon()
	}
	waitErr := h.Wait()
	closing := m.isClosing()
	s.mu.Lock()
	if !closing {
		// A process that exits on its own ends the session. A
		// process killed by Close (daemon shutdown) does NOT: the
		// next Load rebirths it, and marking it dead here would
		// silently end the restart story the help text promises.
		s.dead = true
		s.rec.State = core.SessionDead
	}
	if s.handle == h {
		s.handle = nil
	}
	s.mu.Unlock()
	if !closing {
		s.append(chunk{Stream: "stderr", Data: []byte("[nexus: session process exited]\n")})
	}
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
	if closing {
		// Close saves after the pumps; nothing to persist here.
		return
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

// isClosing reports whether Close has started killing the sessions.
func (m *Manager) isClosing() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closing
}

// pumpAdd registers a new pumpSession goroutine. Called before the
// `go` statement that starts it.
func (m *Manager) pumpAdd() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pumpCount++
	if m.pumpCount == 1 {
		m.pumpsDone = make(chan struct{})
	}
}

// pumpDone unregisters a pumpSession goroutine at its end.
func (m *Manager) pumpDone() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pumpCount--
	if m.pumpCount == 0 {
		close(m.pumpsDone)
	}
}

// waitPumps blocks until every registered pump has ended. It
// re-reads the count after each close, so a pump that registers
// while the count is momentarily zero is still waited for — the
// case sync.WaitGroup cannot express.
func (m *Manager) waitPumps() {
	for {
		m.mu.Lock()
		n := m.pumpCount
		done := m.pumpsDone
		m.mu.Unlock()
		if n == 0 {
			return
		}
		<-done
	}
}

// rebirthCloseWaitDefault bounds how long Close waits for in-flight
// rebirths: long enough for a normal spawn (a slow executor, many
// sessions), short enough that a wedged spawn cannot stall daemon
// shutdown past it.
const rebirthCloseWaitDefault = 5 * time.Second

// rebirthCloseWait returns the per-Manager override when a test set
// one, else the package default.
func (m *Manager) rebirthCloseWait() time.Duration {
	if m.rebirthWaitTimeout > 0 {
		return m.rebirthWaitTimeout
	}
	return rebirthCloseWaitDefault
}

// rebirthAdd registers a new rebirth goroutine. Called before the
// `go` statement that starts it.
func (m *Manager) rebirthAdd() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rebirthCount++
	if m.rebirthCount == 1 {
		m.rebirthsDone = make(chan struct{})
	}
}

// rebirthDone unregisters a rebirth goroutine at its end.
func (m *Manager) rebirthDone() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rebirthCount--
	if m.rebirthCount == 0 {
		close(m.rebirthsDone)
	}
}

// waitRebirths blocks until every registered rebirth has ended, or
// timeout passes; it reports whether all rebirths ended in time.
// Like waitPumps it re-reads the count after each close, so a
// rebirth that registers while the count is momentarily zero is
// still waited for.
func (m *Manager) waitRebirths(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		m.mu.Lock()
		n := m.rebirthCount
		done := m.rebirthsDone
		m.mu.Unlock()
		if n == 0 {
			return true
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return false
		}
		timer := time.NewTimer(remaining)
		select {
		case <-done:
			timer.Stop()
		case <-timer.C:
			return false
		}
	}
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
	// snapshotEnd records each session's Seq at snapshot time, so the
	// journal truncation below drops exactly the entries the snapshot
	// now holds — entries appended after the snapshot (higher Seq)
	// stay journaled.
	snapshotEnd := make(map[string]int64, len(m.sessions))
	journals := make(map[string]string, len(m.sessions))
	for _, s := range m.sessions {
		s.mu.Lock()
		rec := s.rec
		rec.Scrollback = nil
		for _, c := range s.scroll {
			rec.Scrollback = append(rec.Scrollback, scrollbackChunk{Stream: c.Stream, Data: c.Data})
		}
		snapshotEnd[s.rec.ID] = s.seq
		journals[s.rec.ID] = s.journal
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
	// The snapshot now holds every entry below snapshotEnd: drop
	// those journal lines. Appends that landed after the snapshot
	// (higher Seq) are kept, so nothing written after the snapshot
	// is lost even though it was not in it. The truncation runs
	// under each session's lock — append writes the journal under
	// the same lock, so an append cannot open the old inode across
	// the atomic rename and be lost.
	m.mu.Lock()
	sessions := make([]*session, 0, len(m.sessions))
	for _, s := range m.sessions {
		sessions = append(sessions, s)
	}
	m.mu.Unlock()
	for _, s := range sessions {
		end, journal := snapshotEnd[s.rec.ID], journals[s.rec.ID]
		if journal == "" {
			continue
		}
		s.mu.Lock()
		err := truncateJournal(journal, end)
		s.mu.Unlock()
		if err != nil {
			m.logf("terminal: truncate journal for session %s: %v", s.rec.ID, err)
		}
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
//
// A wedged manager does not hang Close (I5-D4, M6): if m.mu cannot
// be acquired within closeLockTimeout, Close logs and returns a
// wedge error at once, and the daemon proceeds to exit. The
// sessions are then neither killed nor saved — the same outcome as
// a SIGKILL, reached via SIGTERM instead of needing one: the
// process exit closes the pty masters, which hangs the session
// processes up, and at most persistThrottle of scrollback is lost.
func (m *Manager) Close() error {
	if !m.lockMuTimeout(m.closeLockTimeout()) {
		m.logf("terminal: close: manager lock wedged (could not acquire it within %v); sessions were not killed or saved", m.closeLockTimeout())
		return fmt.Errorf("terminal: manager is wedged (could not acquire manager lock within %v); sessions were not killed or saved", m.closeLockTimeout())
	}
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	m.closing = true
	var locals []*session
	for _, s := range m.sessions {
		if !s.rec.Remote {
			locals = append(locals, s)
		}
	}
	// Execs in flight are cancelled too: their journals finish with
	// a cancelled result and their handlers (if any are still
	// attached) report it instead of hanging on a dead daemon.
	var cancels []context.CancelFunc
	for _, j := range m.execJournals {
		j.mu.Lock()
		if j.cancel != nil {
			cancels = append(cancels, j.cancel)
		}
		j.mu.Unlock()
	}
	m.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	// End the migration loop first: its context cancel aborts an
	// in-flight probe, and the loop holds no pump locks, so it
	// unwinds before the pumps below are killed. (Waiting for it
	// after waitPumps would be just as safe; stopping it here keeps
	// a migration from racing the shutdown kills.)
	m.stopAddressMigration()
	// Wait for in-flight rebirths, bounded: a Load that is still
	// spawning must not leave Close collecting no handle and
	// returning while a rebirth spawns behind it. A rebirth that
	// does not finish in time is left to its post-start closing
	// check, which kills its handle instead of registering a pump.
	if wait := m.rebirthCloseWait(); !m.waitRebirths(wait) {
		m.logf("terminal: close: rebirth(s) still in flight after %v; proceeding with shutdown (late rebirths kill their own handle)", wait)
	}
	for _, s := range locals {
		s.mu.Lock()
		h := s.handle
		s.mu.Unlock()
		if h != nil {
			_ = h.Kill()
		}
	}
	// Wait for the pumps: each appends its session's exit marker and
	// saves after its process dies. Returning first would let the
	// daemon exit (or a test's temp dir vanish) mid-write, losing
	// the marker and racing the snapshot's temp file.
	m.waitPumps()
	return m.Save()
}

// TerminatePeer ends every session owned by peer: local processes are
// killed, attach streams are closed, remote refs are marked dead. It
// is the session-layer half of revocation propagation (I2-TASK.md §1
// (b)), wired next to relay.Server.TerminatePeers on OnRevoked.
//
// What it cannot do — stated plainly, because it is easy to misread
// revocation as remote control: it cannot kill a process on the
// revoked peer's own machine. A session this daemon opened on a
// revoked peer is marked dead locally, and the process there keeps
// running until it exits on its own or its owner kills it. What the
// revocation does buy on that side: the peer's daemon refuses the
// next attach to that session (its own admission check), refuses new
// sessions and execs from the revoked peer, and the live connection
// is cut — so the process is orphaned and unreachable, not usable.
// Killing it remotely would need a control channel to a peer that by
// definition no longer trusts us; no such channel exists, and
// inventing one would contradict the trust model (SCOPE §2: inside
// the network there are no roles, and revocation is a local refusal,
// not remote power over another device).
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
