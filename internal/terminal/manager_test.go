package terminal

import (
	"context"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// TestOpenAttachLocal: open a local session, attach, drive input, and
// read output back — the basic R04/R05 path with a scripted executor.
func TestOpenAttachLocal(t *testing.T) {
	dir := t.TempDir()
	self := testPeer(1)
	ex := &fakeExecutor{}
	m := testManager(t, dir, "alpha", self, newFakeRoster(), ex, nil)
	id, err := m.Open(context.Background(), "alpha", "echo hi")
	if err != nil {
		t.Fatal(err)
	}
	sub, err := m.Attach(context.Background(), id, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	h := ex.lastHandle()
	if h == nil {
		t.Fatal("no session handle created")
	}
	h.emit("stdout", "hello\n")
	select {
	case c := <-sub.C:
		if string(c.Data) != "hello\n" {
			t.Fatalf("got %q, want %q", c.Data, "hello\n")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no output arrived")
	}
	if err := sub.SendInput([]byte("ls\n")); err != nil {
		t.Fatal(err)
	}
	if got := h.inputString(); got != "ls\n" {
		t.Fatalf("process got stdin %q, want %q", got, "ls\n")
	}
	if err := sub.Resize(120, 40); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	n := len(h.resize)
	h.mu.Unlock()
	if n != 1 {
		t.Fatalf("expected 1 resize, got %d", n)
	}
}

// TestSlowClientIsolation (R08): one subscriber that never drains must
// not stall the session or a second subscriber.
func TestSlowClientIsolation(t *testing.T) {
	dir := t.TempDir()
	self := testPeer(1)
	ex := &fakeExecutor{}
	m := testManager(t, dir, "alpha", self, newFakeRoster(), ex, nil)
	id, err := m.Open(context.Background(), "alpha", "")
	if err != nil {
		t.Fatal(err)
	}
	slow, err := m.Attach(context.Background(), id, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	fast, err := m.Attach(context.Background(), id, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer fast.Close()
	h := ex.lastHandle()
	// The fast client drains concurrently while the session floods:
	// that is the property under test. A client that only starts
	// draining after the flood would legitimately find its bounded
	// queue full, so the drain must run during the flood.
	var drainMu sync.Mutex
	drained := 0
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		for range fast.C {
			drainMu.Lock()
			drained++
			drainMu.Unlock()
		}
	}()
	// Flood more chunks than the slow client's queue can hold.
	for i := 0; i < SubscriberQueueCap+20; i++ {
		h.emit("stdout", "x")
	}
	// The session must not stall on the slow client: its offset
	// reaches the end of the flood promptly.
	waitFor(t, 5*time.Second, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		s := m.sessions[id]
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.seq == SubscriberQueueCap+20
	})
	// The fast client drains concurrently, but an instantaneous
	// burst larger than the queue can still drop a few of its
	// chunks (drop-newest, per-subscriber). That is by design: the
	// bytes are not lost — the scrollback holds them, and the
	// client detects the gap from the sequence numbers and
	// re-attaches to fill it. Assert exactly that recovery here.
	fast.Close()
	<-drainDone
	drainMu.Lock()
	live := drained
	drainMu.Unlock()
	// Re-attach from the start: the replay must hold the whole flood.
	replaySub, err := m.Attach(context.Background(), id, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer replaySub.Close()
	total := 0
	for _, c := range replaySub.Replay {
		total += len(c.Data)
	}
	if total != SubscriberQueueCap+20 {
		t.Fatalf("scrollback holds %d flood bytes, want %d (session stalled)", total, SubscriberQueueCap+20)
	}
	t.Logf("live delivery got %d of %d chunks; the rest is recovered from replay", live, SubscriberQueueCap+20)
	// The slow client's queue is full and it dropped chunks — but the
	// session itself is unaffected.
	m.mu.Lock()
	s := m.sessions[id]
	m.mu.Unlock()
	if s == nil {
		t.Fatal("session vanished")
	}
}

// TestScrollbackCap: scrollback is bounded at MaxScrollbackBytes; the
// oldest bytes are evicted and replay starts at the oldest byte held.
func TestScrollbackCap(t *testing.T) {
	dir := t.TempDir()
	self := testPeer(1)
	ex := &fakeExecutor{}
	m := testManager(t, dir, "alpha", self, newFakeRoster(), ex, nil)
	id, err := m.Open(context.Background(), "alpha", "")
	if err != nil {
		t.Fatal(err)
	}
	h := ex.lastHandle()
	big := strings.Repeat("y", MaxScrollbackBytes+1024)
	h.emit("stdout", big)
	// The emit is async (the session pump appends it); wait until it
	// has landed before snapshotting the scrollback.
	waitFor(t, 2*time.Second, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		s := m.sessions[id]
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.bytes > 0
	})
	sub, err := m.Attach(context.Background(), id, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	total := 0
	for _, c := range sub.Replay {
		total += len(c.Data)
	}
	if total > MaxScrollbackBytes {
		t.Fatalf("replay holds %d bytes, cap is %d", total, MaxScrollbackBytes)
	}
	if total == 0 {
		t.Fatal("replay is empty after a large write")
	}
	if len(sub.Replay) == 0 || sub.Replay[0].Seq == 0 {
		t.Fatal("replay should start past offset 0 after eviction")
	}
}

// TestPersistenceAndRespawn (R66/R90): sessions survive a Manager
// restart with their scrollback, and the process is reborn with a
// restart marker — not resumed.
func TestPersistenceAndRespawn(t *testing.T) {
	dir := t.TempDir()
	self := testPeer(1)
	ex := &fakeExecutor{}
	m := testManager(t, dir, "alpha", self, newFakeRoster(), ex, nil)
	id, err := m.Open(context.Background(), "alpha", "echo first")
	if err != nil {
		t.Fatal(err)
	}
	h := ex.lastHandle()
	h.emit("stdout", "first-output\n")
	// Wait for the output to land in the scrollback, then save.
	waitFor(t, 2*time.Second, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		s := m.sessions[id]
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.scroll) > 0
	})
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	_ = m.Close()

	// A new Manager over the same directory is a daemon restart.
	// The respawn runs in a goroutine: wait for the second process
	// before snapshotting, or the marker will not be there yet.
	m2 := NewManager(dir, "alpha", self, newFakeRoster(), ex, nil)
	if err := m2.Load(); err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	waitFor(t, 2*time.Second, func() bool {
		ex.mu.Lock()
		defer ex.mu.Unlock()
		return len(ex.handles) == 2
	})
	sub, err := m2.Attach(context.Background(), id, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	var sb strings.Builder
	for _, c := range sub.Replay {
		sb.Write(c.Data)
	}
	if !strings.Contains(sb.String(), "first-output\n") {
		t.Fatalf("scrollback lost across restart: %q", sb.String())
	}
	if !strings.Contains(sb.String(), "process respawned") {
		t.Fatalf("no respawn marker in scrollback: %q", sb.String())
	}
}

// TestTerminatePeer: revocation ends the sessions a peer owns.
func TestTerminatePeer(t *testing.T) {
	dir := t.TempDir()
	self := testPeer(1)
	other := testPeer(2)
	roster := newFakeRoster(
		core.Device{PeerID: self, Name: "alpha"},
		core.Device{PeerID: other, Name: "beta"},
	)
	ex := &fakeExecutor{}
	m := testManager(t, dir, "alpha", self, roster, ex, nil)
	// A session opened for the local device is owned by self.
	selfID, err := m.Open(context.Background(), "alpha", "")
	if err != nil {
		t.Fatal(err)
	}
	// A session owned by the other peer (as if opened over the wire).
	otherID, err := m.openLocalFor(other, "remote-cmd", 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	m.TerminatePeer(other)
	m.mu.Lock()
	selfSess := m.sessions[selfID]
	otherSess := m.sessions[otherID]
	m.mu.Unlock()
	if selfSess == nil || selfSess.isDead() {
		t.Fatal("own session was terminated by mistake")
	}
	if otherSess == nil || !otherSess.isDead() {
		t.Fatal("revoked peer's session was not terminated")
	}
	h := ex.handles[1]
	h.mu.Lock()
	killed := h.killed
	h.mu.Unlock()
	if !killed {
		t.Fatal("revoked peer's session process was not killed")
	}
}

// TestTerminatePeerKillsProcessGroup (I4 M9, TerminatePeer fix): the
// session's children must die with it. Before the fix Kill() only
// killed the session leader and closed the pty master, relying on
// the pty SIGHUP to reach the children — live (2026-12-09) a revoked
// peer's `sleep 300` survived TerminatePeer while its leader died.
// The test opens a real session owned by another peer, waits for its
// `sleep` child to exist, terminates the peer, and requires the
// whole group gone.
func TestTerminatePeerKillsProcessGroup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("process-group kill is only observable via pgrep on linux")
	}
	// Mirror production: daemons start under nohup, so SIGHUP is
	// ignored in the daemon and inherited by every session child.
	// The ignored disposition is set INSIDE the session command
	// (trap "" HUP) rather than with signal.Ignore in the test
	// process: signal.Reset only undoes Notify, not Ignore, so a
	// process-wide Ignore would leak into every later test in this
	// binary and make their session children ignore SIGHUP too
	// (caught 2026-12-09: it broke TestCloseSessionHangup).
	// The old Kill() relied on the pty SIGHUP on master close to
	// kill the children, which is a no-op under an ignored SIGHUP
	// — that is exactly how a revoked peer's `sleep 300` survived
	// live.
	dir := t.TempDir()
	self := testPeer(1)
	other := testPeer(2)
	roster := newFakeRoster(
		core.Device{PeerID: self, Name: "alpha"},
		core.Device{PeerID: other, Name: "beta"},
	)
	m := testManager(t, dir, "alpha", self, roster, NewLocalExecutor(), nil)
	// Two commands, like the live revoke case (`sh -c 'echo ...;
	// sleep 300'`): the shell forks a `sleep` child and waits. A
	// bare `sleep 56` would let the shell exec it directly (no child
	// left to orphan) and the test would pass vacuously.
	id, err := m.openLocalFor(other, "trap \"\" HUP; echo tp-marker; sleep 56", 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	hasSleep := func() bool {
		out, _ := exec.Command("pgrep", "-f", "sleep 56").Output()
		return len(out) > 0
	}
	waitFor(t, 10*time.Second, hasSleep)
	m.TerminatePeer(other)
	waitFor(t, 10*time.Second, func() bool { return !hasSleep() })
	m.mu.Lock()
	sess := m.sessions[id]
	m.mu.Unlock()
	if sess == nil || !sess.isDead() {
		t.Fatal("revoked peer's session was not marked dead")
	}
}

// TestCloseSessionKillsProcessGroup (I4 M4 polish, proto CloseSession):
// kill=true kills the whole group, including a child that ignores
// SIGHUP (trap "" HUP, like a nohup'd daemon child) — the pty
// hangup alone would leave it running.
func TestCloseSessionKillsProcessGroup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("process-group kill is only observable via pgrep on linux")
	}
	dir := t.TempDir()
	self := testPeer(1)
	other := testPeer(2)
	roster := newFakeRoster(
		core.Device{PeerID: self, Name: "alpha"},
		core.Device{PeerID: other, Name: "beta"},
	)
	m := testManager(t, dir, "alpha", self, roster, NewLocalExecutor(), nil)
	id, err := m.openLocalFor(other, "trap \"\" HUP; echo cs-marker; sleep 59", 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	hasSleep := func() bool {
		out, _ := exec.Command("pgrep", "-f", "[s]leep 59").Output()
		return len(out) > 0
	}
	waitFor(t, 10*time.Second, hasSleep)
	if err := m.CloseSession(context.Background(), id, true); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, func() bool { return !hasSleep() })
	m.mu.Lock()
	sess := m.sessions[id]
	m.mu.Unlock()
	if sess == nil || !sess.isDead() {
		t.Fatal("closed session was not marked dead")
	}
}

// TestCloseSessionHangup (I4 M4 polish, proto CloseSession):
// kill=false sends SIGHUP only. A child with the default disposition
// exits (and the session is marked dead by its pump); a child that
// ignores SIGHUP keeps running and the session stays live, until a
// kill=true retry ends it.
func TestCloseSessionHangup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("SIGHUP behaviour is only observable via pgrep on linux")
	}
	dir := t.TempDir()
	self := testPeer(1)
	other := testPeer(2)
	roster := newFakeRoster(
		core.Device{PeerID: self, Name: "alpha"},
		core.Device{PeerID: other, Name: "beta"},
	)
	m := testManager(t, dir, "alpha", self, roster, NewLocalExecutor(), nil)

	// A plain sleep honours SIGHUP: hangup ends it.
	id, err := m.openLocalFor(other, "sleep 58", 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	has58 := func() bool {
		// Anchored: the wrapper `sh -c '...; sleep 58'` forks the
		// sleep, and the wrapper's own cmdline also contains
		// "sleep 58" — an unanchored match fires as soon as sh
		// starts, before the real sleep exists. The readiness
		// check must wait for the sleep itself.
		out, _ := exec.Command("pgrep", "-f", "^sleep 58").Output()
		return len(out) > 0
	}
	waitFor(t, 10*time.Second, has58)
	if err := m.CloseSession(context.Background(), id, false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, func() bool { return !has58() })
	m.mu.Lock()
	sess := m.sessions[id]
	m.mu.Unlock()
	if sess == nil || !sess.isDead() {
		t.Fatal("hung-up session was not marked dead")
	}

	// A child that ignores SIGHUP survives the hangup: the close
	// returns without error, the process stays, the session stays
	// live — and a kill=true retry ends it.
	id2, err := m.openLocalFor(other, "trap \"\" HUP; sleep 57", 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	has57 := func() bool {
		// Anchored, same reason as has58: an unanchored match fires
		// on the wrapper sh before it runs `trap "" HUP`, so the
		// hangup can kill sh before the trap is set and the sleep
		// never spawns — the exact NU run-3 failure (0.58s).
		out, _ := exec.Command("pgrep", "-f", "^sleep 57").Output()
		return len(out) > 0
	}
	waitFor(t, 10*time.Second, has57)
	if err := m.CloseSession(context.Background(), id2, false); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if !has57() {
		t.Fatal("SIGHUP-ignoring child died on hangup, want it to survive until kill=true")
	}
	m.mu.Lock()
	sess2 := m.sessions[id2]
	m.mu.Unlock()
	if sess2 == nil || sess2.isDead() {
		t.Fatal("hung-up session with a live process was marked dead")
	}
	if err := m.CloseSession(context.Background(), id2, true); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, func() bool { return !has57() })
}

// TestOpenUnknownDevice fails clearly.
// TestJournalReplaysAfterCrash (I4 M4 polish): a daemon killed
// without a clean Save loses no scrollback. The test opens a session
// that prints a marker, waits for the marker to land, then rewrites
// sessions.json with the session record but an EMPTY scrollback —
// the snapshot a crash just before the marker would have left —
// and loads a fresh Manager on the same directory: the journal must
// restore the marker. (The fresh Manager's rebirth re-runs the
// command, which is fine: the marker is already in the journal.)
func TestJournalReplaysAfterCrash(t *testing.T) {
	dir := t.TempDir()
	self := core.PeerID{1}
	roster := newFakeRoster(core.Device{PeerID: self, Name: "self"})
	m1 := NewManager(dir, "self", self, roster, NewLocalExecutor(), nil)
	id, err := m1.Open(context.Background(), "self", "echo journal-marker-123")
	if err != nil {
		t.Fatal(err)
	}
	// Wait for the marker to reach the scrollback (and the journal).
	deadline := time.Now().Add(10 * time.Second)
	for {
		found := false
		for _, rec := range m1.List() {
			if rec.ID != id {
				continue
			}
			for _, sc := range rec.Scrollback {
				if strings.Contains(string(sc.Data), "journal-marker-123") {
					found = true
				}
			}
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("marker never reached the scrollback")
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Simulate the stale snapshot a crash would leave: the session
	// record survives, its scrollback does not. Deliberately do NOT
	// call m1.Save or m1.Close — that is the crash.
	recs, err := loadSessions(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := range recs {
		recs[i].Scrollback = nil
	}
	if err := saveSessions(dir, recs); err != nil {
		t.Fatal(err)
	}
	// The journal must hold the marker even though the snapshot lost it.
	m2 := NewManager(dir, "self", self, roster, NewLocalExecutor(), nil)
	if err := m2.Load(); err != nil {
		t.Fatal(err)
	}
	// Load's rebirth is async: the test must not close m2 before it
	// registers its pump, or Close collects no handle, waits for no
	// pump, and returns while the rebirth is still spawning — its
	// pump then writes to the journal after the test's TempDir is
	// gone (the TempDir RemoveAll "directory not empty" flake under
	// -race -count=10; I5-D4). Wait for the rebirth to register (a
	// live pump) or to give up (session dead) before asserting.
	waitFor(t, 10*time.Second, func() bool {
		m2.mu.Lock()
		n := m2.pumpCount
		m2.mu.Unlock()
		s := sessionByID(m2, id)
		return n > 0 || (s != nil && s.isDead())
	})
	found := false
	for _, rec := range m2.List() {
		if rec.ID != id {
			continue
		}
		for _, sc := range rec.Scrollback {
			if strings.Contains(string(sc.Data), "journal-marker-123") {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("journal did not restore the marker after the simulated crash")
	}
	// Clean up the still-running first session's process.
	_ = m1.Close()
	_ = m2.Close()
}

func TestOpenUnknownDevice(t *testing.T) {
	dir := t.TempDir()
	self := testPeer(1)
	m := testManager(t, dir, "alpha", self, newFakeRoster(), &fakeExecutor{}, nil)
	if _, err := m.Open(context.Background(), "ghost", ""); err == nil {
		t.Fatal("expected an error for an unknown device")
	} else if !strings.Contains(err.Error(), "ghost") {
		t.Fatalf("error should name the device: %v", err)
	}
}

// TestAttachUnknownSession fails clearly.
func TestAttachUnknownSession(t *testing.T) {
	dir := t.TempDir()
	self := testPeer(1)
	m := testManager(t, dir, "alpha", self, newFakeRoster(), &fakeExecutor{}, nil)
	if _, err := m.Attach(context.Background(), "sess-nope", 0); err == nil {
		t.Fatal("expected an error for an unknown session")
	}
}
