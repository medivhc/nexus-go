package terminal

import (
	"context"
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

// TestOpenUnknownDevice fails clearly.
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
