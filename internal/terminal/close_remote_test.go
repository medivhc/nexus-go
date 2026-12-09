package terminal

import (
	"context"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// twoManagers builds a client/server pair over a linkHub, with the
// server running a fake executor so the test decides exactly when a
// session's process "exits" (fakeHandle.exit) — the deterministic
// stand-in for SIGHUP killing a real process, or not.
func twoManagers(t *testing.T) (client, server *Manager, serverExec *fakeExecutor) {
	t.Helper()
	selfA, selfB := testPeer(1), testPeer(2)
	devA := core.Device{PeerID: selfA, Name: "alpha"}
	devB := core.Device{PeerID: selfB, Name: "beta"}
	rosterA := newFakeRoster(devA, devB)
	rosterB := newFakeRoster(devA, devB)
	serverExec = &fakeExecutor{}
	server = NewManager(t.TempDir(), "beta", selfB, rosterB, serverExec, nil)
	if err := server.Load(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	hub := &linkHub{server: server, peer: selfA}
	client = testManager(t, t.TempDir(), "alpha", selfA, rosterA, &fakeExecutor{}, hub.dialer())
	return client, server, serverExec
}

func sessionByID(m *Manager, id string) *session {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sessions[id]
}

// TestCloseRemoteKillFalsePumpMarksDead (I5 A3, m9 legacy): a remote
// session closed gracefully while a client is attached must have its
// local ref marked dead once the remote process exits — the attached
// pump learns it from the owner's "end" frame. Before the fix the
// pump stopped on "end" without recording the death, so the ref
// stayed live until a TerminatePeer or a kill=true close.
func TestCloseRemoteKillFalsePumpMarksDead(t *testing.T) {
	client, server, serverExec := twoManagers(t)
	devB := core.Device{PeerID: testPeer(2), Name: "beta"}
	ctx := context.Background()
	id, err := client.openRemote(ctx, devB, "sleep 60")
	if err != nil {
		t.Fatal(err)
	}
	// Attach: the pump is the observer for this test.
	attachCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	sub, err := client.Attach(attachCtx, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	handle := serverExec.lastHandle()
	if handle == nil {
		t.Fatal("server never started the session")
	}
	// Graceful close: the hangup lands (fake records it, the
	// process does not exit on it), the probe sees the session
	// still alive, and the ref stays live — correctly.
	if err := client.CloseSession(ctx, id, false); err != nil {
		t.Fatal(err)
	}
	if !handle.hungup {
		t.Fatal("graceful close never hung up the remote session")
	}
	if s := sessionByID(client, id); s == nil || s.isDead() {
		t.Fatal("ref marked dead while the remote process was still alive")
	}
	// The process exits now: the owner's pump marks its session
	// dead and its attach pump sends "end"; the client's pump must
	// mark the local ref dead.
	handle.exit()
	waitFor(t, 10*time.Second, func() bool {
		s := sessionByID(client, id)
		return s != nil && s.isDead()
	})
	if s := sessionByID(server, id); s == nil || !s.isDead() {
		t.Fatal("owner's session was not marked dead after the process exited")
	}
}

// TestCloseRemoteKillFalseProbeMarksDead (I5 A3, m9 legacy): the
// unattached case — nobody is watching the session, so the close
// itself must ask the owner. A process that already exited before
// the close is dead the moment the close returns.
func TestCloseRemoteKillFalseProbeMarksDead(t *testing.T) {
	client, server, serverExec := twoManagers(t)
	devB := core.Device{PeerID: testPeer(2), Name: "beta"}
	ctx := context.Background()
	id, err := client.openRemote(ctx, devB, "sleep 60")
	if err != nil {
		t.Fatal(err)
	}
	handle := serverExec.lastHandle()
	if handle == nil {
		t.Fatal("server never started the session")
	}
	// The process exits on its own before the close.
	handle.exit()
	waitFor(t, 10*time.Second, func() bool {
		s := sessionByID(server, id)
		return s != nil && s.isDead()
	})
	if err := client.CloseSession(ctx, id, false); err != nil {
		t.Fatal(err)
	}
	if s := sessionByID(client, id); s == nil || !s.isDead() {
		t.Fatal("ref not marked dead after graceful close of an already-exited remote session")
	}
}

// TestCloseRemoteKillFalseStaysLive (I5 A3, m9 legacy): the negative
// half — a process that survives the hangup (the fake's Hangup never
// exits, like a child that ignores SIGHUP) keeps its ref live after
// a graceful close, and the ref is fixed lazily when a later attach
// learns the process ended.
func TestCloseRemoteKillFalseStaysLive(t *testing.T) {
	client, server, serverExec := twoManagers(t)
	devB := core.Device{PeerID: testPeer(2), Name: "beta"}
	ctx := context.Background()
	id, err := client.openRemote(ctx, devB, "sleep 60")
	if err != nil {
		t.Fatal(err)
	}
	handle := serverExec.lastHandle()
	if handle == nil {
		t.Fatal("server never started the session")
	}
	if err := client.CloseSession(ctx, id, false); err != nil {
		t.Fatal(err)
	}
	if !handle.hungup {
		t.Fatal("graceful close never hung up the remote session")
	}
	if s := sessionByID(client, id); s == nil || s.isDead() {
		t.Fatal("ref marked dead while the remote process was still alive")
	}
	// The process exits later: a fresh attach learns "end" and the
	// ref is marked dead then.
	handle.exit()
	waitFor(t, 10*time.Second, func() bool {
		s := sessionByID(server, id)
		return s != nil && s.isDead()
	})
	attachCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	sub, err := client.Attach(attachCtx, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	waitFor(t, 10*time.Second, func() bool {
		s := sessionByID(client, id)
		return s != nil && s.isDead()
	})
}

// TestCloseRemoteKillTrueMarksDead: the kill=true path still marks
// the ref dead at once (the refactor in I5 A3 shares the marker
// with the kill=false probe — this pins the unchanged behaviour).
func TestCloseRemoteKillTrueMarksDead(t *testing.T) {
	client, _, serverExec := twoManagers(t)
	devB := core.Device{PeerID: testPeer(2), Name: "beta"}
	ctx := context.Background()
	id, err := client.openRemote(ctx, devB, "sleep 60")
	if err != nil {
		t.Fatal(err)
	}
	handle := serverExec.lastHandle()
	if handle == nil {
		t.Fatal("server never started the session")
	}
	if err := client.CloseSession(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	if s := sessionByID(client, id); s == nil || !s.isDead() {
		t.Fatal("ref not marked dead after kill=true close")
	}
	if !handle.killed {
		t.Fatal("kill=true close never killed the remote session")
	}
}
