package terminal

import (
	"context"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// TestAttachRemoteDoesNotWedgeManager (I5 fix waveC, B1): a share
// attach is AttachRemote on the guest daemon. Before the fix it
// deadlocked inside saveSoon while holding the Manager lock (Go's
// Mutex is not reentrant): the first share attach hung with zero
// bytes, and every later terminal operation on that daemon — even
// attaching to an unknown session, which should fail at once —
// hung on the same lock until restart. The direct-attach path
// never hit it (openRemote saves unlocked), which is why fresh
// daemons passed direct terminal and only share attaches wedged.
//
// The test drives the exact share shape over the linkHub: the
// server owns a local session, the client AttachRemotes it, and
// then (a) the attach must return promptly, (b) output must flow,
// (c) a later attach to an unknown session must fail promptly
// instead of hanging — i.e. the manager is not wedged. The
// AttachRemote call runs behind a timeout so the pre-fix shape
// FAILS (timeout) instead of hanging the test binary.
//
// Cleanup note: the client manager is built with NewManager, not
// testManager — on the pre-fix wedge path its Close would block
// on the same lock forever and hang the test binary past the
// timeout. It is closed explicitly on the success path only; on
// the failure path the test exits and abandons it (nothing is in
// flight: the pump never starts when AttachRemote deadlocks).
func TestAttachRemoteDoesNotWedgeManager(t *testing.T) {
	selfA, selfB := testPeer(1), testPeer(2)
	devA := core.Device{PeerID: selfA, Name: "alpha"}
	devB := core.Device{PeerID: selfB, Name: "beta"}
	rosterA := newFakeRoster(devA, devB)
	rosterB := newFakeRoster(devA, devB)

	exB := &fakeExecutor{}
	server := NewManager(t.TempDir(), "beta", selfB, rosterB, exB, nil)
	if err := server.Load(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })

	hub := &linkHub{server: server, peer: selfA}
	exA := &fakeExecutor{}
	client := NewManager(t.TempDir(), "alpha", selfA, rosterA, exA, hub.dialer())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// The server owns a live local session (the share target).
	id, err := server.Open(ctx, "", "tail -f /dev/null")
	if err != nil {
		t.Fatalf("server Open: %v", err)
	}
	handle := exB.lastHandle()
	if handle == nil {
		t.Fatal("server created no session process")
	}

	// The share shape: attach to the other device's session
	// without opening it first (AttachRemote, not Attach).
	type attachRes struct {
		sub *Subscription
		err error
	}
	resCh := make(chan attachRes, 1)
	go func() {
		sub, err := client.AttachRemote(ctx, "beta", id, 0)
		resCh <- attachRes{sub, err}
	}()
	var sub *Subscription
	select {
	case res := <-resCh:
		if res.err != nil {
			t.Fatalf("AttachRemote: %v", res.err)
		}
		sub = res.sub
	case <-time.After(5 * time.Second):
		t.Fatal("AttachRemote did not return within 5s (manager wedged: pre-fix it deadlocks in saveSoon under m.mu)")
	}

	// Data plane: server output must reach the guest.
	handle.emit("stdout", "LIVE-READY\n")
	if got := readChunks(t, sub, 1, 5*time.Second); got != "LIVE-READY\n" {
		sub.Close()
		t.Fatalf("share attach got %q, want LIVE-READY", got)
	}
	handle.emit("stdout", "LIVE-TICK-1\n")
	if got := readChunks(t, sub, 1, 5*time.Second); got != "LIVE-TICK-1\n" {
		sub.Close()
		t.Fatalf("share attach got %q, want LIVE-TICK-1", got)
	}

	// The manager must not be wedged: an attach to an unknown
	// session fails at once instead of hanging on the lock.
	unknownCh := make(chan error, 1)
	go func() {
		_, err := client.Attach(ctx, "sess-does-not-exist", 0)
		unknownCh <- err
	}()
	select {
	case err := <-unknownCh:
		if err == nil {
			sub.Close()
			t.Fatal("attach to an unknown session succeeded, want an error")
		}
	case <-time.After(5 * time.Second):
		sub.Close()
		t.Fatal("attach to an unknown session did not return within 5s (manager wedged after AttachRemote)")
	}

	// And a fresh local open still works on the guest daemon.
	if _, err := client.Open(ctx, "", "echo hi"); err != nil {
		sub.Close()
		t.Fatalf("local open after AttachRemote: %v", err)
	}
	sub.Close()
	_ = client.Close()
}
