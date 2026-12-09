package relay

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
)

// versionRecorder records the versions a control channel delivers.
type versionRecorder struct {
	mu       sync.Mutex
	versions []uint64
}

func (r *versionRecorder) record(v uint64) {
	r.mu.Lock()
	r.versions = append(r.versions, v)
	r.mu.Unlock()
}

func (r *versionRecorder) has(v uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, got := range r.versions {
		if got == v {
			return true
		}
	}
	return false
}

// TestControlChannelReceivesRevocationPromptly: the isolated channel
// path, end to end. Member A runs a Syncer with a 1-hour interval (so
// the periodic pull cannot fire) and a ControlChannel that triggers
// the syncer on every version frame. After B is revoked on the manager
// and the manager broadcasts the new version, A must apply the
// revocation within seconds — not on the next 5-minute pull. No
// watcher runs here and no dial-out notice is sent: the broadcast is
// the only trigger.
func TestControlChannelReceivesRevocationPromptly(t *testing.T) {
	n := setupSyncNet(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rec := &versionRecorder{}
	syncer := &Syncer{
		Transport: n.memberATr,
		Store:     n.memberAStore,
		Self:      n.memberATr.self,
		Interval:  time.Hour, // periodic must not fire in this test
	}
	channel := &ControlChannel{
		Transport:     n.memberATr,
		Store:         n.memberAStore,
		Self:          n.memberATr.self,
		RetryDelay:    100 * time.Millisecond,
		MaxRetryDelay: time.Second,
		OnVersion: func(v uint64) {
			rec.record(v)
			syncer.Trigger()
		},
	}
	go syncer.Run(ctx)
	go channel.Run(ctx)
	// The syncer's immediate pull brings A to v3; wait for it, so
	// the revoke below is what the channel must deliver.
	waitFor(t, "member A to converge on start", func() bool {
		v, _ := n.memberAStore.RosterVersion()
		return v == 3
	})
	if err := n.mgrStore.Revoke(n.memberBTr.self); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if n.managerVersion(t) != 4 {
		t.Fatalf("manager version after revoke = %d, want 4", n.managerVersion(t))
	}
	n.mgrSrv.Broadcast(4)
	waitFor(t, "channel to deliver version 4", func() bool { return rec.has(4) })
	waitFor(t, "member A to apply the revocation", func() bool {
		return n.memberAStore.IsRevoked(n.memberBTr.self)
	})
	if v, _ := n.memberAStore.RosterVersion(); v != 4 {
		t.Fatalf("member A roster version = %d, want 4", v)
	}
}

// TestWatcherBroadcastsToSubscribers: the full manager-side chain —
// the RosterWatcher polls, sees the version bump from a revoke, and
// broadcasts it to live subscribers, whose channel delivers it. The
// dial-out notice also fires here, but the OnVersion receipt isolates
// the broadcast path: a notice alone never calls OnVersion.
func TestWatcherBroadcastsToSubscribers(t *testing.T) {
	n := setupSyncNet(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rec := &versionRecorder{}
	syncer := &Syncer{
		Transport: n.memberATr,
		Store:     n.memberAStore,
		Self:      n.memberATr.self,
		Interval:  time.Hour,
	}
	channel := &ControlChannel{
		Transport:     n.memberATr,
		Store:         n.memberAStore,
		Self:          n.memberATr.self,
		RetryDelay:    100 * time.Millisecond,
		MaxRetryDelay: time.Second,
		OnVersion: func(v uint64) {
			rec.record(v)
			syncer.Trigger()
		},
	}
	watcher := &RosterWatcher{
		Transport:    n.mgrTr,
		Store:        n.mgrStore,
		Self:         n.mgrTr.self,
		PollInterval: 100 * time.Millisecond,
		Broadcast:    n.mgrSrv.Broadcast,
	}
	go syncer.Run(ctx)
	go channel.Run(ctx)
	go watcher.Run(ctx)
	waitFor(t, "member A to converge on start", func() bool {
		v, _ := n.memberAStore.RosterVersion()
		return v == 3
	})
	if err := n.mgrStore.Revoke(n.memberBTr.self); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	waitFor(t, "watcher broadcast to reach the channel", func() bool { return rec.has(4) })
	waitFor(t, "member A to apply the revocation", func() bool {
		return n.memberAStore.IsRevoked(n.memberBTr.self)
	})
}

// TestSubscribeReplaysOnResubscribe: a member that subscribes while
// behind (A is at v2, the manager at v3) receives the current version
// immediately — no roster change is needed to trigger the replay.
// This is what makes a (re)subscribe converge without waiting for
// the next change or the next periodic pull.
func TestSubscribeReplaysOnResubscribe(t *testing.T) {
	n := setupSyncNet(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rec := &versionRecorder{}
	channel := &ControlChannel{
		Transport:     n.memberATr,
		Store:         n.memberAStore,
		Self:          n.memberATr.self,
		RetryDelay:    100 * time.Millisecond,
		MaxRetryDelay: time.Second,
		OnVersion:     rec.record,
	}
	// A is stale at v2 straight after setupSyncNet; nothing pulls.
	if v, _ := n.memberAStore.RosterVersion(); v != 2 {
		t.Fatalf("member A version = %d, want 2 (stale)", v)
	}
	go channel.Run(ctx)
	waitFor(t, "replay of version 3 on subscribe", func() bool { return rec.has(3) })
}

// TestSubscribeAckTracking: after a broadcast the server records the
// member's ack, and a disconnect unregisters the subscription.
func TestSubscribeAckTracking(t *testing.T) {
	n := setupSyncNet(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	channel := &ControlChannel{
		Transport:     n.memberBTr,
		Store:         n.memberBStore,
		Self:          n.memberBTr.self,
		RetryDelay:    100 * time.Millisecond,
		MaxRetryDelay: time.Second,
		OnVersion:     func(uint64) {},
	}
	go channel.Run(ctx)
	waitFor(t, "subscription to register", func() bool { return n.mgrSrv.subs.Count() == 1 })
	n.mgrSrv.Broadcast(3)
	waitFor(t, "ack of version 3 to land", func() bool {
		v, _, ok := n.mgrSrv.subs.Acked(n.memberBTr.self)
		return ok && v == 3
	})
	// Cancelling the channel's context closes the connection, so the
	// server's ack loop ends and the subscription unregisters.
	cancel()
	waitFor(t, "subscription to unregister after disconnect", func() bool { return n.mgrSrv.subs.Count() == 0 })
}

// TestSubscribeRefusesNonMember: a stranger (not in the manager's
// roster) and a revoked member are both refused at subscribe time,
// with a reason — the channel never gets a version frame from a
// manager that does not know it.
func TestSubscribeRefusesNonMember(t *testing.T) {
	n := setupSyncNet(t)
	ctx := context.Background()

	// Stranger: a transport on the same hub, a store that records
	// the manager but whose device the manager never admitted.
	strangerTr := newFakeTransport(t, n.hub)
	strangerDev := core.Device{PeerID: strangerTr.self, Name: "stranger", Addrs: []netip.AddrPort{mustAddr("127.0.0.1:14509")}, Caps: DefaultCaps(), Version: Version, LastSeen: time.Now(), Online: true}
	strangerStore := newMemStore(strangerTr.self, strangerTr.priv, identity.RootKey{Public: n.root.Public})
	strangerStore.ImportJoin(&identity.RosterEntry{Self: strangerDev, Root: n.root.Public, Roster: []core.Device{n.mgrDev}, Version: 3})
	if err := strangerStore.SetManager(n.mgrTr.self, []netip.AddrPort{n.mgrAddr}); err != nil {
		t.Fatal(err)
	}
	strangerCh := &ControlChannel{Transport: strangerTr, Store: strangerStore, Self: strangerTr.self}
	if _, err := strangerCh.subscribeOnce(ctx); err == nil {
		t.Fatal("expected a stranger's subscribe to fail")
	} else if !strings.Contains(err.Error(), "not a roster member") {
		t.Fatalf("stranger subscribe error = %v, want 'not a roster member'", err)
	}

	// Revoked member: B is removed from the roster by the revoke.
	// The subscribe must fail — in the fake net the manager's
	// handleConn closes the connection before dispatching the
	// stream, so the failure surfaces as a closed-stream write/read
	// error; on the real network (I4, legacy 5) the QUIC handshake
	// itself refuses the revoked peer and the dial fails. Either
	// way no version frame is ever delivered.
	if err := n.mgrStore.Revoke(n.memberBTr.self); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	revokedCh := &ControlChannel{Transport: n.memberBTr, Store: n.memberBStore, Self: n.memberBTr.self}
	if _, err := revokedCh.subscribeOnce(ctx); err == nil {
		t.Fatal("expected a revoked member's subscribe to fail")
	}
}

// brokenStream is a Stream whose writes always fail.
type brokenStream struct{}

func (brokenStream) Read([]byte) (int, error)  { return 0, io.EOF }
func (brokenStream) Write([]byte) (int, error) { return 0, errors.New("broken stream") }
func (brokenStream) Close() error              { return nil }

// TestSubscriberRegistryBroadcastDropsFailed: a broadcast to a
// subscriber whose stream is broken drops that subscriber instead of
// stalling the broadcast or keeping a dead entry.
func TestSubscriberRegistryBroadcastDropsFailed(t *testing.T) {
	reg := NewSubscriberRegistry()
	var peer core.PeerID
	peer[0] = 0x42
	reg.Add(peer, brokenStream{}, 1)
	if reg.Count() != 1 {
		t.Fatalf("registry count = %d, want 1", reg.Count())
	}
	reg.Broadcast(2)
	if reg.Count() != 0 {
		t.Fatalf("registry count after failed broadcast = %d, want 0", reg.Count())
	}
}
