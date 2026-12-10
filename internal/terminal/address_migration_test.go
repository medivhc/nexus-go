package terminal

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/platform"
)

// Address-migration wiring tests (I5 D1, M3): the Manager's
// migration loop must migrate a live attach connection when its
// egress moves, skip it when the egress did not move, leave a failed
// migration on its old path, and never touch a connection that
// cannot migrate. The link is in-process (net.Pipe pairs, like
// migrationPair), so these tests run in the sandbox; the egress is
// scripted through the Manager's egressForFn seam instead of the
// OS routing table, and the connection is a fake Migrator — the real
// QUIC Migrate behaviour is covered by internal/transport's
// migration tests and by the live two-node test (see I5-fix-d1.md).

// migMemConn is a memConn that also implements migratableConn: its
// Migrate records the call and either succeeds (returning the
// requested address as bound) or fails with hub.migrateErr.
type migMemConn struct {
	*memConn
	hub    *migHub
	remote netip.AddrPort
}

func (c *migMemConn) Migrate(ctx context.Context, newLocal netip.AddrPort) (netip.AddrPort, error) {
	c.hub.mu.Lock()
	c.hub.calls = append(c.hub.calls, newLocal)
	err := c.hub.migrateErr
	c.hub.mu.Unlock()
	if err != nil {
		return netip.AddrPort{}, err
	}
	return newLocal, nil
}

func (c *migMemConn) RemoteAddr() net.Addr {
	return net.UDPAddrFromAddrPort(c.remote)
}

// migHub mirrors linkHub.pipeConn, but the client connection it
// returns is migratable. It counts dials (a re-dial is exactly one
// more dial) and records Migrate calls.
type migHub struct {
	mu         sync.Mutex
	server     *Manager
	peer       core.PeerID
	dials      int
	calls      []netip.AddrPort
	migrateErr error
}

func (h *migHub) dialer() *Dialer {
	return &Dialer{
		Direct: func(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (Conn, error) {
			return h.pipeConn(ctx)
		},
	}
}

func (h *migHub) pipeConn(ctx context.Context) (Conn, error) {
	c, s := net.Pipe()
	bc := newBlackholeConn(c)
	h.mu.Lock()
	h.dials++
	h.mu.Unlock()
	go func() {
		var kind [1]byte
		if _, err := readFull(s, kind[:]); err != nil {
			return
		}
		if kind[0] != 0x02 {
			_ = s.Close()
			return
		}
		h.server.ServeStream(context.Background(), h.peer, &memStream{s})
	}()
	return &migMemConn{
		memConn: &memConn{
			open:  func(k byte) (Stream, error) { return &memStream{bc}, nil },
			close: func() error { return bc.Close() },
		},
		hub:    h,
		remote: netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 9, 9, 9}), 15441),
	}, nil
}

func (h *migHub) dialCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dials
}

func (h *migHub) migrateCalls() []netip.AddrPort {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]netip.AddrPort(nil), h.calls...)
}

// scriptedEgress is the test seam for the egress derivation: the
// test flips cur to simulate the OS routing table moving the
// connection's egress to a new address.
type scriptedEgress struct {
	mu  sync.Mutex
	cur netip.Addr
}

func (s *scriptedEgress) get(remote netip.AddrPort) (netip.Addr, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur, nil
}

func (s *scriptedEgress) set(a netip.Addr) {
	s.mu.Lock()
	s.cur = a
	s.mu.Unlock()
}

// stubAddrSource feeds scripted address changes to the migration
// loop.
type stubAddrSource struct{ ch chan platform.AddrChange }

func (s stubAddrSource) Changes() <-chan platform.AddrChange { return s.ch }

// migPair builds a client/server Manager pair over a migHub, with
// the migration loop running on the client from the stub source and
// the egress scripted. The caller drives the loop by sending on src.
func migPair(t *testing.T) (*Manager, *Manager, *migHub, *fakeExecutor, stubAddrSource, *scriptedEgress) {
	t.Helper()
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

	hub := &migHub{server: server, peer: selfA}
	client := testManager(t, t.TempDir(), "alpha", selfA, rosterA, &fakeExecutor{}, hub.dialer())
	shrinkTimings(client, server, 2*time.Second)

	eg := &scriptedEgress{cur: netip.MustParseAddr("10.0.0.1")}
	client.egressForFn = eg.get
	src := stubAddrSource{ch: make(chan platform.AddrChange, 4)}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	client.StartAddressMigration(ctx, src)
	return client, server, hub, exB, src, eg
}

// attachTickSession opens a remote session on beta and attaches to
// it; it waits until the pump has registered as a migration
// candidate (i.e. the stream is up) and the first tick has arrived,
// then returns the subscription and the server handle.
func attachTickSession(t *testing.T, client *Manager, exB *fakeExecutor) (*Subscription, *fakeHandle) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	id, err := client.Open(ctx, "beta", "tail -f /dev/null")
	if err != nil {
		t.Fatal(err)
	}
	sub, err := client.Attach(ctx, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sub.Close)
	handle := exB.lastHandle()
	if handle == nil {
		t.Fatal("server created no session process")
	}
	handle.emit("stdout", "one\n")
	if got := readChunks(t, sub, 1, 5*time.Second); got != "one\n" {
		t.Fatalf("before migration: got %q, want %q", got, "one\n")
	}
	waitFor(t, 5*time.Second, func() bool {
		client.migMu.Lock()
		defer client.migMu.Unlock()
		return len(client.migPumps) == 1
	})
	return sub, handle
}

// TestAddressChangeMigratesLiveConn: the egress moves (scripted) and
// an address change arrives — the loop must call Migrate once with
// the new egress, and the session must keep delivering on the SAME
// connection (no re-dial: dial count stays 1).
func TestAddressChangeMigratesLiveConn(t *testing.T) {
	client, _, hub, exB, src, eg := migPair(t)
	sub, handle := attachTickSession(t, client, exB)
	_ = sub

	oldEgress := netip.MustParseAddr("10.0.0.1")
	newEgress := netip.MustParseAddr("10.0.0.2")
	baseDials := hub.dialCount()
	eg.set(newEgress)
	src.ch <- platform.AddrChange{
		Addrs:   []netip.Addr{newEgress},
		Added:   []netip.Addr{newEgress},
		Removed: []netip.Addr{oldEgress},
	}
	waitFor(t, 5*time.Second, func() bool { return len(hub.migrateCalls()) == 1 })
	calls := hub.migrateCalls()
	if calls[0].Addr() != newEgress || calls[0].Port() != 0 {
		t.Fatalf("Migrate called with %v, want %v:0", calls[0], newEgress)
	}
	if n := hub.dialCount(); n != baseDials {
		t.Fatalf("dial count = %d, want %d (migration must not re-dial)", n, baseDials)
	}
	// The session survives on the same stream: the next tick still
	// arrives, with no re-dial behind it.
	handle.emit("stdout", "two\n")
	if got := readChunks(t, sub, 1, 5*time.Second); got != "two\n" {
		t.Fatalf("after migration: got %q, want %q", got, "two\n")
	}
	if n := hub.dialCount(); n != baseDials {
		t.Fatalf("dial count after tick = %d, want %d", n, baseDials)
	}
	// A repeat of the same change must not migrate again: the
	// recorded egress is already the new one.
	src.ch <- platform.AddrChange{
		Addrs:   []netip.Addr{newEgress},
		Added:   []netip.Addr{newEgress},
		Removed: []netip.Addr{oldEgress},
	}
	time.Sleep(500 * time.Millisecond)
	if n := len(hub.migrateCalls()); n != 1 {
		t.Fatalf("migrate calls = %d, want 1 (repeat change must not re-migrate)", n)
	}
}

// TestAddressChangeWithoutEgressMoveSkipsMigrate: an address change
// that does not move this connection's egress (an unrelated
// interface came or went) must not call Migrate at all.
func TestAddressChangeWithoutEgressMoveSkipsMigrate(t *testing.T) {
	client, _, hub, exB, src, _ := migPair(t)
	_, _ = attachTickSession(t, client, exB)
	baseDials := hub.dialCount()
	src.ch <- platform.AddrChange{
		Addrs:   []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.9")},
		Added:   []netip.Addr{netip.MustParseAddr("10.0.0.9")},
		Removed: nil,
	}
	time.Sleep(500 * time.Millisecond)
	if n := len(hub.migrateCalls()); n != 0 {
		t.Fatalf("migrate calls = %d, want 0 (egress did not move)", n)
	}
	if n := hub.dialCount(); n != baseDials {
		t.Fatalf("dial count = %d, want %d", n, baseDials)
	}
}

// TestMigrateFailureLeavesSessionUsable: Migrate fails (probe
// cannot validate the new path) — the connection must stay on its
// old path, the session must keep delivering, and no re-dial must
// be forced by the failure itself. The re-dial fallback is still
// intact for a genuinely dead path (proven by the blackhole tests);
// this test pins the failure branch to "do nothing, log, carry on".
func TestMigrateFailureLeavesSessionUsable(t *testing.T) {
	client, _, hub, exB, src, eg := migPair(t)
	hub.migrateErr = errors.New("probe: new path did not validate")
	sub, handle := attachTickSession(t, client, exB)
	_ = sub
	baseDials := hub.dialCount()

	eg.set(netip.MustParseAddr("10.0.0.2"))
	src.ch <- platform.AddrChange{
		Addrs:   []netip.Addr{netip.MustParseAddr("10.0.0.2")},
		Added:   []netip.Addr{netip.MustParseAddr("10.0.0.2")},
		Removed: []netip.Addr{netip.MustParseAddr("10.0.0.1")},
	}
	waitFor(t, 5*time.Second, func() bool { return len(hub.migrateCalls()) == 1 })
	if n := hub.dialCount(); n != baseDials {
		t.Fatalf("dial count = %d, want %d (failed migration must not re-dial)", n, baseDials)
	}
	handle.emit("stdout", "two\n")
	if got := readChunks(t, sub, 1, 5*time.Second); got != "two\n" {
		t.Fatalf("after failed migration: got %q, want %q", got, "two\n")
	}
}

// TestNonMigratableConnSkipped: a plain (relay-style) connection
// without Migrate is ignored by the loop — no panic, no call, and
// the session keeps working on the re-dial fallback.
func TestNonMigratableConnSkipped(t *testing.T) {
	client, _, hub, exB := migrationPair(t, 2*time.Second)
	_ = hub
	src := stubAddrSource{ch: make(chan platform.AddrChange, 4)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client.StartAddressMigration(ctx, src)
	sub, handle := attachTickSession(t, client, exB)
	_ = sub
	src.ch <- platform.AddrChange{
		Addrs:   []netip.Addr{netip.MustParseAddr("10.0.0.2")},
		Added:   []netip.Addr{netip.MustParseAddr("10.0.0.2")},
		Removed: []netip.Addr{netip.MustParseAddr("10.0.0.1")},
	}
	handle.emit("stdout", "two\n")
	if got := readChunks(t, sub, 1, 5*time.Second); got != "two\n" {
		t.Fatalf("after change on non-migratable conn: got %q, want %q", got, "two\n")
	}
}

// TestRemoteOf prefers the connection's own RemoteAddr (read once,
// at attach), falls back to the first dialled address, and reports
// zero when neither exists.
func TestRemoteOf(t *testing.T) {
	remote := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 9, 9, 9}), 15441)
	c := &migMemConn{remote: remote}
	dev := core.Device{Addrs: []netip.AddrPort{
		netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 9, 9, 8}), 15441),
	}}
	if got := remoteOf(c, dev); got != remote {
		t.Fatalf("remoteOf = %v, want %v (connection's RemoteAddr)", got, remote)
	}
	plain := &memConn{}
	if got := remoteOf(plain, dev); got != dev.Addrs[0] {
		t.Fatalf("remoteOf = %v, want %v (first dialled address)", got, dev.Addrs[0])
	}
	if got := remoteOf(plain, core.Device{}); got.IsValid() {
		t.Fatalf("remoteOf = %v, want invalid (no remote anywhere)", got)
	}
}

// TestEgressForAddrLoopback: the UDP-connect trick returns the
// loopback address for a loopback remote, without sending a packet
// (so it works even where UDP sends are blocked). An unspecified or
// invalid remote is an error, never a guessed address.
func TestEgressForAddrLoopback(t *testing.T) {
	got, err := egressForAddr(netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 1234))
	if err != nil {
		t.Fatalf("egressForAddr(loopback): %v", err)
	}
	if got != netip.AddrFrom4([4]byte{127, 0, 0, 1}) {
		t.Fatalf("egressForAddr(loopback) = %v, want 127.0.0.1", got)
	}
	if _, err := egressForAddr(netip.AddrPort{}); err == nil {
		t.Fatal("egressForAddr(zero): want an error, got nil")
	}
}
