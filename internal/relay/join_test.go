package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/transport"
	"google.golang.org/protobuf/proto"
)

// managerFixture is a manager daemon listening on a fake transport, with
// its own roster entry already admitted and one issued join code.
type managerFixture struct {
	hub     *fakeHub
	tr      *fakeTransport
	store   *memStore
	codes   *memCodeBook
	root    identity.RootKey
	addr    string
	code    string
	server  *Server
	cancel  context.CancelFunc
	manager core.Device
}

func setupManager(t *testing.T, codeTTL time.Duration) *managerFixture {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	hub := newFakeHub()
	tr := newFakeTransport(t, hub)
	addr := mustAddr("127.0.0.1:14433")
	if err := tr.Listen(addr); err != nil {
		t.Fatal(err)
	}
	root := newRootKey(t)
	store := newMemStore(tr.self, tr.priv, root)
	manager := core.Device{
		PeerID:   tr.self,
		Name:     "manager",
		Addrs:    []netip.AddrPort{addr},
		Caps:     DefaultCaps(),
		Version:  Version,
		LastSeen: time.Now(),
		Online:   true,
	}
	sig, err := SignRosterEntry(root, manager)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddDevice(manager, sig); err != nil {
		t.Fatal(err)
	}
	codes := newMemCodeBook()
	code := "ABCDEF-GHIJKL"
	codes.Issue(code, codeTTL)
	srv := &Server{Transport: tr, Store: store, Verifier: codes, Self: tr.self}
	go func() {
		_ = srv.Serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		_ = tr.Close()
	})
	return &managerFixture{
		hub: hub, tr: tr, store: store, codes: codes, root: root,
		addr: addr.String(), code: code, server: srv, cancel: cancel, manager: manager,
	}
}

func (m *managerFixture) join(t *testing.T, code, name string) (*identity.RosterEntry, error) {
	t.Helper()
	joiner := newFakeTransport(t, m.hub)
	return Join(context.Background(), joiner, []netip.AddrPort{mustAddr(m.addr)}, code, name, []string{"127.0.0.1:14434"}, joiner.self)
}

// ---- join via relay (B1) ----

// relayJoinNet is a fake network for join-via-relay tests: a manager
// serving joins, a relay forwarding 0x05 streams, and a requester. The
// relay's roster holds all three nodes (admission needs requester and
// target to be members); the manager's roster holds only itself until a
// joiner is admitted. The requester's local roster is built per test: it
// decides what the pool can see (relay candidate, manager entry with a
// live or dead address).
type relayJoinNet struct {
	hub       *fakeHub
	root      identity.RootKey
	manager   *fakeTransport
	mgrStore  *memStore
	mgrDev    core.Device
	mgrAddr   netip.AddrPort
	relay     *fakeTransport
	relayDev  core.Device
	relayAddr netip.AddrPort
	requester *fakeTransport
	reqDev    core.Device
	codes     *memCodeBook
	code      string
	deadAddr  netip.AddrPort // nothing listens here: direct dial fails
	cancel    context.CancelFunc
}

func setupRelayJoinNet(t *testing.T) *relayJoinNet {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	hub := newFakeHub()
	root := newRootKey(t)

	mgrTr := newFakeTransport(t, hub)
	mgrAddr := mustAddr("127.0.0.1:14470")
	if err := mgrTr.Listen(mgrAddr); err != nil {
		t.Fatal(err)
	}
	mgrDev := core.Device{PeerID: mgrTr.self, Name: "manager", Addrs: []netip.AddrPort{mgrAddr}, Caps: DefaultCaps(), Version: Version, LastSeen: time.Now(), Online: true}
	mgrStore := newMemStore(mgrTr.self, mgrTr.priv, root)
	sig, err := SignRosterEntry(root, mgrDev)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgrStore.AddDevice(mgrDev, sig); err != nil {
		t.Fatal(err)
	}
	codes := newMemCodeBook()
	code := "ABCDEF-GHIJKL"
	codes.Issue(code, 10*time.Minute)
	mgrSrv := &Server{Transport: mgrTr, Store: mgrStore, Verifier: codes, Self: mgrTr.self}
	go func() { _ = mgrSrv.Serve(ctx) }()

	relayTr := newFakeTransport(t, hub)
	relayAddr := mustAddr("127.0.0.1:14471")
	if err := relayTr.Listen(relayAddr); err != nil {
		t.Fatal(err)
	}
	relayDev := core.Device{PeerID: relayTr.self, Name: "racknerd", Addrs: []netip.AddrPort{relayAddr}, Caps: map[string]string{"relay": "1"}, Version: Version, LastSeen: time.Now(), Online: true}
	// The relay is already a member of the manager's network (it joined
	// earlier): the manager's roster holds it. That matters because on
	// the downstream leg the manager sees the relay, not the joiner, as
	// the requester — the Forwarder's membership check passes only when
	// the previous hop is a member.
	sig, err = SignRosterEntry(root, relayDev)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgrStore.AddDevice(relayDev, sig); err != nil {
		t.Fatal(err)
	}

	reqTr := newFakeTransport(t, hub)
	reqDev := core.Device{PeerID: reqTr.self, Name: "laptop", Addrs: []netip.AddrPort{mustAddr("127.0.0.1:14472")}, Caps: DefaultCaps(), Version: Version, LastSeen: time.Now(), Online: true}

	relayStore := rosterStore(t, relayTr.self, relayTr.priv, root, relayDev, mgrDev, reqDev)
	relaySrv := &Server{Transport: relayTr, Store: relayStore, Self: relayTr.self}
	go func() { _ = relaySrv.Serve(ctx) }()

	t.Cleanup(func() {
		cancel()
		_ = mgrTr.Close()
		_ = relayTr.Close()
	})
	return &relayJoinNet{
		hub: hub, root: root,
		manager: mgrTr, mgrStore: mgrStore, mgrDev: mgrDev, mgrAddr: mgrAddr,
		relay: relayTr, relayDev: relayDev, relayAddr: relayAddr,
		requester: reqTr, reqDev: reqDev,
		codes: codes, code: code, deadAddr: mustAddr("127.0.0.1:14479"),
		cancel: cancel,
	}
}

// requesterStore builds the requester's local roster: itself, the relay
// (relay cap), and the manager at the given addresses.
func (n *relayJoinNet) requesterStore(t *testing.T, mgrAddrs []netip.AddrPort) *memStore {
	t.Helper()
	mgr := n.mgrDev
	mgr.Addrs = mgrAddrs
	return rosterStore(t, n.requester.self, n.requester.priv, n.root, n.reqDev, n.relayDev, mgr)
}

func TestJoinViaRelayFallback(t *testing.T) {
	n := setupRelayJoinNet(t)
	// The manager is known only at a dead address locally, so the
	// direct dial fails; the roster holds the relay, so fallback must
	// carry the join through it end to end.
	store := n.requesterStore(t, []netip.AddrPort{n.deadAddr})
	pool := NewPool(n.requester, store, n.requester.self)
	entry, err := JoinWithOptions(context.Background(), n.requester, []netip.AddrPort{n.deadAddr}, n.code, "laptop", []string{"127.0.0.1:14472"}, n.requester.self, JoinOptions{Pool: pool, ManagerPeer: n.mgrDev.PeerID})
	if err != nil {
		t.Fatalf("join via relay fallback failed: %v", err)
	}
	if entry.Self.PeerID != n.requester.self {
		t.Fatalf("self peer mismatch: got %x want %x", entry.Self.PeerID, n.requester.self)
	}
	if len(entry.Roster) != 3 {
		t.Fatalf("roster size = %d, want 3 (manager + relay + joiner)", len(entry.Roster))
	}
	// The manager really admitted the joiner — by identity, not just
	// by count: the rostered entry must carry the joiner's name, not
	// the relay's (the relay delivered the stream, the joiner owns it).
	roster, err := n.mgrStore.Roster()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range roster {
		if d.PeerID == n.requester.self {
			found = true
			if d.Name != "laptop" {
				t.Fatalf("rostered joiner name = %q, want %q (manager rostered the wrong identity)", d.Name, "laptop")
			}
		}
	}
	if !found {
		t.Fatal("joiner not in manager roster after relayed join")
	}
}

func TestJoinViaRelayForced(t *testing.T) {
	n := setupRelayJoinNet(t)
	// The requester's local roster has NO relay entry at all (fresh
	// joiner): the forced path dials the relay by address, learning
	// its identity from the certificate.
	// Strip the relay from the local roster: rebuild with only self + manager.
	mgrDead := n.mgrDev
	mgrDead.Addrs = []netip.AddrPort{n.deadAddr}
	store := rosterStore(t, n.requester.self, n.requester.priv, n.root, n.reqDev, mgrDead)
	pool := NewPool(n.requester, store, n.requester.self)
	if got := pool.Candidates(n.mgrDev.PeerID); len(got) != 0 {
		t.Fatalf("candidates = %d, want 0 (no relay in local roster)", len(got))
	}
	relayAddr := n.relayAddr
	entry, err := JoinWithOptions(context.Background(), n.requester, []netip.AddrPort{n.deadAddr}, n.code, "laptop", []string{"127.0.0.1:14472"}, n.requester.self, JoinOptions{Pool: pool, ManagerPeer: n.mgrDev.PeerID, ViaRelay: []netip.AddrPort{relayAddr}})
	if err != nil {
		t.Fatalf("forced join via relay failed: %v", err)
	}
	if entry.Self.PeerID != n.requester.self {
		t.Fatalf("self peer mismatch: got %x want %x", entry.Self.PeerID, n.requester.self)
	}
}

func TestJoinBundleRelayDeadFallsBackDirect(t *testing.T) {
	n := setupRelayJoinNet(t)
	// Bundle shape (review M5): the relay is named but dead
	// (nothing listens at deadAddr), the manager is directly
	// reachable, and the identity is expected (as a bundle
	// supplies it). The join must fall back to a direct dial and
	// say so — not fail on the dead relay.
	store := n.requesterStore(t, []netip.AddrPort{n.mgrAddr})
	pool := NewPool(n.requester, store, n.requester.self)
	var notes []string
	var mu sync.Mutex
	entry, err := JoinWithOptions(context.Background(), n.requester, []netip.AddrPort{n.mgrAddr}, n.code, "laptop", []string{"127.0.0.1:14472"}, n.requester.self, JoinOptions{
		Pool: pool, ManagerPeer: n.mgrDev.PeerID,
		ViaRelay: []netip.AddrPort{n.deadAddr}, ViaRelaySoft: true,
		ExpectPeer: n.mgrDev.PeerID,
		Logf: func(format string, args ...any) {
			mu.Lock()
			notes = append(notes, fmt.Sprintf(format, args...))
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("join with dead bundle relay failed, want a direct fallback: %v", err)
	}
	if entry.Self.PeerID != n.requester.self {
		t.Fatalf("self peer mismatch: got %x want %x", entry.Self.PeerID, n.requester.self)
	}
	sawFallback := false
	for _, note := range notes {
		if strings.Contains(note, "joined direct instead") {
			sawFallback = true
		}
	}
	if !sawFallback {
		t.Fatalf("no direct-fallback note logged (notes=%v): the operator must be told the bundle relay was skipped", notes)
	}
}

func TestJoinExplicitViaRelayDeadDoesNotFallBack(t *testing.T) {
	n := setupRelayJoinNet(t)
	// Explicit --via-relay stays forced (review M5): a dead relay
	// is a join failure even though the manager is directly
	// reachable — and the code must survive for a direct retry.
	store := n.requesterStore(t, []netip.AddrPort{n.mgrAddr})
	pool := NewPool(n.requester, store, n.requester.self)
	_, err := JoinWithOptions(context.Background(), n.requester, []netip.AddrPort{n.mgrAddr}, n.code, "laptop", []string{"127.0.0.1:14472"}, n.requester.self, JoinOptions{
		Pool: pool, ManagerPeer: n.mgrDev.PeerID,
		ViaRelay:   []netip.AddrPort{n.deadAddr},
		ExpectPeer: n.mgrDev.PeerID,
	})
	if err == nil {
		t.Fatal("forced join via a dead relay succeeded, want a failure (no direct fallback)")
	}
	if !strings.Contains(err.Error(), "relay addresses failed") {
		t.Fatalf("error = %v, want it to report the failed relay addresses", err)
	}
	// The code was never presented, so the same code still joins
	// direct.
	entry, err := JoinWithOptions(context.Background(), n.requester, []netip.AddrPort{n.mgrAddr}, n.code, "laptop", []string{"127.0.0.1:14472"}, n.requester.self, JoinOptions{
		Pool: pool, ManagerPeer: n.mgrDev.PeerID, ExpectPeer: n.mgrDev.PeerID,
	})
	if err != nil {
		t.Fatalf("direct retry with the same code failed (the code was burned by the failed forced join): %v", err)
	}
	if entry.Self.PeerID != n.requester.self {
		t.Fatalf("self peer mismatch: got %x want %x", entry.Self.PeerID, n.requester.self)
	}
}

func TestJoinDirectPreferredWhenReachable(t *testing.T) {
	n := setupRelayJoinNet(t)
	// Direct works: the relay path must not interfere.
	store := n.requesterStore(t, []netip.AddrPort{n.mgrAddr})
	pool := NewPool(n.requester, store, n.requester.self)
	entry, err := JoinWithOptions(context.Background(), n.requester, []netip.AddrPort{n.mgrAddr}, n.code, "laptop", []string{"127.0.0.1:14472"}, n.requester.self, JoinOptions{Pool: pool, ManagerPeer: n.mgrDev.PeerID})
	if err != nil {
		t.Fatalf("direct join with pool present failed: %v", err)
	}
	if entry.Self.PeerID != n.requester.self {
		t.Fatalf("self peer mismatch: got %x want %x", entry.Self.PeerID, n.requester.self)
	}
}

func TestJoinNoRelayFallbackWhenManagerUnknown(t *testing.T) {
	n := setupRelayJoinNet(t)
	// Direct fails and the manager's identity is unknown, so there is
	// nothing a relay dial could name: the join fails with the direct
	// error instead of hanging or mis-dialing.
	store := n.requesterStore(t, []netip.AddrPort{n.deadAddr})
	pool := NewPool(n.requester, store, n.requester.self)
	_, err := JoinWithOptions(context.Background(), n.requester, []netip.AddrPort{n.deadAddr}, n.code, "laptop", []string{"127.0.0.1:14472"}, n.requester.self, JoinOptions{Pool: pool})
	if err == nil {
		t.Fatal("expected join to fail when direct fails and the manager is unknown")
	} else if !strings.Contains(err.Error(), "dial manager") {
		t.Fatalf("error should mention dial manager, got: %v", err)
	}
	// Forcing via a relay without the manager's identity is a clear
	// error too, not a zero-target dial.
	relayAddr := n.relayAddr
	_, err = JoinWithOptions(context.Background(), n.requester, []netip.AddrPort{n.deadAddr}, n.code, "laptop", []string{"127.0.0.1:14472"}, n.requester.self, JoinOptions{Pool: pool, ViaRelay: []netip.AddrPort{relayAddr}})
	if err == nil {
		t.Fatal("expected forced via-relay join to fail without the manager's identity")
	} else if !strings.Contains(err.Error(), "manager's identity") {
		t.Fatalf("error should mention the manager's identity, got: %v", err)
	}
}

func TestJoinSuccessClosedLoop(t *testing.T) {
	m := setupManager(t, 10*time.Minute)
	joiner := newFakeTransport(t, m.hub)

	entry, err := Join(context.Background(), joiner, []netip.AddrPort{mustAddr(m.addr)}, m.code, "laptop", []string{"127.0.0.1:14434"}, joiner.self)
	if err != nil {
		t.Fatalf("join failed: %v", err)
	}
	if entry.Self.PeerID != joiner.self {
		t.Fatalf("self peer mismatch: got %x want %x", entry.Self.PeerID, joiner.self)
	}
	if string(entry.Root) != string(m.root.Public) {
		t.Fatal("root public key mismatch")
	}
	if len(entry.Roster) != 2 {
		t.Fatalf("roster size = %d, want 2 (manager + joiner)", len(entry.Roster))
	}
	if entry.Version == 0 {
		t.Fatal("roster version is 0")
	}
	// The joiner's caps from the Handshake are recorded in the roster.
	roster, err := m.store.Roster()
	if err != nil {
		t.Fatal(err)
	}
	var found *core.Device
	for i := range roster {
		if roster[i].PeerID == joiner.self {
			found = &roster[i]
		}
	}
	if found == nil {
		t.Fatal("joiner not in manager roster after join")
	}
	if found.Caps["relay"] != "1" || found.Name != "laptop" {
		t.Fatalf("roster entry not recorded from handshake/request: %+v", found)
	}
	// Persisting the join result locally works and keeps the roster.
	local := newMemStore(joiner.self, joiner.priv, identity.RootKey{})
	local.ImportJoin(entry)
	got, err := local.Roster()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("imported roster size = %d, want 2", len(got))
	}
}

func TestJoinExpiredCodeRefused(t *testing.T) {
	m := setupManager(t, -time.Minute) // already expired at issuance
	if _, err := m.join(t, m.code, "laptop"); err == nil {
		t.Fatal("expected expired code to be refused")
	} else if !strings.Contains(err.Error(), "expired") {
		t.Fatalf("error should mention expiry, got: %v", err)
	}
}

func TestJoinRevokedCodeRefused(t *testing.T) {
	m := setupManager(t, 10*time.Minute)
	m.codes.Revoke(m.code)
	if _, err := m.join(t, m.code, "laptop"); err == nil {
		t.Fatal("expected revoked code to be refused")
	} else if !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("error should mention revocation, got: %v", err)
	}
}

func TestJoinUnknownCodeRefused(t *testing.T) {
	m := setupManager(t, 10*time.Minute)
	if _, err := m.join(t, "ZZZZZZ-ZZZZZZ", "laptop"); err == nil {
		t.Fatal("expected unknown code to be refused")
	} else if !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("error should mention unknown code, got: %v", err)
	}
}

// failWriteStream passes reads through and fails every write: it models
// a peer whose response can never be delivered.
type failWriteStream struct{ Stream }

func (s failWriteStream) Write(p []byte) (int, error) {
	return 0, errors.New("failWriteStream: write failed")
}

// TestJoinCodeNotConsumedOnWriteFailure (m1): when the manager's response
// write fails, the code must stay usable — the joiner retries with the
// same code and joins.
func TestJoinCodeNotConsumedOnWriteFailure(t *testing.T) {
	m := setupManager(t, 10*time.Minute)
	joiner := newFakeTransport(t, m.hub)

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		defer client.Close()
		_ = WriteFrame(client, &nexusv1.Handshake{Caps: DefaultCaps(), Version: Version, DeviceName: "laptop"})
		_ = WriteFrame(client, &nexusv1.JoinRequest{Code: m.code, DeviceName: "laptop", Addrs: []string{"127.0.0.1:14434"}})
		// Let the handler run into its failed write, then close.
		time.Sleep(100 * time.Millisecond)
	}()
	handler := &JoinHandler{Store: m.store, Verifier: m.codes}
	if err := handler.HandleAs(context.Background(), joiner.self, failWriteStream{server}); err == nil {
		t.Fatal("expected HandleAs to fail on the broken response write")
	} else if !strings.Contains(err.Error(), "write response") {
		t.Fatalf("error should mention write response, got: %v", err)
	}
	// The code survived: still valid, and a retry with it joins.
	if err := m.codes.CheckCode(m.code); err != nil {
		t.Fatalf("code should still be usable after failed write, CheckCode: %v", err)
	}
	entry, err := Join(context.Background(), joiner, []netip.AddrPort{mustAddr(m.addr)}, m.code, "laptop", []string{"127.0.0.1:14434"}, joiner.self)
	if err != nil {
		t.Fatalf("retry join with the same code failed: %v", err)
	}
	if entry.Self.PeerID != joiner.self {
		t.Fatalf("self peer mismatch: got %x want %x", entry.Self.PeerID, joiner.self)
	}
	// And now the code is spent: a third join with it is refused.
	// The manager consumes the code just after the response is sent, in
	// its own goroutine, so wait for that to land first — asserting
	// immediately would race it.
	waitCodeSpent(t, m.codes, m.code)
	if _, err := m.join(t, m.code, "laptop"); err == nil {
		t.Fatal("expected code to be spent after the successful join")
	} else if !strings.Contains(err.Error(), "already used") {
		t.Fatalf("error should mention already used, got: %v", err)
	}
}

// driveJoin runs one join exchange against handler over a net.Pipe
// and returns the client's verdict: nil when the manager's status
// frame says ok, the refusal error otherwise.
func driveJoin(t *testing.T, handler *JoinHandler, peer core.PeerID, code, name string) error {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	done := make(chan error, 1)
	go func() {
		defer client.Close()
		if err := WriteFrame(client, &nexusv1.Handshake{Caps: DefaultCaps(), Version: Version, DeviceName: name}); err != nil {
			done <- err
			return
		}
		if err := WriteFrame(client, &nexusv1.JoinRequest{Code: code, DeviceName: name, Addrs: []string{"127.0.0.1:14434"}}); err != nil {
			done <- err
			return
		}
		_, err := ReadStatusFrame(client)
		done <- err
	}()
	_ = handler.HandleAs(context.Background(), peer, server)
	return <-done
}

func codeLocksLen(h *JoinHandler) int {
	h.codeMu.Lock()
	defer h.codeMu.Unlock()
	return len(h.codeLocks)
}

// TestCodeLocksCleanedUp (I4, legacy 9): the per-code lock map is
// reference-counted, so entries disappear when the last holder
// releases — the map no longer grows by one entry per distinct code
// ever presented. Sequential joins with distinct codes leave the map
// empty, and a concurrent double-spend (two joiners, one code) still
// admits exactly one device while leaving the map empty afterwards.
func TestCodeLocksCleanedUp(t *testing.T) {
	m := setupManager(t, 10*time.Minute)
	handler := &JoinHandler{Store: m.store, Verifier: m.codes}
	for _, c := range []string{"AAAAAA-AAAAAA", "BBBBBB-BBBBBB"} {
		m.codes.Issue(c, 10*time.Minute)
	}
	joiner1 := newFakeTransport(t, m.hub)
	joiner2 := newFakeTransport(t, m.hub)
	if err := driveJoin(t, handler, joiner1.self, "AAAAAA-AAAAAA", "laptop-1"); err != nil {
		t.Fatalf("first join: %v", err)
	}
	if err := driveJoin(t, handler, joiner2.self, "BBBBBB-BBBBBB", "laptop-2"); err != nil {
		t.Fatalf("second join: %v", err)
	}
	if n := codeLocksLen(handler); n != 0 {
		t.Fatalf("codeLocks has %d entries after two sequential joins, want 0", n)
	}

	// Concurrent double-spend: two joiners present the same code at
	// once. The per-code mutex serialises them, so exactly one is
	// admitted and the other is refused as already used.
	m.codes.Issue("CCCCCC-CCCCCC", 10*time.Minute)
	joiner3 := newFakeTransport(t, m.hub)
	joiner4 := newFakeTransport(t, m.hub)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, j := range []*fakeTransport{joiner3, joiner4} {
		wg.Add(1)
		go func(i int, j *fakeTransport) {
			defer wg.Done()
			errs[i] = driveJoin(t, handler, j.self, "CCCCCC-CCCCCC", "laptop-3")
		}(i, j)
	}
	wg.Wait()
	var ok, refused int
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case strings.Contains(err.Error(), "already used"):
			refused++
		default:
			t.Fatalf("concurrent join error = %v, want nil or already used", err)
		}
	}
	if ok != 1 || refused != 1 {
		t.Fatalf("concurrent double-spend: %d admitted, %d refused, want 1 and 1", ok, refused)
	}
	waitCodeSpent(t, m.codes, "CCCCCC-CCCCCC")
	if n := codeLocksLen(handler); n != 0 {
		t.Fatalf("codeLocks has %d entries after the concurrent joins, want 0", n)
	}
}

// waitCodeSpent polls until the code book reports the code spent (the
// manager consumes it just after sending the join response, in its own
// goroutine — a join returning does not yet imply the consume landed).
func waitCodeSpent(t *testing.T, codes *memCodeBook, code string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if err := codes.CheckCode(code); err != nil {
			if !strings.Contains(err.Error(), "already used") {
				t.Fatalf("code check = %v, want already used", err)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("code was not consumed within 2s")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestJoinCodeConsumedAfterSuccess: a code admits exactly one device —
// the second join with the same code is refused as already used.
func TestJoinCodeConsumedAfterSuccess(t *testing.T) {
	m := setupManager(t, 10*time.Minute)
	if _, err := m.join(t, m.code, "laptop"); err != nil {
		t.Fatalf("first join failed: %v", err)
	}
	waitCodeSpent(t, m.codes, m.code)
	if _, err := m.join(t, m.code, "laptop"); err == nil {
		t.Fatal("expected second join with the same code to be refused")
	} else if !strings.Contains(err.Error(), "already used") {
		t.Fatalf("error should mention already used, got: %v", err)
	}
}

// TestJoinRosterVersionFromStore (M1): the version in a JoinResponse is
// the store's roster version counter, not len(roster). Revoking a member
// (roster shrinks, version grows) separates the two: after manager (v1),
// joiner1 (v2), revoke joiner1 (v3), joiner2's response must carry v4
// while the roster it ships has only 2 entries.
func TestJoinRosterVersionFromStore(t *testing.T) {
	m := setupManager(t, 10*time.Minute)
	joiner1 := newFakeTransport(t, m.hub)
	if _, err := Join(context.Background(), joiner1, []netip.AddrPort{mustAddr(m.addr)}, m.code, "laptop", []string{"127.0.0.1:14434"}, joiner1.self); err != nil {
		t.Fatalf("first join failed: %v", err)
	}
	if err := m.store.Revoke(joiner1.self); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if v, err := m.store.RosterVersion(); err != nil || v != 3 {
		t.Fatalf("store version after revoke = %d (err %v), want 3", v, err)
	}
	// Issue a second code: the first was consumed by joiner1.
	code2 := "BBBBBB-CCCCCC"
	m.codes.Issue(code2, 10*time.Minute)
	joiner2 := newFakeTransport(t, m.hub)
	entry, err := Join(context.Background(), joiner2, []netip.AddrPort{mustAddr(m.addr)}, code2, "laptop", []string{"127.0.0.1:14434"}, joiner2.self)
	if err != nil {
		t.Fatalf("second join failed: %v", err)
	}
	if entry.Version != 4 {
		t.Fatalf("join response version = %d, want 4 (store counter, not len(roster)=%d)", entry.Version, len(entry.Roster))
	}
	if len(entry.Roster) != 2 {
		t.Fatalf("roster size = %d, want 2 (manager + joiner2)", len(entry.Roster))
	}
}

// mismatchedRootStore signs with one root and verifies with another, so
// every roster admission fails signature verification.
type mismatchedRootStore struct {
	*memStore
	wrongRoot identity.RootKey
}

func (s *mismatchedRootStore) Root() (identity.RootKey, error) { return s.wrongRoot, nil }

func TestJoinBadSignatureRosterRefused(t *testing.T) {
	hub := newFakeHub()
	tr := newFakeTransport(t, hub)
	addr := mustAddr("127.0.0.1:14433")
	if err := tr.Listen(addr); err != nil {
		t.Fatal(err)
	}
	realRoot := newRootKey(t)
	wrongRoot := newRootKey(t)
	inner := newMemStore(tr.self, tr.priv, realRoot)
	store := &mismatchedRootStore{memStore: inner, wrongRoot: wrongRoot}
	codes := newMemCodeBook()
	codes.Issue("ABCDEF-GHIJKL", 10*time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := &Server{Transport: tr, Store: store, Verifier: codes, Self: tr.self}
	go func() { _ = srv.Serve(ctx) }()
	t.Cleanup(func() { _ = tr.Close() })

	joiner := newFakeTransport(t, hub)
	_, err := Join(context.Background(), joiner, []netip.AddrPort{addr}, "ABCDEF-GHIJKL", "laptop", nil, joiner.self)
	if err == nil {
		t.Fatal("expected bad-signature roster admission to be refused")
	}
	if !strings.Contains(err.Error(), "rejected") && !strings.Contains(err.Error(), "signature") {
		t.Fatalf("error should mention rejection/signature, got: %v", err)
	}
}

func TestAddDeviceBadSignatureRejected(t *testing.T) {
	id, priv, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	root := newRootKey(t)
	store := newMemStore(id, priv, root)
	dev := core.Device{PeerID: id, Name: "x", Version: Version}
	if err := store.AddDevice(dev, []byte("not a signature")); err == nil {
		t.Fatal("expected AddDevice with a bad signature to fail")
	}
	if n, _ := store.Roster(); len(n) != 0 {
		t.Fatalf("roster size = %d after rejected add, want 0", len(n))
	}
}

func TestJoinResponseValidation(t *testing.T) {
	id, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	root := newRootKey(t)
	// Roster entry with a truncated peer_id must be rejected client-side.
	resp := &nexusv1.JoinResponse{
		Self:          &nexusv1.Device{PeerId: append([]byte(nil), id[:]...), Name: "laptop"},
		RootPublicKey: root.Public,
		Roster: []*nexusv1.Device{
			{PeerId: []byte{1, 2, 3}, Name: "broken"},
		},
		RosterVersion: 1,
	}
	if _, err := toRosterEntry(resp, id, core.PeerID{}); err == nil {
		t.Fatal("expected malformed roster entry to be rejected")
	}
	// Self identity differing from ours must be rejected.
	other, _, _ := identity.GenerateKey()
	resp.Roster = []*nexusv1.Device{{PeerId: append([]byte(nil), id[:]...), Name: "laptop"}}
	resp.Self = &nexusv1.Device{PeerId: append([]byte(nil), other[:]...), Name: "laptop"}
	if _, err := toRosterEntry(resp, id, core.PeerID{}); err == nil {
		t.Fatal("expected self-identity mismatch to be rejected")
	}
}

// ---- --expect-peer (N1) ----

// TestJoinExpectPeerDirectMatch: the manager's PeerID, passed as the
// expected identity, verifies against the authenticated connection
// peer on a direct join.
func TestJoinExpectPeerDirectMatch(t *testing.T) {
	m := setupManager(t, 10*time.Minute)
	joiner := newFakeTransport(t, m.hub)
	entry, err := JoinWithOptions(context.Background(), joiner, []netip.AddrPort{mustAddr(m.addr)}, m.code, "laptop", []string{"127.0.0.1:14434"}, joiner.self, JoinOptions{ExpectPeer: m.tr.self})
	if err != nil {
		t.Fatalf("join with matching --expect-peer failed: %v", err)
	}
	if entry.Self.PeerID != joiner.self {
		t.Fatalf("self peer mismatch: got %x want %x", entry.Self.PeerID, joiner.self)
	}
}

// TestJoinExpectPeerDirectRootMatch: the root fingerprint (hex, as
// printed by `nexus init` / `nexus invite`) is the fingerprint form of
// the expectation, checked against the root key in the response.
func TestJoinExpectPeerDirectRootMatch(t *testing.T) {
	m := setupManager(t, 10*time.Minute)
	joiner := newFakeTransport(t, m.hub)
	var exp core.PeerID
	copy(exp[:], m.root.Public)
	entry, err := JoinWithOptions(context.Background(), joiner, []netip.AddrPort{mustAddr(m.addr)}, m.code, "laptop", []string{"127.0.0.1:14434"}, joiner.self, JoinOptions{ExpectRootFingerprint: exp})
	if err != nil {
		t.Fatalf("join with matching root fingerprint failed: %v", err)
	}
	if string(entry.Root) != string(m.root.Public) {
		t.Fatal("root public key mismatch")
	}
}

// TestJoinExpectPeerDirectMismatchPersistsNothing: an expected PeerID
// that is not the manager's fails the join fail-fast (N1) — right
// after the dial, before the code is presented — so the manager side
// is untouched: no phantom roster entry, and the code stays usable.
// The check runs against a real FileStore driven exactly the way
// cmd/nexus join drives it (ApplyJoinResult only when Join
// succeeded), so "no write" is observed on the store itself, not just
// on Join's return values.
//
// Contrast the fingerprint form: since I4 it too fails fast — the
// identify pre-flight proves the manager's root before the code is
// presented (see TestJoinExpectRootFingerprintDirectMismatchNoBurn),
// so both forms now avoid presenting the code before the manager is
// proven. Proving the response's roster contents, as opposed to the
// manager's identity, still needs per-entry response signatures (see
// the proto proposal).
func TestJoinExpectPeerDirectMismatchPersistsNothing(t *testing.T) {
	m := setupManager(t, 10*time.Minute)
	joiner := newFakeTransport(t, m.hub)
	wrong, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	local, err := identity.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	entry, err := JoinWithOptions(context.Background(), joiner, []netip.AddrPort{mustAddr(m.addr)}, m.code, "laptop", []string{"127.0.0.1:14434"}, joiner.self, JoinOptions{ExpectPeer: wrong})
	if err == nil {
		t.Fatal("expected join with a mismatched --expect-peer to fail")
	} else if !strings.Contains(err.Error(), "identity mismatch") {
		t.Fatalf("error should mention identity mismatch, got: %v", err)
	}
	if entry != nil {
		t.Fatal("failed join returned a roster entry")
	}
	// The CLI persists via ApplyJoinResult only when Join succeeded;
	// Join returned an error and no entry here, so that step never
	// runs — assert the store itself stayed empty.
	if _, err := local.RootPublic(); !errors.Is(err, identity.ErrNoRoot) {
		t.Fatalf("failed join left a root key in the local store (RootPublic err = %v, want ErrNoRoot)", err)
	}
	if roster, err := local.Roster(); err != nil || len(roster) != 0 {
		t.Fatalf("failed join left %d roster devices in the local store, want 0 (err %v)", len(roster), err)
	}
	// Manager side: the fail-fast ran before the code was presented,
	// so the manager admitted nobody and the code is still usable.
	if roster, err := m.store.Roster(); err != nil || len(roster) != 1 {
		t.Fatalf("manager roster = %d devices after fail-fast mismatch, want 1 (manager only, err %v)", len(roster), err)
	}
	if err := m.codes.CheckCode(m.code); err != nil {
		t.Fatalf("code should still be usable after fail-fast mismatch, CheckCode = %v", err)
	}
	// And the same code then admits a join with the right PeerID:
	// the mismatch did not burn it.
	joiner2 := newFakeTransport(t, m.hub)
	if _, err := JoinWithOptions(context.Background(), joiner2, []netip.AddrPort{mustAddr(m.addr)}, m.code, "laptop", []string{"127.0.0.1:14434"}, joiner2.self, JoinOptions{ExpectPeer: m.tr.self}); err != nil {
		t.Fatalf("re-join with the same code and the correct --expect-peer failed: %v", err)
	}
	waitCodeSpent(t, m.codes, m.code)
}

// TestJoinExpectRootFingerprintDirectMismatchNoBurn: since I4 the
// fingerprint form is checked by the identify pre-flight BEFORE the
// code is presented, so a mismatch fails the join with the code unspent
// and no phantom roster entry — the same fail-fast the PeerID form
// always had on a direct dial. (Before I4 this test documented the
// burn: the check could only run after the exchange, so the manager
// had already admitted the joiner and spent the code.)
func TestJoinExpectRootFingerprintDirectMismatchNoBurn(t *testing.T) {
	m := setupManager(t, 10*time.Minute)
	joiner := newFakeTransport(t, m.hub)
	wrong, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	local, err := identity.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	entry, err := JoinWithOptions(context.Background(), joiner, []netip.AddrPort{mustAddr(m.addr)}, m.code, "laptop", []string{"127.0.0.1:14434"}, joiner.self, JoinOptions{ExpectRootFingerprint: wrong})
	if err == nil {
		t.Fatal("expected join with a mismatched root fingerprint to fail")
	} else if !strings.Contains(err.Error(), "identity mismatch") {
		t.Fatalf("error should mention identity mismatch, got: %v", err)
	}
	if entry != nil {
		t.Fatal("failed join returned a roster entry")
	}
	if _, err := local.RootPublic(); !errors.Is(err, identity.ErrNoRoot) {
		t.Fatalf("failed join left a root key in the local store (RootPublic err = %v, want ErrNoRoot)", err)
	}
	// Manager side: the identify pre-flight ran before the code was
	// presented, so the manager admitted nobody and the code is still
	// usable.
	roster, err := m.store.Roster()
	if err != nil {
		t.Fatal(err)
	}
	if len(roster) != 1 {
		t.Fatalf("manager roster = %d devices after fingerprint mismatch, want 1 (manager only)", len(roster))
	}
	if err := m.codes.CheckCode(m.code); err != nil {
		t.Fatalf("code should still be usable after fingerprint mismatch, CheckCode = %v", err)
	}
	// And the same code then admits a join with the right fingerprint.
	var exp core.PeerID
	copy(exp[:], m.root.Public)
	joiner2 := newFakeTransport(t, m.hub)
	if _, err := JoinWithOptions(context.Background(), joiner2, []netip.AddrPort{mustAddr(m.addr)}, m.code, "laptop", []string{"127.0.0.1:14434"}, joiner2.self, JoinOptions{ExpectRootFingerprint: exp}); err != nil {
		t.Fatalf("re-join with the same code and the correct fingerprint failed: %v", err)
	}
	waitCodeSpent(t, m.codes, m.code)
}

// TestJoinExpectPeerRelayMatch: forced relay join with the manager's
// PeerID as the expected identity verifies via the identify pre-flight
// (op 0x04): the manager signs a fresh nonce with its device key, so
// the check is cryptographic end to end even though TLS ends at the
// relay — no longer nominal on this path.
func TestJoinExpectPeerRelayMatch(t *testing.T) {
	n := setupRelayJoinNet(t)
	store := n.requesterStore(t, []netip.AddrPort{n.deadAddr})
	pool := NewPool(n.requester, store, n.requester.self)
	relayAddr := n.relayAddr
	entry, err := JoinWithOptions(context.Background(), n.requester, []netip.AddrPort{n.deadAddr}, n.code, "laptop", []string{"127.0.0.1:14472"}, n.requester.self, JoinOptions{Pool: pool, ManagerPeer: n.mgrDev.PeerID, ViaRelay: []netip.AddrPort{relayAddr}, ExpectPeer: n.mgrDev.PeerID})
	if err != nil {
		t.Fatalf("relayed join with matching --expect-peer failed: %v", err)
	}
	if entry.Self.PeerID != n.requester.self {
		t.Fatalf("self peer mismatch: got %x want %x", entry.Self.PeerID, n.requester.self)
	}
}

// TestJoinViaRelayExpectRelayMatch: a forced relay join with
// ExpectRelay set to the relay's actual PeerID (the invite bundle's
// relay) succeeds: the relay dial verifies the relay's certificate
// against the expected PeerID.
func TestJoinViaRelayExpectRelayMatch(t *testing.T) {
	n := setupRelayJoinNet(t)
	store := n.requesterStore(t, []netip.AddrPort{n.deadAddr})
	pool := NewPool(n.requester, store, n.requester.self)
	relayAddr := n.relayAddr
	entry, err := JoinWithOptions(context.Background(), n.requester, []netip.AddrPort{n.deadAddr}, n.code, "laptop", []string{"127.0.0.1:14472"}, n.requester.self, JoinOptions{Pool: pool, ManagerPeer: n.mgrDev.PeerID, ViaRelay: []netip.AddrPort{relayAddr}, ExpectRelay: n.relayDev.PeerID, ExpectPeer: n.mgrDev.PeerID})
	if err != nil {
		t.Fatalf("relayed join with matching ExpectRelay failed: %v", err)
	}
	if entry.Self.PeerID != n.requester.self {
		t.Fatalf("self peer mismatch: got %x want %x", entry.Self.PeerID, n.requester.self)
	}
}

// TestJoinViaRelayExpectRelayMismatch: a forced relay join with
// ExpectRelay set to a PeerID that is not the relay's fails at the
// relay dial — before the join code is presented, so the code stays
// usable and the manager admits nobody. Without ExpectRelay (the old
// zero-PeerID dial) anyone answering at the relay address would be
// trusted as the relay.
func TestJoinViaRelayExpectRelayMismatch(t *testing.T) {
	n := setupRelayJoinNet(t)
	store := n.requesterStore(t, []netip.AddrPort{n.deadAddr})
	pool := NewPool(n.requester, store, n.requester.self)
	relayAddr := n.relayAddr
	wrong, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	entry, err := JoinWithOptions(context.Background(), n.requester, []netip.AddrPort{n.deadAddr}, n.code, "laptop", []string{"127.0.0.1:14472"}, n.requester.self, JoinOptions{Pool: pool, ManagerPeer: n.mgrDev.PeerID, ViaRelay: []netip.AddrPort{relayAddr}, ExpectRelay: wrong, ExpectPeer: n.mgrDev.PeerID})
	if err == nil {
		t.Fatal("expected relayed join with a mismatched ExpectRelay to fail")
	} else if !strings.Contains(err.Error(), "does not match expected") {
		t.Fatalf("error should mention the certificate mismatch, got: %v", err)
	}
	if entry != nil {
		t.Fatal("failed relayed join returned a roster entry")
	}
	roster, err := n.mgrStore.Roster()
	if err != nil {
		t.Fatal(err)
	}
	if len(roster) != 2 {
		t.Fatalf("manager roster = %d devices after relay mismatch, want 2 (manager + relay)", len(roster))
	}
	if err := n.codes.CheckCode(n.code); err != nil {
		t.Fatalf("code should still be usable after relay mismatch, CheckCode = %v", err)
	}
}

// TestJoinExpectPeerRelayRootMatch: forced relay join with the root
// fingerprint as the expected identity verifies via the identify
// pre-flight (op 0x04): the manager's root key arrives under its
// device-key signature before the code is presented, not only in the
// response.
func TestJoinExpectPeerRelayRootMatch(t *testing.T) {
	n := setupRelayJoinNet(t)
	store := n.requesterStore(t, []netip.AddrPort{n.deadAddr})
	pool := NewPool(n.requester, store, n.requester.self)
	relayAddr := n.relayAddr
	var exp core.PeerID
	copy(exp[:], n.root.Public)
	entry, err := JoinWithOptions(context.Background(), n.requester, []netip.AddrPort{n.deadAddr}, n.code, "laptop", []string{"127.0.0.1:14472"}, n.requester.self, JoinOptions{Pool: pool, ManagerPeer: n.mgrDev.PeerID, ViaRelay: []netip.AddrPort{relayAddr}, ExpectRootFingerprint: exp})
	if err != nil {
		t.Fatalf("relayed join with matching root fingerprint failed: %v", err)
	}
	if entry.Self.PeerID != n.requester.self {
		t.Fatalf("self peer mismatch: got %x want %x", entry.Self.PeerID, n.requester.self)
	}
}

// TestJoinExpectPeerRelayMismatchNoBurn: forced relay join with a wrong
// expected identity fails before returning anything persistable. Since
// I4 the identify pre-flight fails fast on the relay path too, so the
// manager side keeps no cost: the requester is not admitted and the
// code is not spent. (Before I4 the relay path had no fail-fast, and
// this test documented the phantom entry + spent code.)
func TestJoinExpectPeerRelayMismatchNoBurn(t *testing.T) {
	n := setupRelayJoinNet(t)
	store := n.requesterStore(t, []netip.AddrPort{n.deadAddr})
	pool := NewPool(n.requester, store, n.requester.self)
	relayAddr := n.relayAddr
	wrong, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	entry, err := JoinWithOptions(context.Background(), n.requester, []netip.AddrPort{n.deadAddr}, n.code, "laptop", []string{"127.0.0.1:14472"}, n.requester.self, JoinOptions{Pool: pool, ManagerPeer: n.mgrDev.PeerID, ViaRelay: []netip.AddrPort{relayAddr}, ExpectPeer: wrong})
	if err == nil {
		t.Fatal("expected relayed join with a mismatched --expect-peer to fail")
	} else if !strings.Contains(err.Error(), "identity mismatch") {
		t.Fatalf("error should mention identity mismatch, got: %v", err)
	}
	if entry != nil {
		t.Fatal("failed relayed join returned a roster entry")
	}
	// Manager side: the identify pre-flight ran before the code was
	// presented, so the requester was not admitted (manager + relay
	// only) and the code is still usable.
	roster, err := n.mgrStore.Roster()
	if err != nil {
		t.Fatal(err)
	}
	if len(roster) != 2 {
		t.Fatalf("manager roster = %d devices after relayed mismatch, want 2 (manager + relay)", len(roster))
	}
	for _, d := range roster {
		if d.PeerID == n.requester.self {
			t.Fatal("manager roster has a phantom entry for the mismatched relayed joiner")
		}
	}
	if err := n.codes.CheckCode(n.code); err != nil {
		t.Fatalf("code should still be usable after relayed mismatch, CheckCode = %v", err)
	}
	// And the same code then admits a join with the right PeerID.
	if _, err := JoinWithOptions(context.Background(), n.requester, []netip.AddrPort{n.deadAddr}, n.code, "laptop", []string{"127.0.0.1:14472"}, n.requester.self, JoinOptions{Pool: pool, ManagerPeer: n.mgrDev.PeerID, ViaRelay: []netip.AddrPort{relayAddr}, ExpectPeer: n.mgrDev.PeerID}); err != nil {
		t.Fatalf("re-join with the same code and the correct --expect-peer failed: %v", err)
	}
	waitCodeSpent(t, n.codes, n.code)
}

// ---- concurrent same-code joins (N2) ----

// TestJoinSameCodeConcurrentJoinsEndToEnd: two joins presenting the same
// code at once over the full Join path must not both be admitted.
// Exactly one succeeds; the other is refused as already used; the
// manager roster gains exactly one new device.
//
// Note this test's race window is tiny (in-memory handlers), so it can
// pass even without the per-code lock when scheduling serialises the
// two joins — the deterministic regression test for the race is
// TestJoinSameCodeConcurrentDoubleSpend below, which pins both joins
// inside CheckCode before either may proceed.
func TestJoinSameCodeConcurrentJoinsEndToEnd(t *testing.T) {
	m := setupManager(t, 10*time.Minute)
	j1 := newFakeTransport(t, m.hub)
	j2 := newFakeTransport(t, m.hub)
	type result struct{ err error }
	ch := make(chan result, 2)
	go func() {
		_, err := Join(context.Background(), j1, []netip.AddrPort{mustAddr(m.addr)}, m.code, "laptop-a", []string{"127.0.0.1:14434"}, j1.self)
		ch <- result{err}
	}()
	go func() {
		_, err := Join(context.Background(), j2, []netip.AddrPort{mustAddr(m.addr)}, m.code, "laptop-b", []string{"127.0.0.1:14434"}, j2.self)
		ch <- result{err}
	}()
	r1 := <-ch
	r2 := <-ch
	succeeded := 0
	for _, r := range []result{r1, r2} {
		if r.err == nil {
			succeeded++
		} else if !strings.Contains(r.err.Error(), "already used") {
			t.Fatalf("losing join should be refused as already used, got: %v", r.err)
		}
	}
	if succeeded != 1 {
		t.Fatalf("concurrent same-code joins: %d succeeded, want exactly 1 (errors: %v, %v)", succeeded, r1.err, r2.err)
	}
	roster, err := m.store.Roster()
	if err != nil {
		t.Fatal(err)
	}
	if len(roster) != 2 {
		t.Fatalf("manager roster size = %d, want 2 (manager + exactly one joiner)", len(roster))
	}
	joined := 0
	for _, d := range roster {
		if d.Name == "laptop-a" || d.Name == "laptop-b" {
			joined++
		}
	}
	if joined != 1 {
		t.Fatalf("manager roster holds %d of the two concurrent joiners, want 1", joined)
	}
}

// ---- join response write deadline (N5) ----

// TestJoinResponseWriteDeadline: a joiner that stops reading must not
// hold the handler goroutine (and the per-code lock) forever — the
// response write fails on the write deadline, and the code stays
// usable because the response was never delivered.
func TestJoinResponseWriteDeadline(t *testing.T) {
	old := joinWriteTimeout
	joinWriteTimeout = 200 * time.Millisecond
	t.Cleanup(func() { joinWriteTimeout = old })

	m := setupManager(t, 10*time.Minute)
	joiner := newFakeTransport(t, m.hub)

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		defer client.Close()
		_ = WriteFrame(client, &nexusv1.Handshake{Caps: DefaultCaps(), Version: Version, DeviceName: "laptop"})
		_ = WriteFrame(client, &nexusv1.JoinRequest{Code: m.code, DeviceName: "laptop", Addrs: []string{"127.0.0.1:14434"}})
		// Never read: the manager's response write has nowhere to go.
		time.Sleep(5 * time.Second)
	}()
	handler := &JoinHandler{Store: m.store, Verifier: m.codes}
	// Guarded by a timeout: without the fix HandleAs blocks on the
	// stalled write forever, and the test must fail in seconds
	// instead of hanging the suite.
	done := make(chan error, 1)
	go func() { done <- handler.HandleAs(context.Background(), joiner.self, server) }()
	start := time.Now()
	var err error
	select {
	case err = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handler held the stalled response write (no write deadline?)")
	}
	if err == nil {
		t.Fatal("expected HandleAs to fail on the stalled response write")
	} else if !strings.Contains(err.Error(), "write response") {
		t.Fatalf("error should mention write response, got: %v", err)
	}
	if dt := time.Since(start); dt > 5*time.Second {
		t.Fatalf("handler held the stalled write for %v (no write deadline?)", dt)
	}
	// The response never reached the joiner: the code stays usable.
	if err := m.codes.CheckCode(m.code); err != nil {
		t.Fatalf("code should still be usable after failed write, CheckCode: %v", err)
	}
}

// TestJoinRefusalWriteDeadline: the refusal write is bounded the same
// way — a refused joiner that stops reading must not hold the handler
// goroutine either.
func TestJoinRefusalWriteDeadline(t *testing.T) {
	old := joinWriteTimeout
	joinWriteTimeout = 200 * time.Millisecond
	t.Cleanup(func() { joinWriteTimeout = old })

	m := setupManager(t, 10*time.Minute)
	joiner := newFakeTransport(t, m.hub)

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		defer client.Close()
		_ = WriteFrame(client, &nexusv1.Handshake{Caps: DefaultCaps(), Version: Version, DeviceName: "laptop"})
		_ = WriteFrame(client, &nexusv1.JoinRequest{Code: "ZZZZZZ-ZZZZZZ", DeviceName: "laptop", Addrs: []string{"127.0.0.1:14434"}})
		// Never read the refusal.
		time.Sleep(5 * time.Second)
	}()
	handler := &JoinHandler{Store: m.store, Verifier: m.codes}
	// Guarded by a timeout, as in TestJoinResponseWriteDeadline:
	// without the fix the refusal write blocks forever.
	done := make(chan error, 1)
	go func() { done <- handler.HandleAs(context.Background(), joiner.self, server) }()
	start := time.Now()
	var err error
	select {
	case err = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handler held the stalled refusal write (no write deadline?)")
	}
	if err == nil {
		t.Fatal("expected HandleAs to refuse the unknown code")
	} else if !strings.Contains(err.Error(), "code rejected") {
		t.Fatalf("error should mention code rejection, got: %v", err)
	}
	if dt := time.Since(start); dt > 5*time.Second {
		t.Fatalf("handler held the stalled refusal write for %v (no write deadline?)", dt)
	}
}

// ---- concurrent same-code joins, deterministic (N2) ----

// rendezvousCodeBook is a JoinCodeVerifier that pins every join inside
// CheckCode until the test releases it: CheckCode validates against the
// inner book, reports its arrival, then waits. It lets the test force
// two joins to overlap in the check → admit window — the exact
// interleaving the per-code mutex must prevent — instead of hoping the
// scheduler produces it.
type rendezvousCodeBook struct {
	inner   *memCodeBook
	enter   chan struct{} // one send per CheckCode that passed validation
	release chan struct{} // closed by the test to let all waiters proceed
}

func (v *rendezvousCodeBook) CheckCode(code string) error {
	if err := v.inner.CheckCode(code); err != nil {
		return err
	}
	v.enter <- struct{}{}
	<-v.release
	return nil
}

func (v *rendezvousCodeBook) ConsumeCode(code string) error {
	return v.inner.ConsumeCode(code)
}

// TestJoinSameCodeConcurrentDoubleSpend: two joins presenting the same
// code, both pinned inside CheckCode at once, must not both be
// admitted. With the per-code mutex the second join never reaches
// CheckCode until the first has consumed the code, so it is refused
// as already used; without the mutex both pass Check and both are
// admitted. Exactly one of the two peers ends up in the roster.
func TestJoinSameCodeConcurrentDoubleSpend(t *testing.T) {
	root := newRootKey(t)
	mgrID, mgrPriv, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	store := newMemStore(mgrID, mgrPriv, root)
	codes := newMemCodeBook()
	code := "ABCDEF-GHIJKL"
	codes.Issue(code, 10*time.Minute)
	verifier := &rendezvousCodeBook{
		inner:   codes,
		enter:   make(chan struct{}, 2),
		release: make(chan struct{}),
	}
	handler := &JoinHandler{Store: store, Verifier: verifier}

	peer1, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer2, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	runJoin := func(peer core.PeerID, name string) <-chan error {
		client, server := net.Pipe()
		done := make(chan error, 1)
		go func() {
			defer client.Close()
			_ = WriteFrame(client, &nexusv1.Handshake{Caps: DefaultCaps(), Version: Version, DeviceName: name})
			_ = WriteFrame(client, &nexusv1.JoinRequest{Code: code, DeviceName: name, Addrs: []string{"127.0.0.1:14434"}})
			// Drain the answer (ok or refusal) so the handler's
			// response write can complete.
			_, _ = ReadStatusFrame(client)
		}()
		go func() {
			defer server.Close()
			done <- handler.HandleAs(context.Background(), peer, server)
		}()
		return done
	}
	d1 := runJoin(peer1, "laptop-a")
	d2 := runJoin(peer2, "laptop-b")

	// Wait until both joins are inside CheckCode — or conclude the
	// second never got there (it is queued on the per-code mutex).
	arrived := 0
	timeout := time.After(1 * time.Second)
loop:
	for arrived < 2 {
		select {
		case <-verifier.enter:
			arrived++
		case <-timeout:
			break loop
		}
	}
	close(verifier.release)
	err1 := <-d1
	err2 := <-d2
	succeeded := 0
	for _, e := range []error{err1, err2} {
		if e == nil {
			succeeded++
		} else if !strings.Contains(e.Error(), "already used") {
			t.Fatalf("losing join should be refused as already used, got: %v", e)
		}
	}
	if succeeded != 1 {
		t.Fatalf("concurrent same-code joins: %d succeeded (arrived in CheckCode together: %d), want exactly 1 (errors: %v, %v)", succeeded, arrived, err1, err2)
	}
	roster, err := store.Roster()
	if err != nil {
		t.Fatal(err)
	}
	joined := 0
	for _, d := range roster {
		if d.PeerID == peer1 || d.PeerID == peer2 {
			joined++
		}
	}
	if joined != 1 {
		t.Fatalf("manager roster holds %d of the two concurrent joiners, want 1", joined)
	}
}

// ---- JoinResponse signatures (I4, legacy 3) ----

// joinOverConnPair returns a client/server fakeConn pair: the client
// presents as clientID, the server as serverID.
func joinOverConnPair(clientID, serverID core.PeerID) (client, server *fakeConn) {
	client = newFakeConn(clientID, serverID)
	server = newFakeConn(serverID, clientID)
	client.remote = server
	server.remote = client
	return client, server
}

// serveJoinOnce runs the server side of one join exchange on conn:
// it reads kind/op/handshake/request and answers with resp.
func serveJoinOnce(t *testing.T, conn *fakeConn, resp *nexusv1.JoinResponse) {
	t.Helper()
	stream, err := conn.AcceptStream(context.Background())
	if err != nil {
		t.Errorf("serve join: accept stream: %v", err)
		return
	}
	defer stream.Close()
	kind, err := ReadKind(stream)
	if err != nil {
		t.Errorf("serve join: read kind: %v", err)
		return
	}
	if kind != byte(transport.StreamControl) {
		t.Errorf("serve join: kind = %d, want control", kind)
		return
	}
	var op [1]byte
	if _, err := io.ReadFull(stream, op[:]); err != nil {
		t.Errorf("serve join: read op: %v", err)
		return
	}
	if op[0] != controlOpJoin {
		t.Errorf("serve join: op = %d, want join", op[0])
		return
	}
	var hs nexusv1.Handshake
	if err := ReadFrame(stream, &hs); err != nil {
		t.Errorf("serve join: read handshake: %v", err)
		return
	}
	var req nexusv1.JoinRequest
	if err := ReadFrame(stream, &req); err != nil {
		t.Errorf("serve join: read request: %v", err)
		return
	}
	b, err := proto.Marshal(resp)
	if err != nil {
		t.Errorf("serve join: marshal response: %v", err)
		return
	}
	if err := WriteStatusFrame(stream, true, b); err != nil {
		t.Errorf("serve join: write response: %v", err)
		return
	}
}

// joinOverConnCase runs one joinOverConn against a canned response
// and returns its result. opts carries the expectations; identified
// is the pre-flight result (nil when none ran).
func joinOverConnCase(t *testing.T, f *signTestFixture, resp *nexusv1.JoinResponse, opts JoinOptions, viaRelay bool, identified *IdentifyResult) (*identity.RosterEntry, error) {
	t.Helper()
	client, server := joinOverConnPair(f.other.PeerID, f.manager.PeerID)
	go serveJoinOnce(t, server, resp)
	return joinOverConn(client, "AAAAAA-AAAAAA", "laptop", []string{"127.0.0.1:14434"}, f.other.PeerID, opts, viaRelay, identified)
}

func TestJoinVerifiesSignedResponse(t *testing.T) {
	f := setupSignFixture(t)
	entry, err := joinOverConnCase(t, f, f.signed(t), JoinOptions{ExpectPeer: f.manager.PeerID}, false, nil)
	if err != nil {
		t.Fatalf("signed join failed: %v", err)
	}
	if len(entry.Roster) != 2 {
		t.Fatalf("roster = %d devices, want 2", len(entry.Roster))
	}
}

func TestJoinRejectsTamperedRoster(t *testing.T) {
	f := setupSignFixture(t)
	resp := f.signed(t)
	resp.Roster[0].Name = "mallory"
	if _, err := joinOverConnCase(t, f, resp, JoinOptions{ExpectPeer: f.manager.PeerID}, false, nil); err == nil {
		t.Fatal("tampered roster accepted")
	} else if !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("tamper error = %v, want a signature complaint", err)
	}
}

func TestJoinRejectsSwappedRosterSignatures(t *testing.T) {
	f := setupSignFixture(t)
	resp := f.signed(t)
	resp.RosterSignatures[0], resp.RosterSignatures[1] = resp.RosterSignatures[1], resp.RosterSignatures[0]
	if _, err := joinOverConnCase(t, f, resp, JoinOptions{ExpectPeer: f.manager.PeerID}, false, nil); err == nil {
		t.Fatal("swapped roster signatures accepted")
	} else if !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("swap error = %v, want a signature complaint", err)
	}
}

func TestJoinRejectsResponseSignedByWrongKey(t *testing.T) {
	f := setupSignFixture(t)
	// A relay that substitutes a whole response signed by another
	// manager: the roster signatures verify under the substituted
	// root, but the response signature does not verify under the
	// expected manager — the join must fail.
	attacker := setupSignFixture(t)
	resp := attacker.signed(t)
	if _, err := joinOverConnCase(t, f, resp, JoinOptions{ExpectPeer: f.manager.PeerID}, false, nil); err == nil {
		t.Fatal("response signed by another manager accepted")
	} else if !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("wrong-key error = %v, want a signature complaint", err)
	}
}

func TestJoinRejectsUnsignedResponseWithExpectation(t *testing.T) {
	f := setupSignFixture(t)
	if _, err := joinOverConnCase(t, f, f.unsigned(t), JoinOptions{ExpectPeer: f.manager.PeerID}, false, nil); err == nil {
		t.Fatal("unsigned response with --expect-peer accepted")
	} else if !strings.Contains(err.Error(), "unsigned") {
		t.Fatalf("unsigned error = %v, want an unsigned complaint", err)
	}
	// The root-fingerprint form fails closed the same way.
	if _, err := joinOverConnCase(t, f, f.unsigned(t), JoinOptions{ExpectRootFingerprint: f.manager.PeerID}, false, nil); err == nil {
		t.Fatal("unsigned response with --expect-root-fingerprint accepted")
	}
}

func TestJoinAcceptsUnsignedResponseWithoutExpectation(t *testing.T) {
	f := setupSignFixture(t)
	var logged []string
	opts := JoinOptions{Logf: func(format string, args ...any) { logged = append(logged, format) }}
	entry, err := joinOverConnCase(t, f, f.unsigned(t), opts, false, nil)
	if err != nil {
		t.Fatalf("unsigned response without expectation rejected: %v", err)
	}
	if len(entry.Roster) != 2 {
		t.Fatalf("roster = %d devices, want 2", len(entry.Roster))
	}
	if len(logged) != 1 {
		t.Fatalf("downgrade logged %d times, want 1", len(logged))
	}
}

func TestJoinRejectsUnsignedResponseWhenIdentified(t *testing.T) {
	f := setupSignFixture(t)
	identified := &IdentifyResult{Manager: f.manager.PeerID, Root: append([]byte(nil), f.root.Public...)}
	if _, err := joinOverConnCase(t, f, f.unsigned(t), JoinOptions{}, false, identified); err == nil {
		t.Fatal("unsigned response from an identified manager accepted")
	} else if !strings.Contains(err.Error(), "unsigned") {
		t.Fatalf("identified-unsigned error = %v, want an unsigned complaint", err)
	}
}

func TestJoinViaRelayVerifiesSignedResponse(t *testing.T) {
	f := setupSignFixture(t)
	// Relay path, valid signed response: the anchor is the expected
	// manager, and the join succeeds.
	entry, err := joinOverConnCase(t, f, f.signed(t), JoinOptions{ManagerPeer: f.manager.PeerID, ExpectPeer: f.manager.PeerID}, true, nil)
	if err != nil {
		t.Fatalf("signed relayed join failed: %v", err)
	}
	if len(entry.Roster) != 2 {
		t.Fatalf("roster = %d devices, want 2", len(entry.Roster))
	}
	// Relay path, relay-substituted response (signed by another
	// manager): refused.
	attacker := setupSignFixture(t)
	resp := attacker.signed(t)
	if _, err := joinOverConnCase(t, f, resp, JoinOptions{ManagerPeer: f.manager.PeerID, ExpectPeer: f.manager.PeerID}, true, nil); err == nil {
		t.Fatal("relay-substituted response accepted")
	} else if !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("relay-substitution error = %v, want a signature complaint", err)
	}
}

// ---- old manager x new joiner (compat, full Join level) ----

// startCannedOldManager serves canned JoinResponses built by
// buildResp on a fresh fake transport, and closes identify streams
// without answering — a pre-I4 manager for compat tests. The server
// learns the joiner's PeerID from the connection; it never checks
// or consumes join codes (the test's code book is the authority).
func startCannedOldManager(t *testing.T, hub *fakeHub, buildResp func(peer core.PeerID, req *nexusv1.JoinRequest) *nexusv1.JoinResponse) (tr *fakeTransport, addr netip.AddrPort) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	tr = newFakeTransport(t, hub)
	addr = mustAddr("127.0.0.1:14530")
	if err := tr.Listen(addr); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = tr.Close()
	})
	go func() {
		for {
			conn, err := tr.Accept(ctx)
			if err != nil {
				return
			}
			go func(conn Conn) {
				defer conn.Close()
				for {
					stream, err := conn.AcceptStream(ctx)
					if err != nil {
						return
					}
					go serveCannedStream(stream, conn, buildResp)
				}
			}(conn)
		}
	}()
	return tr, addr
}

func serveCannedStream(stream Stream, conn Conn, buildResp func(peer core.PeerID, req *nexusv1.JoinRequest) *nexusv1.JoinResponse) {
	defer stream.Close()
	kind, err := ReadKind(stream)
	if err != nil || kind != byte(transport.StreamControl) {
		return
	}
	var op [1]byte
	if _, err := io.ReadFull(stream, op[:]); err != nil {
		return
	}
	if op[0] == controlOpIdentify {
		// Old manager: no identify service. Close without
		// answering; the client's read deadline fails the exchange.
		return
	}
	if op[0] != controlOpJoin {
		return
	}
	var hs nexusv1.Handshake
	if err := ReadFrame(stream, &hs); err != nil {
		return
	}
	var req nexusv1.JoinRequest
	if err := ReadFrame(stream, &req); err != nil {
		return
	}
	peer, err := conn.PeerID()
	if err != nil {
		return
	}
	b, err := proto.Marshal(buildResp(peer, &req))
	if err != nil {
		return
	}
	setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
	_ = WriteStatusFrame(stream, true, b)
	clearWriteDeadline(stream)
}

// unsignedCannedResponse builds an unsigned JoinResponse for the
// joiner: self from the request, roster [manager, self], the
// fixture's root. No signature fields — exactly what an old
// manager sends.
func unsignedCannedResponse(f *signTestFixture) func(peer core.PeerID, req *nexusv1.JoinRequest) *nexusv1.JoinResponse {
	return func(peer core.PeerID, req *nexusv1.JoinRequest) *nexusv1.JoinResponse {
		addrs := []string{"127.0.0.1:14434"}
		if len(req.GetAddrs()) > 0 {
			addrs = req.GetAddrs()
		}
		self := core.Device{
			PeerID: peer, Name: core.NodeID(req.GetDeviceName()),
			Addrs: []netip.AddrPort{mustAddr(addrs[0])},
			Caps:  DefaultCaps(), Version: Version, LastSeen: time.Now(), Online: true,
		}
		return &nexusv1.JoinResponse{
			Self:          deviceToProto(self),
			RootPublicKey: append([]byte(nil), f.root.Public...),
			Roster:        devicesToProto([]core.Device{f.manager, self}),
			RosterVersion: 2,
		}
	}
}

func TestJoinOldManagerWithExpectationFailsFast(t *testing.T) {
	f := setupSignFixture(t)
	hub := newFakeHub()
	mgrTr, addr := startCannedOldManager(t, hub, unsignedCannedResponse(f))
	codes := newMemCodeBook()
	codes.Issue("AAAAAA-AAAAAA", 10*time.Minute)
	// Join with --expect-peer against the old manager: the identify
	// pre-flight is required and the old manager cannot answer it,
	// so the join fails BEFORE the code is presented — the code
	// stays usable.
	joinerTr := newFakeTransport(t, hub)
	if _, err := JoinWithOptions(context.Background(), joinerTr, []netip.AddrPort{addr}, "AAAAAA-AAAAAA", "laptop", []string{"127.0.0.1:14434"}, joinerTr.self, JoinOptions{ExpectPeer: mgrTr.self}); err == nil {
		t.Fatal("join with --expect-peer against an old manager succeeded")
	} else if !strings.Contains(err.Error(), "identify") {
		t.Fatalf("old-manager error = %v, want an identify complaint", err)
	}
	if err := codes.CheckCode("AAAAAA-AAAAAA"); err != nil {
		t.Fatalf("code should still be usable after the refused join, CheckCode = %v", err)
	}
}

func TestJoinOldManagerWithoutExpectationDowngrades(t *testing.T) {
	f := setupSignFixture(t)
	hub := newFakeHub()
	mgrTr, addr := startCannedOldManager(t, hub, unsignedCannedResponse(f))
	var logged []string
	joinerTr := newFakeTransport(t, hub)
	entry, err := JoinWithOptions(context.Background(), joinerTr, []netip.AddrPort{addr}, "AAAAAA-AAAAAA", "laptop", []string{"127.0.0.1:14434"}, joinerTr.self, JoinOptions{ManagerPeer: mgrTr.self, Logf: func(format string, args ...any) { logged = append(logged, format) }})
	if err != nil {
		t.Fatalf("join without expectation against an old manager failed: %v", err)
	}
	if len(entry.Roster) != 2 {
		t.Fatalf("roster = %d devices, want 2", len(entry.Roster))
	}
	if len(logged) != 1 {
		t.Fatalf("downgrade logged %d times, want 1", len(logged))
	}
}
