package relay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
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
	entry, err := JoinWithOptions(context.Background(), n.requester, []netip.AddrPort{n.deadAddr}, n.code, "laptop", []string{"127.0.0.1:14472"}, n.requester.self, JoinOptions{Pool: pool, ManagerPeer: n.mgrDev.PeerID, ViaRelay: &relayAddr})
	if err != nil {
		t.Fatalf("forced join via relay failed: %v", err)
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
	_, err = JoinWithOptions(context.Background(), n.requester, []netip.AddrPort{n.deadAddr}, n.code, "laptop", []string{"127.0.0.1:14472"}, n.requester.self, JoinOptions{Pool: pool, ViaRelay: &relayAddr})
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
	if _, err := toRosterEntry(resp, id); err == nil {
		t.Fatal("expected malformed roster entry to be rejected")
	}
	// Self identity differing from ours must be rejected.
	other, _, _ := identity.GenerateKey()
	resp.Roster = []*nexusv1.Device{{PeerId: append([]byte(nil), id[:]...), Name: "laptop"}}
	resp.Self = &nexusv1.Device{PeerId: append([]byte(nil), other[:]...), Name: "laptop"}
	if _, err := toRosterEntry(resp, id); err == nil {
		t.Fatal("expected self-identity mismatch to be rejected")
	}
}
