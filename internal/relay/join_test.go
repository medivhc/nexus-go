package relay

import (
	"context"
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
