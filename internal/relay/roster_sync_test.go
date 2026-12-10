package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"google.golang.org/protobuf/proto"
)

// ---- fixture: manager + two members on one fake hub ----

// syncNet is a three-node fake network for roster-sync tests: a manager
// serving joins and syncs, and two members that joined it (A stale at
// the version right after its own join, B current). All three run a
// Server so notices and termination can be exercised end to end.
type syncNet struct {
	hub    *fakeHub
	root   identity.RootKey
	codes  *memCodeBook
	cancel context.CancelFunc

	mgrTr    *fakeTransport
	mgrStore *memStore
	mgrDev   core.Device
	mgrAddr  netip.AddrPort
	mgrSrv   *Server
	mgrLog   *testLogger

	memberATr    *fakeTransport
	memberAStore *memStore
	memberADev   core.Device
	memberAAddr  netip.AddrPort
	memberASrv   *Server
	memberALog   *testLogger

	memberBTr    *fakeTransport
	memberBStore *memStore
	memberBDev   core.Device
	memberBAddr  netip.AddrPort
	memberBSrv   *Server

	// setConnConfig swaps the signed connection config the manager
	// serves (R126 tests): the provider is mutex-guarded, so a
	// test can bump the config mid-test without restarting the
	// manager.
	setConnConfig func(*SignedConnectionConfig)
}

func setupSyncNet(t *testing.T) *syncNet {
	return setupSyncNetWithConnConfig(t, nil)
}

// setupSyncNetWithConnConfig is setupSyncNet with the manager serving
// an initial signed connection config (R126 tests).
func setupSyncNetWithConnConfig(t *testing.T, initial *SignedConnectionConfig) *syncNet {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	hub := newFakeHub()
	root := newRootKey(t)

	mgrTr := newFakeTransport(t, hub)
	mgrAddr := mustAddr("127.0.0.1:14500")
	if err := mgrTr.Listen(mgrAddr); err != nil {
		t.Fatal(err)
	}
	mgrStore := newMemStore(mgrTr.self, mgrTr.priv, root)
	mgrDev := core.Device{PeerID: mgrTr.self, Name: "manager", Addrs: []netip.AddrPort{mgrAddr}, Caps: DefaultCaps(), Version: Version, LastSeen: time.Now(), Online: true}
	sig, err := SignRosterEntry(root, mgrDev)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgrStore.AddDevice(mgrDev, sig); err != nil {
		t.Fatal(err)
	}
	codes := newMemCodeBook()
	codeA, codeB := "AAAAAA-AAAAAA", "BBBBBB-BBBBBB"
	codes.Issue(codeA, 10*time.Minute)
	codes.Issue(codeB, 10*time.Minute)
	mgrLog := &testLogger{}
	// The manager serves the config through a mutex-guarded
	// provider (R126): tests bump it with setConnConfig and the
	// next query/pull sees the new version without a restart.
	var cfgMu sync.Mutex
	mgrCfg := initial
	provider := func() *SignedConnectionConfig {
		cfgMu.Lock()
		defer cfgMu.Unlock()
		return mgrCfg
	}
	mgrSrv := &Server{Transport: mgrTr, Store: mgrStore, Verifier: codes, Self: mgrTr.self, Logger: mgrLog, ConnConfig: provider}
	go func() { _ = mgrSrv.Serve(ctx) }()

	joinMember := func(code, name string, addr netip.AddrPort) (*fakeTransport, *memStore, core.Device) {
		tr := newFakeTransport(t, hub)
		if err := tr.Listen(addr); err != nil {
			t.Fatal(err)
		}
		entry, err := Join(context.Background(), tr, []netip.AddrPort{mgrAddr}, code, name, []string{addr.String()}, tr.self)
		if err != nil {
			t.Fatalf("join %s: %v", name, err)
		}
		store := newMemStore(tr.self, tr.priv, identity.RootKey{Public: root.Public})
		store.ImportJoin(entry)
		if err := store.SetManager(mgrTr.self, []netip.AddrPort{mgrAddr}); err != nil {
			t.Fatal(err)
		}
		dev := core.Device{PeerID: tr.self, Name: core.NodeID(name), Addrs: []netip.AddrPort{addr}, Caps: DefaultCaps(), Version: Version, LastSeen: time.Now(), Online: true}
		return tr, store, dev
	}
	memberATr, memberAStore, memberADev := joinMember(codeA, "member-a", mustAddr("127.0.0.1:14501"))
	memberBTr, memberBStore, memberBDev := joinMember(codeB, "member-b", mustAddr("127.0.0.1:14502"))

	memberALog := &testLogger{}
	memberASrv := &Server{Transport: memberATr, Store: memberAStore, Self: memberATr.self, Logger: memberALog}
	go func() { _ = memberASrv.Serve(ctx) }()
	memberBSrv := &Server{Transport: memberBTr, Store: memberBStore, Self: memberBTr.self}
	go func() { _ = memberBSrv.Serve(ctx) }()

	t.Cleanup(func() {
		cancel()
		_ = mgrTr.Close()
		_ = memberATr.Close()
		_ = memberBTr.Close()
	})
	return &syncNet{
		hub: hub, root: root, codes: codes, cancel: cancel,
		mgrTr: mgrTr, mgrStore: mgrStore, mgrDev: mgrDev, mgrAddr: mgrAddr, mgrSrv: mgrSrv, mgrLog: mgrLog,
		memberATr: memberATr, memberAStore: memberAStore, memberADev: memberADev, memberAAddr: mustAddr("127.0.0.1:14501"), memberASrv: memberASrv, memberALog: memberALog,
		memberBTr: memberBTr, memberBStore: memberBStore, memberBDev: memberBDev, memberBAddr: mustAddr("127.0.0.1:14502"), memberBSrv: memberBSrv,
		setConnConfig: func(c *SignedConnectionConfig) {
			cfgMu.Lock()
			defer cfgMu.Unlock()
			mgrCfg = c
		},
	}
}

// managerVersion returns the manager's current roster version.
func (n *syncNet) managerVersion(t *testing.T) uint64 {
	t.Helper()
	v, err := n.mgrStore.RosterVersion()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// setAddrs rewrites one roster entry's addresses in a memStore (test
// helper: simulates the manager re-joining with new addresses, or a
// stale address, without another join round-trip).
func setAddrs(t *testing.T, store *memStore, peer core.PeerID, addrs []netip.AddrPort) {
	t.Helper()
	store.mu.Lock()
	defer store.mu.Unlock()
	for i := range store.roster {
		if store.roster[i].PeerID == peer {
			store.roster[i].Addrs = append([]netip.AddrPort(nil), addrs...)
			return
		}
	}
	t.Fatalf("peer %x not in store roster", peer)
}

// waitFor polls cond until it is true or the deadline passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// signedConnConfig signs a connection config with the fixture root
// (R126 tests): version v, allowlist relays.
func signedConnConfig(t *testing.T, root identity.RootKey, v uint64, relays []core.PeerID) *SignedConnectionConfig {
	t.Helper()
	cfg := ConnectionConfig{Version: v, Relays: relays, TransitAllowed: true, MaxHops: 2}
	sig, err := SignConnectionConfig(root, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &SignedConnectionConfig{Config: cfg, Signature: sig}
}

// pullBodyWithConnConfig is pullBody with a trailing R126 section
// (uvarint len + JSON SignedConnectionConfig, or raw bytes for the
// corrupt case).
func pullBodyWithConnConfig(t *testing.T, resp *nexusv1.JoinResponse, revoked []core.PeerID, cfgBytes []byte) []byte {
	t.Helper()
	body := pullBody(t, resp, revoked)
	if cfgBytes == nil {
		return body
	}
	var lenBuf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(lenBuf[:], uint64(len(cfgBytes)))
	body = append(body, lenBuf[:n]...)
	return append(body, cfgBytes...)
}

// TestSyncQueryVersionsReturnsConfigVersion: the 0x02 query-versions
// request reports both versions, and the old plain query still works
// against the new manager.
func TestSyncQueryVersionsReturnsConfigVersion(t *testing.T) {
	n := setupSyncNet(t)
	ctx := context.Background()
	addrs := []netip.AddrPort{n.mgrAddr}
	// No config served yet: query-versions reports config version 0.
	rv, cv, err := FetchManagerVersions(ctx, n.memberATr, nil, n.mgrTr.self, addrs)
	if err != nil {
		t.Fatalf("query-versions: %v", err)
	}
	if rv != 3 || cv != 0 {
		t.Fatalf("versions = (%d, %d), want (3, 0)", rv, cv)
	}
	// The old plain query still works against the new manager.
	v, err := FetchManagerVersion(ctx, n.memberATr, nil, n.mgrTr.self, addrs)
	if err != nil {
		t.Fatalf("old query: %v", err)
	}
	if v != 3 {
		t.Fatalf("old query version = %d, want 3", v)
	}
	// Serve a v2 config: the version query must now see it, without
	// a manager restart.
	n.setConnConfig(signedConnConfig(t, n.root, 2, []core.PeerID{n.mgrDev.PeerID}))
	rv, cv, err = FetchManagerVersions(ctx, n.memberATr, nil, n.mgrTr.self, addrs)
	if err != nil {
		t.Fatalf("query-versions after issue: %v", err)
	}
	if rv != 3 || cv != 2 {
		t.Fatalf("versions = (%d, %d), want (3, 2)", rv, cv)
	}
}

// TestParsePullResponseWithConnConfig: a pull body with a trailing
// signed config decodes it alongside the roster.
func TestParsePullResponseWithConnConfig(t *testing.T) {
	f := setupSignFixture(t)
	signed := signedConnConfig(t, f.root, 2, []core.PeerID{f.manager.PeerID})
	cfgBytes, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	fetch, err := parsePullResponse(pullBodyWithConnConfig(t, f.signed(t), nil, cfgBytes), f.other.PeerID, f.manager.PeerID)
	if err != nil {
		t.Fatalf("pull with connection config rejected: %v", err)
	}
	if fetch.ConnConfig == nil {
		t.Fatal("pull carried a connection config but fetch.ConnConfig is nil")
	}
	if fetch.ConnConfig.Config.Version != 2 {
		t.Fatalf("config version = %d, want 2", fetch.ConnConfig.Config.Version)
	}
	if len(fetch.ConnConfig.Config.Relays) != 1 || fetch.ConnConfig.Config.Relays[0] != f.manager.PeerID {
		t.Fatalf("config relays = %v, want [%x]", fetch.ConnConfig.Config.Relays, f.manager.PeerID)
	}
}

// TestParsePullResponseRejectsCorruptConnConfig: a present-but-broken
// trailing section fails the pull (fail-closed), and a trailing
// length beyond the body is refused instead of allocating.
func TestParsePullResponseRejectsCorruptConnConfig(t *testing.T) {
	f := setupSignFixture(t)
	if _, err := parsePullResponse(pullBodyWithConnConfig(t, f.signed(t), nil, []byte("{not json")), f.other.PeerID, f.manager.PeerID); err == nil {
		t.Fatal("pull with corrupt connection config accepted")
	} else if !strings.Contains(err.Error(), "connection config") {
		t.Fatalf("error = %v, want a connection-config complaint", err)
	}
	var lenBuf [binary.MaxVarintLen64]byte
	overflow := binary.PutUvarint(lenBuf[:], 1<<20)
	body := append(pullBody(t, f.signed(t), nil), lenBuf[:overflow]...)
	if _, err := parsePullResponse(body, f.other.PeerID, f.manager.PeerID); err == nil {
		t.Fatal("pull with overflowing connection-config length accepted")
	} else if !strings.Contains(err.Error(), "connection config") {
		t.Fatalf("error = %v, want a connection-config complaint", err)
	}
}

// TestSyncPullCarriesConnConfig: a stale member pulls the roster and
// the signed config in one round trip, and the pool applies it.
func TestSyncPullCarriesConnConfig(t *testing.T) {
	n := setupSyncNet(t)
	n.setConnConfig(signedConnConfig(t, n.root, 2, []core.PeerID{n.mgrDev.PeerID}))
	pool := NewPool(n.memberATr, n.memberAStore, n.memberATr.self)
	res, err := RefreshOnce(context.Background(), n.memberATr, n.memberAStore, pool, n.memberATr.self)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if res.Current {
		t.Fatal("refresh reported current, want a pull (member A is stale)")
	}
	if res.ConnConfig == nil {
		t.Fatal("pull carried a connection config but res.ConnConfig is nil")
	}
	if res.ConnConfig.Config.Version != 2 {
		t.Fatalf("config version = %d, want 2", res.ConnConfig.Config.Version)
	}
	if got := pool.ConnectionConfig().Version; got != 2 {
		t.Fatalf("pool config version = %d, want 2 (the pulled config was not applied)", got)
	}
}

// TestSyncRefreshConfigOnlyChange: the pull gate is the OR of both
// versions — a config bump with no roster change still pulls and
// applies, and the next refresh is current again.
func TestSyncRefreshConfigOnlyChange(t *testing.T) {
	n := setupSyncNet(t)
	n.setConnConfig(signedConnConfig(t, n.root, 2, []core.PeerID{n.mgrDev.PeerID}))
	pool := NewPool(n.memberATr, n.memberAStore, n.memberATr.self)
	ctx := context.Background()
	if _, err := RefreshOnce(ctx, n.memberATr, n.memberAStore, pool, n.memberATr.self); err != nil {
		t.Fatalf("first refresh: %v", err)
	}
	if got := pool.ConnectionConfig().Version; got != 2 {
		t.Fatalf("pool config version = %d, want 2", got)
	}
	// Config-only change: roster stays at v3, config goes v2 -> v3.
	n.setConnConfig(signedConnConfig(t, n.root, 3, []core.PeerID{n.mgrDev.PeerID}))
	res, err := RefreshOnce(ctx, n.memberATr, n.memberAStore, pool, n.memberATr.self)
	if err != nil {
		t.Fatalf("config-only refresh: %v", err)
	}
	if res.Current {
		t.Fatal("config-only refresh reported current: the version gate missed the config bump")
	}
	if res.ConnConfig == nil || res.ConnConfig.Config.Version != 3 {
		t.Fatalf("res.ConnConfig = %+v, want version 3", res.ConnConfig)
	}
	if got := pool.ConnectionConfig().Version; got != 3 {
		t.Fatalf("pool config version = %d, want 3", got)
	}
	// Nothing changed since: the next refresh is current, no pull.
	res, err = RefreshOnce(ctx, n.memberATr, n.memberAStore, pool, n.memberATr.self)
	if err != nil {
		t.Fatalf("third refresh: %v", err)
	}
	if !res.Current {
		t.Fatal("third refresh pulled, want current (nothing changed)")
	}
	if res.ConnConfig != nil {
		t.Fatalf("current refresh carried a config %+v, want nil", res.ConnConfig)
	}
}

func TestSyncQueryReturnsManagerVersion(t *testing.T) {
	n := setupSyncNet(t)
	// A joined first (version 2), B second (version 3): A is stale.
	v, err := FetchManagerVersion(context.Background(), n.memberATr, nil, n.mgrTr.self, []netip.AddrPort{n.mgrAddr})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if v != 3 {
		t.Fatalf("manager version = %d, want 3", v)
	}
	if got := n.managerVersion(t); got != 3 {
		t.Fatalf("manager store version = %d, want 3", got)
	}
}

// TestSyncPullAppliesRoster: a stale member pulls and lands on the
// manager's version with the full roster, and records the manager.
func TestSyncPullAppliesRoster(t *testing.T) {
	n := setupSyncNet(t)
	fetch, err := FetchManagerRoster(context.Background(), n.memberATr, nil, n.mgrTr.self, []netip.AddrPort{n.mgrAddr}, n.memberATr.self)
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	if fetch.Version != 3 {
		t.Fatalf("pulled version = %d, want 3", fetch.Version)
	}
	if len(fetch.Entry.Roster) != 3 {
		t.Fatalf("pulled roster size = %d, want 3", len(fetch.Entry.Roster))
	}
	if fetch.Entry.Manager != n.mgrTr.self {
		t.Fatalf("pulled entry manager = %x, want %x", fetch.Entry.Manager, n.mgrTr.self)
	}
	if err := n.memberAStore.ApplySyncedRoster(fetch.Entry, fetch.Revoked); err != nil {
		t.Fatalf("apply: %v", err)
	}
	v, _ := n.memberAStore.RosterVersion()
	if v != 3 {
		t.Fatalf("member version after apply = %d, want 3", v)
	}
}

// TestParsePullResponseHugeRevokedCount (Mj2): a pull response whose
// revoked-count is astronomical (2^40) must return a format error,
// never panic in make() or OOM the daemon. The body below is otherwise
// well-formed: the count is checked against the remaining bytes
// before anything is allocated.
func TestParsePullResponseHugeRevokedCount(t *testing.T) {
	self := testPeerID(t, 1)
	manager := testPeerID(t, 2)
	selfDev := core.Device{PeerID: self, Name: "member", Version: Version, LastSeen: time.Now(), Online: true}
	resp := &nexusv1.JoinResponse{
		Self:          deviceToProto(selfDev),
		RootPublicKey: make([]byte, 32),
		Roster:        []*nexusv1.Device{deviceToProto(selfDev)},
		RosterVersion: 1,
	}
	respBytes, err := proto.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	var lenBuf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(lenBuf[:], uint64(len(respBytes)))
	body.Write(lenBuf[:n])
	body.Write(respBytes)
	n = binary.PutUvarint(lenBuf[:], 1<<40)
	body.Write(lenBuf[:n])
	// No revoked entries follow: the count alone must be refused.
	if _, err := parsePullResponse(body.Bytes(), self, manager); err == nil {
		t.Fatal("parsePullResponse with revoked-count 2^40 succeeded, want a format error")
	} else if !strings.Contains(err.Error(), "revoked count") {
		t.Fatalf("error = %v, want it to name the revoked count", err)
	}
}

// TestParsePullResponseRevokedRoundTrip: a well-formed pull response
// with a small revoked list still parses (the bound must not reject
// legitimate counts).
func TestParsePullResponseRevokedRoundTrip(t *testing.T) {
	self := testPeerID(t, 1)
	manager := testPeerID(t, 2)
	revoked := testPeerID(t, 3)
	selfDev := core.Device{PeerID: self, Name: "member", Version: Version, LastSeen: time.Now(), Online: true}
	resp := &nexusv1.JoinResponse{
		Self:          deviceToProto(selfDev),
		RootPublicKey: make([]byte, 32),
		Roster:        []*nexusv1.Device{deviceToProto(selfDev)},
		RosterVersion: 1,
	}
	respBytes, err := proto.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	var lenBuf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(lenBuf[:], uint64(len(respBytes)))
	body.Write(lenBuf[:n])
	body.Write(respBytes)
	n = binary.PutUvarint(lenBuf[:], 1)
	body.Write(lenBuf[:n])
	body.Write(revoked[:])
	fetch, err := parsePullResponse(body.Bytes(), self, manager)
	if err != nil {
		t.Fatalf("parsePullResponse: %v", err)
	}
	if len(fetch.Revoked) != 1 || fetch.Revoked[0] != revoked {
		t.Fatalf("revoked = %x, want [%x]", fetch.Revoked, revoked)
	}
}

func testPeerID(t *testing.T, n byte) core.PeerID {
	t.Helper()
	var p core.PeerID
	for i := range p {
		p[i] = n
	}
	return p
}
func TestSyncRefusesNonMember(t *testing.T) {
	n := setupSyncNet(t)
	stranger := newFakeTransport(t, n.hub)
	if _, err := FetchManagerVersion(context.Background(), stranger, nil, n.mgrTr.self, []netip.AddrPort{n.mgrAddr}); err == nil {
		t.Fatal("expected a non-member's version query to fail")
	} else if !strings.Contains(err.Error(), "not a roster member") {
		t.Fatalf("error = %v, want a 'not a roster member' refusal", err)
	}
}

// TestSyncRefusedOnNonManager: a member's daemon serves no roster —
// its stale copy must never pose as authoritative.
func TestSyncRefusedOnNonManager(t *testing.T) {
	n := setupSyncNet(t)
	if _, err := FetchManagerVersion(context.Background(), n.memberBTr, nil, n.memberATr.self, []netip.AddrPort{n.memberAAddr}); err == nil {
		t.Fatal("expected a sync query to a non-manager to fail")
	} else if !strings.Contains(err.Error(), "not the manager") {
		t.Fatalf("error = %v, want a 'not the manager' refusal", err)
	}
}

// TestSyncRevocationConverges: after the manager revokes B, a member
// that pulls learns the revocation, and its connection layer then
// refuses B (the handleConn IsRevoked check reads the fresh roster).
func TestSyncRevocationConverges(t *testing.T) {
	n := setupSyncNet(t)
	// Control: before the pull, B can open a stream to A.
	bConn, err := n.memberBTr.Dial(context.Background(), n.memberATr.self, []netip.AddrPort{n.memberAAddr})
	if err != nil {
		t.Fatalf("control dial: %v", err)
	}
	if _, err := bConn.OpenStream(0x01); err != nil {
		t.Fatalf("control open stream before pull: %v", err)
	}
	bConn.Close()

	if err := n.mgrStore.Revoke(n.memberBTr.self); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if n.managerVersion(t) != 4 {
		t.Fatalf("manager version after revoke = %d, want 4", n.managerVersion(t))
	}
	res, err := RefreshOnce(context.Background(), n.memberATr, n.memberAStore, nil, n.memberATr.self)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if res.Current {
		t.Fatal("refresh reported current, want a pull to version 4")
	}
	if res.Version != 4 {
		t.Fatalf("refresh version = %d, want 4", res.Version)
	}
	if len(res.NewlyRevoked) != 1 || res.NewlyRevoked[0] != n.memberBTr.self {
		t.Fatalf("newly revoked = %x, want [%x]", res.NewlyRevoked, n.memberBTr.self)
	}
	if !n.memberAStore.IsRevoked(n.memberBTr.self) {
		t.Fatal("member A still does not report B revoked after the pull")
	}
	// B dials A again: A's handleConn must refuse and log it.
	bConn2, err := n.memberBTr.Dial(context.Background(), n.memberATr.self, []netip.AddrPort{n.memberAAddr})
	if err != nil {
		t.Fatalf("dial after revoke: %v (the QUIC dial itself succeeds; the refusal happens at handleConn)", err)
	}
	defer bConn2.Close()
	waitFor(t, "revoked-refusal log line on A", func() bool {
		return strings.Contains(n.memberALog.String(), "revoked")
	})
}

// TestSyncManagerOfflineKeepsRoster: a pull that cannot reach the
// manager fails loudly and leaves the local roster untouched.
func TestSyncManagerOfflineKeepsRoster(t *testing.T) {
	n := setupSyncNet(t)
	dead := mustAddr("127.0.0.1:14599")
	setAddrs(t, n.memberAStore, n.mgrTr.self, []netip.AddrPort{dead})
	before, _ := n.memberAStore.RosterVersion()
	if _, err := RefreshOnce(context.Background(), n.memberATr, n.memberAStore, nil, n.memberATr.self); err == nil {
		t.Fatal("expected refresh to an offline manager to fail")
	}
	after, _ := n.memberAStore.RosterVersion()
	if after != before {
		t.Fatalf("roster version changed on a failed refresh: %d -> %d", before, after)
	}
}

// TestSyncNoManagerRecorded: a store with no manager record fails with
// a clear error instead of guessing where to pull from.
func TestSyncNoManagerRecorded(t *testing.T) {
	n := setupSyncNet(t)
	stray := newMemStore(n.memberBTr.self, n.memberBTr.priv, identity.RootKey{Public: n.root.Public})
	stray.ImportJoin(&identity.RosterEntry{Self: n.memberBDev, Root: n.root.Public, Roster: []core.Device{n.mgrDev, n.memberBDev}, Version: 3})
	if _, err := RefreshOnce(context.Background(), n.memberBTr, stray, nil, n.memberBTr.self); err == nil {
		t.Fatal("expected refresh with no manager recorded to fail")
	} else if !strings.Contains(err.Error(), "no manager") {
		t.Fatalf("error = %v, want a 'no manager' message", err)
	}
}

// TestSyncerTriggerPulls: Trigger forces an immediate pull (no waiting
// for the 5-minute tick), and OnRevoked reports the newly revoked peer.
func TestSyncerTriggerPulls(t *testing.T) {
	n := setupSyncNet(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	var revoked []core.PeerID
	syncer := &Syncer{
		Transport: n.memberATr,
		Store:     n.memberAStore,
		Self:      n.memberATr.self,
		Interval:  time.Hour, // periodic must not fire in this test
		OnRevoked: func(peers []core.PeerID) {
			mu.Lock()
			revoked = append(revoked, peers...)
			mu.Unlock()
		},
	}
	go syncer.Run(ctx)
	// Run's immediate pull brings A to v3; wait for it, so the revoke
	// below is what the trigger must fetch (not the initial pull).
	waitFor(t, "member A to converge on start", func() bool {
		v, _ := n.memberAStore.RosterVersion()
		return v == 3
	})
	if err := n.mgrStore.Revoke(n.memberBTr.self); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	syncer.Trigger()
	// Wait for the callback itself, not just the store state: OnRevoked
	// runs after the apply, so a non-empty slice proves both.
	waitFor(t, "OnRevoked to fire after trigger", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(revoked) == 1
	})
	if !n.memberAStore.IsRevoked(n.memberBTr.self) {
		t.Fatal("member A still does not report B revoked after the triggered pull")
	}
	mu.Lock()
	defer mu.Unlock()
	if revoked[0] != n.memberBTr.self {
		t.Fatalf("OnRevoked got %x, want [%x]", revoked, n.memberBTr.self)
	}
}

// TestSyncerPeriodicPulls: the ticker alone converges a stale member
// (no trigger, no manual refresh).
func TestSyncerPeriodicPulls(t *testing.T) {
	n := setupSyncNet(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	syncer := &Syncer{
		Transport: n.memberATr,
		Store:     n.memberAStore,
		Self:      n.memberATr.self,
		Interval:  100 * time.Millisecond,
	}
	go syncer.Run(ctx)
	// Wait out Run's immediate pull (A to v3) so the revoke below is
	// what the ticker must fetch.
	waitFor(t, "member A to converge on start", func() bool {
		v, _ := n.memberAStore.RosterVersion()
		return v == 3
	})
	if err := n.mgrStore.Revoke(n.memberBTr.self); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	waitFor(t, "member A to converge on the periodic tick", func() bool {
		return n.memberAStore.IsRevoked(n.memberBTr.self)
	})
}

// TestWatcherNotifiesMember: the full push loop — the manager's watcher
// notices the revoke, dials the member with a notice, the member's
// server triggers its syncer, and the member converges without waiting
// for its (hour-long) periodic tick.
func TestWatcherNotifiesMember(t *testing.T) {
	n := setupSyncNet(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	watchLog, syncLog := &testLogger{}, &testLogger{}
	syncer := &Syncer{
		Transport: n.memberATr,
		Store:     n.memberAStore,
		Self:      n.memberATr.self,
		Interval:  time.Hour, // periodic must not fire in this test
		Logger:    syncLog,
	}
	n.memberASrv.OnRosterNotice = func(version uint64) { syncer.Trigger() }
	go syncer.Run(ctx)
	// Wait out Run's immediate pull (A to v3) so the revoke below is
	// what the notice must fetch.
	waitFor(t, "member A to converge on start", func() bool {
		v, _ := n.memberAStore.RosterVersion()
		return v == 3
	})
	watcher := &RosterWatcher{
		Transport:    n.mgrTr,
		Store:        n.mgrStore,
		Self:         n.mgrTr.self,
		Terminate:    n.mgrSrv.TerminatePeers,
		PollInterval: 100 * time.Millisecond,
		DialTimeout:  2 * time.Second,
		Logger:       watchLog,
	}
	go watcher.Run(ctx)
	// Wait for the watcher's baseline snapshot (logged at start) before
	// revoking: a revoke that lands before the snapshot becomes the
	// baseline and the watcher correctly sees no change after it.
	waitFor(t, "watcher to take its baseline snapshot", func() bool {
		return strings.Contains(watchLog.String(), "baseline version")
	})
	if err := n.mgrStore.Revoke(n.memberBTr.self); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if n.memberAStore.IsRevoked(n.memberBTr.self) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for member A to converge on the manager's notice\nwatcher log:\n%s\nsyncer log:\n%s\nmemberA server log:\n%s", watchLog.String(), syncLog.String(), n.memberALog.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestWatcherIdleOnNonManager: the watcher on a member logs once and
// returns instead of polling forever.
func TestWatcherIdleOnNonManager(t *testing.T) {
	n := setupSyncNet(t)
	lg := &testLogger{}
	watcher := &RosterWatcher{
		Transport: n.memberATr, Store: n.memberAStore, Self: n.memberATr.self,
		PollInterval: 10 * time.Millisecond, Logger: lg,
	}
	done := make(chan struct{})
	go func() {
		watcher.Run(context.Background())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watcher on a non-manager did not return")
	}
	if !strings.Contains(lg.String(), "not the manager") {
		t.Fatalf("watcher log = %q, want a 'not the manager' line", lg.String())
	}
}

// ---- live-connection termination ----

// closeCountingTransport wraps a Transport and counts how many
// accepted connections get closed (proves TerminatePeers acted).
type closeCountingTransport struct {
	Transport
	mu     sync.Mutex
	closed int
}

func (t *closeCountingTransport) Accept(ctx context.Context) (Conn, error) {
	c, err := t.Transport.Accept(ctx)
	if err != nil {
		return nil, err
	}
	return &closeCountingConn{Conn: c, parent: t}, nil
}

type closeCountingConn struct {
	Conn
	parent *closeCountingTransport
}

func (c *closeCountingConn) Close() error {
	c.parent.mu.Lock()
	c.parent.closed++
	c.parent.mu.Unlock()
	return c.Conn.Close()
}

func (t *closeCountingTransport) closedCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed
}

// TestTerminateRevokedConns: TerminatePeers closes a revoked peer's
// live connection to this daemon (the join attempt below only exists
// to prove the connection was registered: the client-side Handshake
// write returns once the server has read it, which happens after
// registration).
func TestTerminateRevokedConns(t *testing.T) {
	hub := newFakeHub()
	root := newRootKey(t)
	tr := newFakeTransport(t, hub)
	addr := mustAddr("127.0.0.1:14510")
	if err := tr.Listen(addr); err != nil {
		t.Fatal(err)
	}
	peerTr := newFakeTransport(t, hub)
	peerDev := core.Device{PeerID: peerTr.self, Name: "peer", Addrs: []netip.AddrPort{mustAddr("127.0.0.1:14511")}, Caps: DefaultCaps(), Version: Version, LastSeen: time.Now(), Online: true}
	selfDev := core.Device{PeerID: tr.self, Name: "member", Addrs: []netip.AddrPort{addr}, Caps: DefaultCaps(), Version: Version, LastSeen: time.Now(), Online: true}
	store := rosterStore(t, tr.self, tr.priv, root, selfDev, peerDev)
	counting := &closeCountingTransport{Transport: tr}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := &Server{Transport: counting, Store: store, Self: tr.self}
	go func() { _ = srv.Serve(ctx) }()
	t.Cleanup(func() { _ = tr.Close() })

	conn, err := peerTr.Dial(context.Background(), tr.self, []netip.AddrPort{addr})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	stream, err := conn.OpenStream(0x01)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer stream.Close()
	if err := WriteKind(stream, 0x01); err != nil {
		t.Fatalf("write kind: %v", err)
	}
	if err := writeControlOp(stream, controlOpJoin); err != nil {
		t.Fatalf("write op: %v", err)
	}
	// The write returns once the server reads the frame — after the
	// connection was registered in handleConn.
	if err := WriteFrame(stream, &nexusv1.Handshake{Caps: DefaultCaps(), Version: Version, DeviceName: "peer"}); err != nil {
		t.Fatalf("write handshake: %v", err)
	}
	srv.TerminatePeers([]core.PeerID{peerTr.self})
	waitFor(t, "server to close the peer connection", func() bool {
		return counting.closedCount() >= 1
	})
	// An unrelated peer is untouched.
	srv.TerminatePeers([]core.PeerID{core.PeerID{1}})
	if got := counting.closedCount(); got < 1 {
		t.Fatalf("closed count = %d after no-op terminate, want >= 1 from before", got)
	}
}

// ---- first join via relay ----

// firstJoinNet is a manager + relay where the relay's roster holds only
// the manager and itself: the requester is a true first-timer, unknown
// to every roster.
type firstJoinNet struct {
	hub       *fakeHub
	root      identity.RootKey
	mgrTr     *fakeTransport
	mgrStore  *memStore
	mgrAddr   netip.AddrPort
	relayTr   *fakeTransport
	relayAddr netip.AddrPort
	reqTr     *fakeTransport
	codes     *memCodeBook
	cancel    context.CancelFunc
}

func setupFirstJoinNet(t *testing.T) *firstJoinNet {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	hub := newFakeHub()
	root := newRootKey(t)
	mgrTr := newFakeTransport(t, hub)
	mgrAddr := mustAddr("127.0.0.1:14520")
	if err := mgrTr.Listen(mgrAddr); err != nil {
		t.Fatal(err)
	}
	mgrStore := newMemStore(mgrTr.self, mgrTr.priv, root)
	mgrDev := core.Device{PeerID: mgrTr.self, Name: "manager", Addrs: []netip.AddrPort{mgrAddr}, Caps: DefaultCaps(), Version: Version, LastSeen: time.Now(), Online: true}
	sig, err := SignRosterEntry(root, mgrDev)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgrStore.AddDevice(mgrDev, sig); err != nil {
		t.Fatal(err)
	}
	codes := newMemCodeBook()
	codes.Issue("AAAAAA-AAAAAA", 10*time.Minute)
	mgrSrv := &Server{Transport: mgrTr, Store: mgrStore, Verifier: codes, Self: mgrTr.self}
	go func() { _ = mgrSrv.Serve(ctx) }()

	relayTr := newFakeTransport(t, hub)
	relayAddr := mustAddr("127.0.0.1:14521")
	if err := relayTr.Listen(relayAddr); err != nil {
		t.Fatal(err)
	}
	relayDev := core.Device{PeerID: relayTr.self, Name: "racknerd", Addrs: []netip.AddrPort{relayAddr}, Caps: map[string]string{"relay": "1"}, Version: Version, LastSeen: time.Now(), Online: true}
	sig, err = SignRosterEntry(root, relayDev)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgrStore.AddDevice(relayDev, sig); err != nil {
		t.Fatal(err)
	}
	relayStore := rosterStore(t, relayTr.self, relayTr.priv, root, relayDev, mgrDev)
	relaySrv := &Server{Transport: relayTr, Store: relayStore, Self: relayTr.self}
	go func() { _ = relaySrv.Serve(ctx) }()

	reqTr := newFakeTransport(t, hub)
	t.Cleanup(func() {
		cancel()
		_ = mgrTr.Close()
		_ = relayTr.Close()
	})
	return &firstJoinNet{
		hub: hub, root: root, mgrTr: mgrTr, mgrStore: mgrStore, mgrAddr: mgrAddr,
		relayTr: relayTr, relayAddr: relayAddr, reqTr: reqTr, codes: codes, cancel: cancel,
	}
}

// TestFirstJoinViaRelay: a device with no roster at all joins through a
// relay by naming the manager out of band (--expect-peer supplies the
// identity). The relay admits the not-yet-member on the join marker;
// the manager still decides on the code.
func TestFirstJoinViaRelay(t *testing.T) {
	n := setupFirstJoinNet(t)
	relayAddr := n.relayAddr
	entry, err := JoinWithOptions(context.Background(), n.reqTr, []netip.AddrPort{n.mgrAddr}, "AAAAAA-AAAAAA", "laptop", []string{"127.0.0.1:14522"}, n.reqTr.self, JoinOptions{
		ManagerPeer: n.mgrTr.self, ExpectPeer: n.mgrTr.self, ViaRelay: []netip.AddrPort{relayAddr},
	})
	if err != nil {
		t.Fatalf("first join via relay failed: %v", err)
	}
	if len(entry.Roster) != 3 {
		t.Fatalf("roster size = %d, want 3 (manager + relay + joiner)", len(entry.Roster))
	}
	if entry.Manager != n.mgrTr.self {
		t.Fatalf("entry manager = %x, want %x", entry.Manager, n.mgrTr.self)
	}
	roster, err := n.mgrStore.Roster()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range roster {
		if d.PeerID == n.reqTr.self && d.Name == "laptop" {
			found = true
		}
	}
	if !found {
		t.Fatal("joiner not in manager roster after first join via relay")
	}
}

// TestFirstJoinViaRelayBadCode: the relay forwards the attempt, but the
// manager still refuses a bad code — the marker buys passage, not
// admission.
func TestFirstJoinViaRelayBadCode(t *testing.T) {
	n := setupFirstJoinNet(t)
	relayAddr := n.relayAddr
	if _, err := JoinWithOptions(context.Background(), n.reqTr, []netip.AddrPort{n.mgrAddr}, "CCCCCC-CCCCCC", "laptop", []string{"127.0.0.1:14522"}, n.reqTr.self, JoinOptions{
		ManagerPeer: n.mgrTr.self, ExpectPeer: n.mgrTr.self, ViaRelay: []netip.AddrPort{relayAddr},
	}); err == nil {
		t.Fatal("expected a first join via relay with a bad code to fail")
	} else if !strings.Contains(err.Error(), "code rejected") && !strings.Contains(err.Error(), "unknown join code") {
		t.Fatalf("error = %v, want a code refusal from the manager", err)
	}
}

// TestRelayRefusesNonMemberWithoutMarker: without the join marker a
// non-member cannot use the relay at all — the old R129 rule stands.
func TestRelayRefusesNonMemberWithoutMarker(t *testing.T) {
	n := setupFirstJoinNet(t)
	pool := NewPool(n.reqTr, newMemStore(n.reqTr.self, n.reqTr.priv, identity.RootKey{Public: n.root.Public}), n.reqTr.self)
	if _, err := pool.DialViaAddr(context.Background(), n.relayAddr, n.mgrTr.self); err == nil {
		t.Fatal("expected an unmarked relayed dial from a non-member to fail")
	} else if !strings.Contains(err.Error(), "not a roster member") {
		t.Fatalf("error = %v, want a 'not a roster member' refusal", err)
	}
}

// TestControlEndpointRefusesNonJoinKind: the relayed control endpoint
// serves join (0x01), terminal (0x02) and service (0x03) — a marked
// stream that turns out to be another kind is refused at the target,
// so the marker can never smuggle an unserved kind past membership.
// (0x02 routes to the terminal handler, and the membership check for
// it lives in terminal.Manager.ServeStream — see
// TestServeStreamAdmission — not in this endpoint. 0x03 routes to
// serveRelayedService, whose membership check lives there; with no
// service handler wired it is refused as "no service handler".)
func TestControlEndpointRefusesNonJoinKind(t *testing.T) {
	srv := &Server{}
	ep := &controlRelayEndpoint{server: srv}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	done := make(chan error, 1)
	go func() {
		done <- ep.ServeRelay(context.Background(), core.PeerID{}, server, server)
	}()
	// 0x03 (service) with no service handler wired: refused here.
	if _, err := client.Write([]byte{0x03}); err != nil {
		t.Fatalf("write kind: %v", err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected ServeRelay to refuse a non-join kind")
		} else if !strings.Contains(err.Error(), "no service handler for relayed service stream") {
			t.Fatalf("error = %v, want a no-service-handler refusal", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeRelay did not return for a refused kind")
	}
}

// TestControlEndpointRoutesTerminalKind (M4): a relayed 0x02 stream
// reaches the terminal handler with the originator as the peer —
// the endpoint routes it, admission is the handler's job.
func TestControlEndpointRoutesTerminalKind(t *testing.T) {
	from := core.PeerID{}
	for i := range from {
		from[i] = 0x42
	}
	got := make(chan core.PeerID, 1)
	srv := &Server{
		OnTerminalStream: func(ctx context.Context, peer core.PeerID, s Stream) {
			got <- peer
			_ = s.Close()
		},
	}
	ep := &controlRelayEndpoint{server: srv}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	done := make(chan error, 1)
	go func() {
		done <- ep.ServeRelay(context.Background(), from, server, server)
	}()
	if _, err := client.Write([]byte{0x02}); err != nil {
		t.Fatalf("write kind: %v", err)
	}
	// The handler runs first (it sends to got before returning);
	// the endpoint returns nil only after the handler returns, so
	// wait for got first, then for the clean return.
	select {
	case peer := <-got:
		if peer != from {
			t.Fatalf("handler got peer %x, want originator %x", peer, from)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("relayed 0x02 stream never reached the terminal handler")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServeRelay after a routed 0x02 stream: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeRelay did not return after the handler closed the stream")
	}
}

// TestSyncUnknownOpRefused: an unknown control op is logged and closed,
// not dispatched to any handler.
func TestSyncUnknownOpRefused(t *testing.T) {
	n := setupSyncNet(t)
	conn, err := n.memberATr.Dial(context.Background(), n.mgrTr.self, []netip.AddrPort{n.mgrAddr})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	stream, err := conn.OpenStream(0x01)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer stream.Close()
	if err := WriteKind(stream, 0x01); err != nil {
		t.Fatalf("write kind: %v", err)
	}
	if err := writeControlOp(stream, 0x77); err != nil {
		t.Fatalf("write op: %v", err)
	}
	// The server closes the stream; a read must fail promptly.
	if ds, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = ds.SetReadDeadline(time.Now().Add(2 * time.Second))
	}
	var buf [1]byte
	if _, err := stream.Read(buf[:]); err == nil {
		t.Fatal("expected the stream to close on an unknown op")
	} else if !errors.Is(err, net.ErrClosed) && !strings.Contains(err.Error(), "closed") && !strings.Contains(err.Error(), "EOF") {
		t.Fatalf("read error = %v, want a close", err)
	}
}

// TestSyncerSkipsOnManager (legacy 21): the managing device holds the
// root private key and has no manager to pull from. Its syncer must
// not attempt a pull — no "no manager recorded" failure in the log,
// no failed status written to sync.json — and members must keep
// syncing normally.
func TestSyncerSkipsOnManager(t *testing.T) {
	n := setupSyncNet(t)
	log := &testLogger{}
	statusCalls := 0
	syncer := &Syncer{
		Transport: n.mgrTr,
		Store:     n.mgrStore,
		Self:      n.mgrTr.self,
		Interval:  time.Hour,
		Logger:    log,
		OnStatus: func(st SyncStatus) {
			statusCalls++
		},
	}
	syncer.SyncOnce(context.Background())
	if statusCalls != 0 {
		t.Fatalf("manager syncer wrote %d status update(s), want 0 (nothing to sync)", statusCalls)
	}
	if got := log.String(); got != "" {
		t.Fatalf("manager syncer logged %q, want silence", got)
	}
	if got := syncer.Status(); got.LastError != "" || got.LastSyncUnix != 0 {
		t.Fatalf("manager syncer status = %+v, want the zero status", got)
	}
	// And a member syncer on the same net still pulls fine.
	member := &Syncer{
		Transport: n.memberATr,
		Store:     n.memberAStore,
		Self:      n.memberATr.self,
		Interval:  time.Hour,
	}
	member.SyncOnce(context.Background())
	if got := member.Status(); got.LastError != "" {
		t.Fatalf("member syncer status error = %q, want a clean pull", got.LastError)
	}
}

// ---- pull response signatures (I4, legacy 3) ----

// pullBody marshals resp + revoked list in the handler's framing:
// uvarint len + JoinResponse + uvarint count + count x 32-byte PeerIDs.
func pullBody(t *testing.T, resp *nexusv1.JoinResponse, revoked []core.PeerID) []byte {
	t.Helper()
	respBytes, err := proto.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	var lenBuf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(lenBuf[:], uint64(len(respBytes)))
	body.Write(lenBuf[:n])
	body.Write(respBytes)
	n = binary.PutUvarint(lenBuf[:], uint64(len(revoked)))
	body.Write(lenBuf[:n])
	for _, p := range revoked {
		body.Write(p[:])
	}
	return body.Bytes()
}

func TestParsePullResponseVerifiesSigned(t *testing.T) {
	f := setupSignFixture(t)
	fetch, err := parsePullResponse(pullBody(t, f.signed(t), nil), f.other.PeerID, f.manager.PeerID)
	if err != nil {
		t.Fatalf("signed pull rejected: %v", err)
	}
	if fetch.UnsignedResponse {
		t.Fatal("signed pull reported as unsigned")
	}
	if len(fetch.Entry.Roster) != 2 {
		t.Fatalf("roster = %d devices, want 2", len(fetch.Entry.Roster))
	}
}

func TestParsePullResponseRejectsTampered(t *testing.T) {
	f := setupSignFixture(t)
	resp := f.signed(t)
	resp.Roster[0].Name = "mallory"
	if _, err := parsePullResponse(pullBody(t, resp, nil), f.other.PeerID, f.manager.PeerID); err == nil {
		t.Fatal("tampered pull accepted")
	} else if !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("tamper error = %v, want a signature complaint", err)
	}
}

func TestParsePullResponseRejectsSwappedSignatures(t *testing.T) {
	f := setupSignFixture(t)
	resp := f.signed(t)
	resp.RosterSignatures[0], resp.RosterSignatures[1] = resp.RosterSignatures[1], resp.RosterSignatures[0]
	if _, err := parsePullResponse(pullBody(t, resp, nil), f.other.PeerID, f.manager.PeerID); err == nil {
		t.Fatal("pull with swapped signatures accepted")
	} else if !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("swap error = %v, want a signature complaint", err)
	}
}

func TestParsePullResponseAcceptsUnsigned(t *testing.T) {
	f := setupSignFixture(t)
	fetch, err := parsePullResponse(pullBody(t, f.unsigned(t), nil), f.other.PeerID, f.manager.PeerID)
	if err != nil {
		t.Fatalf("unsigned pull rejected: %v", err)
	}
	if !fetch.UnsignedResponse {
		t.Fatal("unsigned pull not reported as unsigned")
	}
}

// TestDeviceProtoRoundTripKeepsMachineID (I5 fix waveC, B2): the
// roster-sync/join wire encoding must carry machine_id —
// deviceToProto dropped it, so every roster pull/join response
// lost the member's machine id, the member's local store stayed
// "", and maybeAnnounce never converged (re-announcing every
// second). deviceFromProto already reads the field; the ListDevices
// RPC path (node_service deviceToProto) already writes it.
func TestDeviceProtoRoundTripKeepsMachineID(t *testing.T) {
	dev := core.Device{
		PeerID: testPeerID(t, 9), Name: "member", Version: Version,
		Addrs:    []netip.AddrPort{mustAddr("127.0.0.1:14509")},
		LastSeen: time.Now(), Online: true,
		MachineID: "4901e501deadbeef",
	}
	back, err := deviceFromProto(deviceToProto(dev))
	if err != nil {
		t.Fatalf("deviceFromProto: %v", err)
	}
	if back.MachineID != "4901e501deadbeef" {
		t.Fatalf("round-trip MachineID = %q, want 4901e501deadbeef (dropped by deviceToProto)", back.MachineID)
	}
}

// TestPullResponseKeepsMachineID (I5 fix waveC, B2): a well-formed
// pull response whose roster entries carry machine_id must parse
// with the ids intact — the member applies the pulled roster to
// its local store, and that is where `devices` reads MACHINE from.
func TestPullResponseKeepsMachineID(t *testing.T) {
	self := testPeerID(t, 1)
	manager := testPeerID(t, 2)
	selfDev := core.Device{PeerID: self, Name: "member", Version: Version, LastSeen: time.Now(), Online: true, MachineID: "4901e501deadbeef"}
	otherDev := core.Device{PeerID: testPeerID(t, 3), Name: "other", Version: Version, LastSeen: time.Now(), Online: true, MachineID: "6f9b28a1cafe0001"}
	resp := &nexusv1.JoinResponse{
		Self:          deviceToProto(selfDev),
		RootPublicKey: make([]byte, 32),
		Roster:        []*nexusv1.Device{deviceToProto(selfDev), deviceToProto(otherDev)},
		RosterVersion: 1,
	}
	respBytes, err := proto.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	var body bytes.Buffer
	var lenBuf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(lenBuf[:], uint64(len(respBytes)))
	body.Write(lenBuf[:n])
	body.Write(respBytes)
	n = binary.PutUvarint(lenBuf[:], 0)
	body.Write(lenBuf[:n])
	fetch, err := parsePullResponse(body.Bytes(), self, manager)
	if err != nil {
		t.Fatalf("parsePullResponse: %v", err)
	}
	if len(fetch.Entry.Roster) != 2 {
		t.Fatalf("roster size = %d, want 2", len(fetch.Entry.Roster))
	}
	for _, want := range []string{"4901e501deadbeef", "6f9b28a1cafe0001"} {
		found := false
		for _, d := range fetch.Entry.Roster {
			if d.MachineID == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("pulled roster has no entry with MachineID %q (roster: %+v)", want, fetch.Entry.Roster)
		}
	}
}

// TestSyncerSetAdvertiseAddrs (I5-D2, M-1): the daemon's periodic
// address refresh replaces the announce set only when it changed
// (order-insensitive), so a vanished interface address is picked up
// without churning the roster on every tick.
func TestSyncerSetAdvertiseAddrs(t *testing.T) {
	s := &Syncer{}
	a := []netip.AddrPort{
		netip.MustParseAddrPort("10.144.144.4:15452"),
		netip.MustParseAddrPort("192.168.1.5:15452"),
	}
	if changed := s.SetAdvertiseAddrs(a); !changed {
		t.Fatal("SetAdvertiseAddrs(first set) = false, want true")
	}
	// Same set, different order: no change.
	b := []netip.AddrPort{
		netip.MustParseAddrPort("192.168.1.5:15452"),
		netip.MustParseAddrPort("10.144.144.4:15452"),
	}
	if changed := s.SetAdvertiseAddrs(b); changed {
		t.Fatal("SetAdvertiseAddrs(reordered set) = true, want false")
	}
	// One address vanished (DHCP change): changed, and the snapshot
	// reflects it.
	c := []netip.AddrPort{netip.MustParseAddrPort("10.144.144.4:15452")}
	if changed := s.SetAdvertiseAddrs(c); !changed {
		t.Fatal("SetAdvertiseAddrs(pruned set) = false, want true")
	}
	if got := s.advertiseAddrs(); !addrsEqual(got, c) {
		t.Fatalf("advertiseAddrs() = %v, want %v", got, c)
	}
}
