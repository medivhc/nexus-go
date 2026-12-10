package control

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/vault"
)

// TestVaultServiceHandler covers the M8 service shell directly: Put /
// Get / List round-trip, a missing name is NotFound, and a recovery
// code is refused with InvalidArgument naming R145.
func TestVaultServiceHandler(t *testing.T) {
	ctx := context.Background()
	v, err := vault.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewVaultService(v)

	var pushed []string
	svc.OnPut = func(name string) { pushed = append(pushed, name) }

	if _, err := svc.PutSecret(ctx, connect.NewRequest(&nexusv1.PutSecretRequest{
		Name:   "api-key",
		Secret: []byte("top-secret-value"),
	})); err != nil {
		t.Fatalf("PutSecret: %v", err)
	}
	if len(pushed) != 1 || pushed[0] != "api-key" {
		t.Fatalf("OnPut = %v, want [api-key]", pushed)
	}
	resp, err := svc.GetSecret(ctx, connect.NewRequest(&nexusv1.GetSecretRequest{Name: "api-key"}))
	if err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	if string(resp.Msg.GetSecret()) != "top-secret-value" {
		t.Fatalf("GetSecret = %q, want the stored secret", resp.Msg.GetSecret())
	}
	list, err := svc.ListSecrets(ctx, connect.NewRequest(&nexusv1.ListSecretsRequest{}))
	if err != nil {
		t.Fatalf("ListSecrets: %v", err)
	}
	if len(list.Msg.GetNames()) != 1 || list.Msg.GetNames()[0] != "api-key" {
		t.Fatalf("ListSecrets = %v, want [api-key]", list.Msg.GetNames())
	}
	if _, err := svc.GetSecret(ctx, connect.NewRequest(&nexusv1.GetSecretRequest{Name: "absent"})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("GetSecret(absent) code = %v, want NotFound", connect.CodeOf(err))
	}
	if _, err := svc.PutSecret(ctx, connect.NewRequest(&nexusv1.PutSecretRequest{Name: "bad name", Secret: []byte("x")})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("PutSecret(bad name) code = %v, want InvalidArgument", connect.CodeOf(err))
	}
}

// TestVaultServiceHandlerRejectsRecoveryCode (R145) at the service
// layer: a real recovery share offered to PutSecret is refused with
// InvalidArgument, and the refusal names R145.
func TestVaultServiceHandlerRejectsRecoveryCode(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	mgr, err := identity.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.InitAsManager(); err != nil {
		t.Fatal(err)
	}
	shares, err := mgr.SplitRecoveryShares()
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewVaultService(v)
	_, err = svc.PutSecret(ctx, connect.NewRequest(&nexusv1.PutSecretRequest{
		Name:   "backup",
		Secret: []byte(shares[0]),
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("PutSecret(share) code = %v, want InvalidArgument", connect.CodeOf(err))
	}
	if !strings.Contains(err.Error(), "R145") {
		t.Fatalf("PutSecret(share) error = %v, want it to name R145", err)
	}
}

// stubPeerTransport is a relay.Transport whose Dial always returns the
// same pre-connected memConn: the DialPeer half of the bridge tests
// below. (memTransport in quic_bridge_test.go cannot dial at all.)
type stubPeerTransport struct{ conn relay.Conn }

func (s stubPeerTransport) Dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (relay.Conn, error) {
	return s.conn, nil
}
func (s stubPeerTransport) Listen(addr netip.AddrPort) error { return nil }
func (s stubPeerTransport) Accept(ctx context.Context) (relay.Conn, error) {
	return nil, errors.New("stubPeerTransport: accept not implemented")
}
func (s stubPeerTransport) Close() error { return nil }

// TestDialPeerVault is the M8 acceptance proof at the control layer:
// a member peer's VaultService works end-to-end over DialPeer — Put /
// Get / List through a QUIC 0x01 control stream, served by the same
// control.Server mux as the loopback listener. A second call on the
// same stream proves HTTP keep-alive survives the bridge.
func TestDialPeerVault(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dir := t.TempDir()
	store, self := newManagerStore(t, dir, "mgrnode")
	v, err := vault.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctrlSrv := New()
	ctrlSrv.RegisterVault(NewVaultService(v))
	var httpCalls atomic.Int32
	clientConn, relaySrv := newBridgePeer(t, store, self, self, func(s relay.Stream) {
		httpCalls.Add(1)
		ctrlSrv.ServeStream(s)
	}, nil)
	go func() { _ = relaySrv.Serve(ctx) }()

	client, closeFn, err := DialPeer(ctx, stubPeerTransport{clientConn}, self, []netip.AddrPort{netip.MustParseAddrPort("10.144.144.4:4433")})
	if err != nil {
		t.Fatalf("DialPeer: %v", err)
	}
	defer closeFn()

	if _, err := client.Vault.PutSecret(ctx, connect.NewRequest(&nexusv1.PutSecretRequest{
		Name:   "bridge-secret",
		Secret: []byte("over-quic-value"),
	})); err != nil {
		t.Fatalf("PutSecret over QUIC: %v", err)
	}
	for i := 0; i < 2; i++ {
		resp, err := client.Vault.GetSecret(ctx, connect.NewRequest(&nexusv1.GetSecretRequest{Name: "bridge-secret"}))
		if err != nil {
			t.Fatalf("GetSecret #%d over QUIC: %v", i+1, err)
		}
		if string(resp.Msg.GetSecret()) != "over-quic-value" {
			t.Fatalf("GetSecret #%d = %q, want over-quic-value", i+1, resp.Msg.GetSecret())
		}
	}
	list, err := client.Vault.ListSecrets(ctx, connect.NewRequest(&nexusv1.ListSecretsRequest{}))
	if err != nil {
		t.Fatalf("ListSecrets over QUIC: %v", err)
	}
	if len(list.Msg.GetNames()) != 1 || list.Msg.GetNames()[0] != "bridge-secret" {
		t.Fatalf("ListSecrets over QUIC = %v, want [bridge-secret]", list.Msg.GetNames())
	}
	if httpCalls.Load() != 1 {
		t.Fatalf("ControlHTTP called %d times, want 1 (one stream, several calls)", httpCalls.Load())
	}
}

// TestDialPeerVaultRefusesNonMember: a stranger gets no VaultService
// at all over the QUIC bridge — the RPC fails and ControlHTTP is
// never called.
func TestDialPeerVaultRefusesNonMember(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dir := t.TempDir()
	store, self := newManagerStore(t, dir, "mgrnode")
	v, err := vault.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctrlSrv := New()
	ctrlSrv.RegisterVault(NewVaultService(v))
	var httpCalls atomic.Int32
	stranger := mustPeerID(t)
	clientConn, relaySrv := newBridgePeer(t, store, self, stranger, func(s relay.Stream) {
		httpCalls.Add(1)
		ctrlSrv.ServeStream(s)
	}, nil)
	go func() { _ = relaySrv.Serve(ctx) }()

	client, closeFn, err := DialPeer(ctx, stubPeerTransport{clientConn}, stranger, []netip.AddrPort{netip.MustParseAddrPort("10.144.144.4:4433")})
	if err != nil {
		t.Fatalf("DialPeer: %v", err)
	}
	defer closeFn()
	if _, err := client.Vault.PutSecret(ctx, connect.NewRequest(&nexusv1.PutSecretRequest{
		Name:   "x",
		Secret: []byte("y"),
	})); err == nil {
		t.Fatal("non-member PutSecret over QUIC succeeded, want a refusal")
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("ControlHTTP called %d times for a non-member, want 0", httpCalls.Load())
	}
}

// TestClientRemoteVaultAdapter: the syncer's view of a Client is the
// three Vault RPCs and nothing else — prove the adapter round-trips
// through a local (loopback) server so a wiring slip shows up here,
// not on a real machine.
func TestClientRemoteVaultAdapter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	v, err := vault.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := New()
	srv.RegisterVault(NewVaultService(v))
	addr, err := srv.ListenLoopback(":0")
	if err != nil {
		t.Fatal(err)
	}
	client := NewClient("http://"+addr, nil)
	rv := client.RemoteVault()
	if err := rv.PutSecret(ctx, "adapted", []byte("adapter-value"), vault.Version{}); err != nil {
		t.Fatalf("RemoteVault.PutSecret: %v", err)
	}
	names, err := rv.ListSecrets(ctx)
	if err != nil {
		t.Fatalf("RemoteVault.ListSecrets: %v", err)
	}
	if len(names) != 1 || names[0] != "adapted" {
		t.Fatalf("RemoteVault.ListSecrets = %v, want [adapted]", names)
	}
	got, ver, err := rv.GetSecret(ctx, "adapted")
	if err != nil {
		t.Fatalf("RemoteVault.GetSecret: %v", err)
	}
	if string(got) != "adapter-value" {
		t.Fatalf("RemoteVault.GetSecret = %q, want adapter-value", got)
	}
	if !ver.IsZero() {
		t.Fatalf("RemoteVault.GetSecret version = %+v, want zero (unversioned put)", ver)
	}
}

// TestVaultServiceIdenticalPutDoesNotFireOnPut (acceptance M-1,
// fix-i4-review1): the echo break — a re-Put of the same value
// (what a peer push looks like on arrival) must not re-fire OnPut,
// or one put echoes around the network. A changed value still fires.
func TestVaultServiceIdenticalPutDoesNotFireOnPut(t *testing.T) {
	ctx := context.Background()
	v, err := vault.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewVaultService(v)
	var pushed []string
	svc.OnPut = func(name string) { pushed = append(pushed, name) }
	put := func(value string) {
		t.Helper()
		if _, err := svc.PutSecret(ctx, connect.NewRequest(&nexusv1.PutSecretRequest{Name: "k", Secret: []byte(value)})); err != nil {
			t.Fatalf("PutSecret(%q): %v", value, err)
		}
	}
	put("v1")
	if len(pushed) != 1 || pushed[0] != "k" {
		t.Fatalf("OnPut after first put = %v, want [k]", pushed)
	}
	put("v1") // identical: a peer push arriving — must not re-fire
	if len(pushed) != 1 {
		t.Fatalf("OnPut after identical re-put = %v, want still [k] (echo!)", pushed)
	}
	put("v2") // changed: must fire again
	if len(pushed) != 2 || pushed[1] != "k" {
		t.Fatalf("OnPut after changed put = %v, want [k k]", pushed)
	}
}

// TestVaultServiceVersionedReceive (I5-E1, M1): the versioned receive
// path — a stale version is ignored outright, a newer version is
// adopted, a newer version carrying the same value updates the
// stored version without firing OnPut, and a malformed version is
// refused. An unversioned put is still the local path: it assigns a
// fresh version and fires OnPut when the value changes.
func TestVaultServiceVersionedReceive(t *testing.T) {
	ctx := context.Background()
	v, err := vault.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewVaultService(v)
	var pushed []string
	svc.OnPut = func(name string) { pushed = append(pushed, name) }
	a := mustPeerID(t)
	b := mustPeerID(t)
	putVer := func(counter uint64, origin [32]byte, value string) {
		t.Helper()
		originBytes := origin
		if _, err := svc.PutSecret(ctx, connect.NewRequest(&nexusv1.PutSecretRequest{
			Name:           "k",
			Secret:         []byte(value),
			VersionCounter: counter,
			VersionOrigin:  originBytes[:],
		})); err != nil {
			t.Fatalf("PutSecret(%d, %q): %v", counter, value, err)
		}
	}
	get := func() (string, vault.Version) {
		t.Helper()
		resp, err := svc.GetSecret(ctx, connect.NewRequest(&nexusv1.GetSecretRequest{Name: "k"}))
		if err != nil {
			t.Fatalf("GetSecret: %v", err)
		}
		ver, err := vault.VersionFromProto(resp.Msg.GetVersionCounter(), resp.Msg.GetVersionOrigin())
		if err != nil {
			t.Fatalf("VersionFromProto: %v", err)
		}
		return string(resp.Msg.GetSecret()), ver
	}

	// Newer version adopted, OnPut fires.
	putVer(5, a, "v5")
	if got, ver := get(); got != "v5" || ver.Counter != 5 || ver.Origin != a {
		t.Fatalf("after (5,A) v5: value %q version %+v, want v5 (5,A)", got, ver)
	}
	if len(pushed) != 1 {
		t.Fatalf("OnPut after first versioned put = %v, want [k]", pushed)
	}
	// Stale version ignored: no adoption, no OnPut.
	putVer(1, a, "v1")
	if got, ver := get(); got != "v5" || ver.Counter != 5 {
		t.Fatalf("after stale (1,A) v1: value %q version %+v, want v5 (5,A)", got, ver)
	}
	if len(pushed) != 1 {
		t.Fatalf("OnPut after stale put = %v, want still [k]", pushed)
	}
	// Newer version, same value: version advances, no OnPut.
	putVer(6, b, "v5")
	if got, ver := get(); got != "v5" || ver.Counter != 6 || ver.Origin != b {
		t.Fatalf("after (6,B) v5: value %q version %+v, want v5 (6,B)", got, ver)
	}
	if len(pushed) != 1 {
		t.Fatalf("OnPut after newer-same-value put = %v, want still [k] (no echo)", pushed)
	}
	// Newer version, new value: adopted, OnPut fires.
	putVer(7, b, "v6")
	if got, _ := get(); got != "v6" {
		t.Fatalf("after (7,B) v6: value %q, want v6", got)
	}
	if len(pushed) != 2 {
		t.Fatalf("OnPut after newer changed put = %v, want [k k]", pushed)
	}
	// Malformed version (short origin) is refused, store untouched.
	if _, err := svc.PutSecret(ctx, connect.NewRequest(&nexusv1.PutSecretRequest{
		Name:           "k",
		Secret:         []byte("bad"),
		VersionCounter: 8,
		VersionOrigin:  []byte{1, 2, 3},
	})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("PutSecret(short origin) code = %v, want InvalidArgument", connect.CodeOf(err))
	}
	if got, _ := get(); got != "v6" {
		t.Fatalf("after malformed put: value %q, want v6", got)
	}
	// Unversioned put: local path, fresh version (counter 8), fires.
	if _, err := svc.PutSecret(ctx, connect.NewRequest(&nexusv1.PutSecretRequest{
		Name: "k", Secret: []byte("v7"),
	})); err != nil {
		t.Fatalf("unversioned PutSecret: %v", err)
	}
	if got, ver := get(); got != "v7" || ver.Counter != 8 {
		t.Fatalf("after unversioned put: value %q version %+v, want v7 counter 8", got, ver)
	}
	if len(pushed) != 3 {
		t.Fatalf("OnPut at end = %v, want [k k k]", pushed)
	}
}
