package control

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
)

// TestNodeServiceListAndGet covers the read path: roster + version,
// lookup by name, and the two failure modes.
func TestNodeServiceListAndGet(t *testing.T) {
	dir := t.TempDir()
	store, self := newManagerStore(t, dir, "mgrnode")
	svc := NewNodeService(store)
	ctx := context.Background()

	resp, err := svc.ListDevices(ctx, connect.NewRequest(&nexusv1.ListDevicesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Msg.GetRosterVersion() == 0 {
		t.Fatal("roster_version is 0, want > 0")
	}
	if len(resp.Msg.GetDevices()) != 1 {
		t.Fatalf("got %d devices, want 1", len(resp.Msg.GetDevices()))
	}
	d := resp.Msg.GetDevices()[0]
	if d.GetName() != "mgrnode" || string(d.GetPeerId()) != string(self[:]) {
		t.Fatalf("device = %+v, want mgrnode/%x", d, self)
	}

	got, err := svc.GetDevice(ctx, connect.NewRequest(&nexusv1.GetDeviceRequest{Name: "mgrnode"}))
	if err != nil {
		t.Fatal(err)
	}
	if got.Msg.GetDevice().GetName() != "mgrnode" {
		t.Fatalf("GetDevice = %q, want mgrnode", got.Msg.GetDevice().GetName())
	}
	_, err = svc.GetDevice(ctx, connect.NewRequest(&nexusv1.GetDeviceRequest{Name: "nope"}))
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("GetDevice unknown err = %v, want CodeNotFound", err)
	}
	_, err = svc.GetDevice(ctx, connect.NewRequest(&nexusv1.GetDeviceRequest{Name: ""}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("GetDevice empty err = %v, want CodeInvalidArgument", err)
	}
}

// TestNodeServiceRevokeAndRotateRoot covers the manager-only mutations:
// a second device is admitted, revoked (version bumps, roster drops
// it, IsRevoked flips), and the root rotates (new key, version bumps).
// A member device is refused both, with FailedPrecondition — not a
// silent local edit.
func TestNodeServiceRevokeAndRotateRoot(t *testing.T) {
	dir := t.TempDir()
	store, _ := newManagerStore(t, dir, "mgrnode")
	root, err := store.Root()
	if err != nil {
		t.Fatal(err)
	}
	// Admit a second device the way the manager does (signed entry).
	_, otherPriv, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var otherPeer core.PeerID
	copy(otherPeer[:], otherPriv.Public().(ed25519.PublicKey))
	other := core.Device{PeerID: otherPeer, Name: "other", Caps: core.CapabilitySet(relay.DefaultCaps()), Version: relay.Version}
	sig, err := identity.SignDevice(root, other)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddDevice(other, sig); err != nil {
		t.Fatal(err)
	}

	svc := NewNodeService(store)
	ctx := context.Background()
	vBefore, err := store.RosterVersion()
	if err != nil {
		t.Fatal(err)
	}
	rev, err := svc.Revoke(ctx, connect.NewRequest(&nexusv1.RevokeRequest{PeerId: append([]byte(nil), otherPeer[:]...)}))
	if err != nil {
		t.Fatal(err)
	}
	if rev.Msg.GetRosterVersion() != vBefore+1 {
		t.Fatalf("revoke version = %d, want %d", rev.Msg.GetRosterVersion(), vBefore+1)
	}
	if !store.IsRevoked(otherPeer) {
		t.Fatal("IsRevoked is false after revoke")
	}
	devices, err := store.Roster()
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devices {
		if d.PeerID == otherPeer {
			t.Fatal("revoked device still in roster")
		}
	}
	_, err = svc.Revoke(ctx, connect.NewRequest(&nexusv1.RevokeRequest{PeerId: []byte{1, 2, 3}}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("Revoke short peer_id err = %v, want CodeInvalidArgument", err)
	}

	oldPub, err := store.RootPublic()
	if err != nil {
		t.Fatal(err)
	}
	rot, err := svc.RotateRoot(ctx, connect.NewRequest(&nexusv1.RotateRootRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if string(rot.Msg.GetNewRootPublicKey()) == string(oldPub) {
		t.Fatal("RotateRoot returned the old root key")
	}
	if rot.Msg.GetRosterVersion() != vBefore+2 {
		t.Fatalf("rotate version = %d, want %d", rot.Msg.GetRosterVersion(), vBefore+2)
	}

	// A member (no root private key) is refused both mutations.
	memberDir := t.TempDir()
	member, _ := newMemberStore(t, memberDir, store)
	memberSvc := NewNodeService(member)
	_, err = memberSvc.Revoke(ctx, connect.NewRequest(&nexusv1.RevokeRequest{PeerId: append([]byte(nil), otherPeer[:]...)}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("member Revoke err = %v, want CodeFailedPrecondition", err)
	}
	_, err = memberSvc.RotateRoot(ctx, connect.NewRequest(&nexusv1.RotateRootRequest{}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("member RotateRoot err = %v, want CodeFailedPrecondition", err)
	}
}

// TestNodeServiceInvite covers P5: the manager issues a fresh code
// (single-use shape, manager peer id + root fingerprint attached),
// and a member device is refused with FailedPrecondition.
func TestNodeServiceInvite(t *testing.T) {
	dir := t.TempDir()
	store, self := newManagerStore(t, dir, "mgrnode")
	svc := NewNodeService(store)
	ctx := context.Background()

	inv, err := svc.Invite(ctx, connect.NewRequest(&nexusv1.InviteRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	code := inv.Msg.GetCode()
	if len(code) != 13 || code[6] != '-' {
		t.Fatalf("invite code = %q, want 6+6 shape", code)
	}
	if string(inv.Msg.GetManagerPeerId()) != string(self[:]) {
		t.Fatal("invite manager_peer_id is not the self peer id")
	}
	root, err := store.Root()
	if err != nil {
		t.Fatal(err)
	}
	if string(inv.Msg.GetRootFingerprint()) != string(root.Public) {
		t.Fatal("invite root_fingerprint is not the root public key")
	}
	// With only the manager in the roster there is no relay to
	// recommend: the relay fields stay empty and the joiner stays
	// direct-only.
	if len(inv.Msg.GetRelayPeerId()) != 0 || len(inv.Msg.GetRelayAddrs()) != 0 {
		t.Fatalf("invite relay = %x %v, want empty with no relay member", inv.Msg.GetRelayPeerId(), inv.Msg.GetRelayAddrs())
	}
	// Admit a relay-capable member with an address: the next invite
	// recommends it (same choice `nexus invite` puts in the bundle).
	_, otherPriv, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var otherPeer core.PeerID
	copy(otherPeer[:], otherPriv.Public().(ed25519.PublicKey))
	other := core.Device{
		PeerID: otherPeer, Name: "relaynode",
		Addrs: []netip.AddrPort{netip.MustParseAddrPort("10.144.144.5:4433")},
		Caps:  core.CapabilitySet(relay.DefaultCaps()), Version: relay.Version,
	}
	sig, err := identity.SignDevice(root, other)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddDevice(other, sig); err != nil {
		t.Fatal(err)
	}
	invRelay, err := svc.Invite(ctx, connect.NewRequest(&nexusv1.InviteRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if string(invRelay.Msg.GetRelayPeerId()) != string(otherPeer[:]) {
		t.Fatalf("invite relay_peer_id = %x, want %x", invRelay.Msg.GetRelayPeerId(), otherPeer)
	}
	if got := invRelay.Msg.GetRelayAddrs(); len(got) != 1 || got[0] != "10.144.144.5:4433" {
		t.Fatalf("invite relay_addrs = %v, want [10.144.144.5:4433]", got)
	}
	// A second invite is a different code (single-use codes are fresh).
	inv2, err := svc.Invite(ctx, connect.NewRequest(&nexusv1.InviteRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if inv2.Msg.GetCode() == code {
		t.Fatal("second invite returned the same code")
	}

	// A member (no root private key) cannot issue codes.
	memberDir := t.TempDir()
	member, _ := newMemberStore(t, memberDir, store)
	memberSvc := NewNodeService(member)
	_, err = memberSvc.Invite(ctx, connect.NewRequest(&nexusv1.InviteRequest{}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("member Invite err = %v, want CodeFailedPrecondition", err)
	}
}

// TestNodeServiceInitNetwork covers the three branches: a fresh store
// really initialises (join code out), a manager refuses as
// AlreadyExists, and a member refuses as FailedPrecondition.
func TestNodeServiceInitNetwork(t *testing.T) {
	ctx := context.Background()

	freshDir := t.TempDir()
	fresh, err := identity.Open(freshDir)
	if err != nil {
		t.Fatal(err)
	}
	freshSvc := NewNodeService(fresh)
	resp, err := freshSvc.InitNetwork(ctx, connect.NewRequest(&nexusv1.InitNetworkRequest{DeviceName: "first"}))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Msg.GetJoinCode() == "" {
		t.Fatal("InitNetwork returned an empty join code")
	}
	if resp.Msg.GetSelf().GetName() != "first" {
		t.Fatalf("self name = %q, want first", resp.Msg.GetSelf().GetName())
	}
	_, err = freshSvc.InitNetwork(ctx, connect.NewRequest(&nexusv1.InitNetworkRequest{DeviceName: "second"}))
	if connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("second InitNetwork err = %v, want CodeAlreadyExists", err)
	}
	// Empty name on a store with no root yet: InvalidArgument, not a
	// silent "self" device.
	emptyDir := t.TempDir()
	emptyStore, err := identity.Open(emptyDir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewNodeService(emptyStore).InitNetwork(ctx, connect.NewRequest(&nexusv1.InitNetworkRequest{DeviceName: ""}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("empty-name InitNetwork err = %v, want CodeInvalidArgument", err)
	}

	mgrDir := t.TempDir()
	mgr, _ := newManagerStore(t, mgrDir, "mgrnode")
	_, err = NewNodeService(mgr).InitNetwork(ctx, connect.NewRequest(&nexusv1.InitNetworkRequest{DeviceName: "x"}))
	if connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("manager InitNetwork err = %v, want CodeAlreadyExists", err)
	}

	memberDir := t.TempDir()
	member, _ := newMemberStore(t, memberDir, mgr)
	_, err = NewNodeService(member).InitNetwork(ctx, connect.NewRequest(&nexusv1.InitNetworkRequest{DeviceName: "x"}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("member InitNetwork err = %v, want CodeFailedPrecondition", err)
	}
}

// TestNodeServiceJoinWithoutWiring: with no transport wired Join
// answers Unimplemented (never a nil-pointer panic); with a transport
// wired but no manager recorded it answers FailedPrecondition and
// points at `nexus join --via`.
func TestNodeServiceJoinWithoutWiring(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, self := newManagerStore(t, dir, "mgrnode")

	svc := NewNodeService(store)
	_, err := svc.Join(ctx, connect.NewRequest(&nexusv1.JoinRequest{Code: "ABCDEF-GHIJKL", DeviceName: "rejoin"}))
	if connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("unwired Join err = %v, want CodeUnimplemented", err)
	}
	_, err = svc.Join(ctx, connect.NewRequest(&nexusv1.JoinRequest{Code: "", DeviceName: "rejoin"}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("empty-code Join err = %v, want CodeInvalidArgument", err)
	}

	// Transport wired (a stub that can never dial), still no manager
	// record: the failure names the missing record, not the dial.
	wired := NewNodeService(store).WithJoiner(stubTransport{}, nil, self, "mgrnode", nil)
	_, err = wired.Join(ctx, connect.NewRequest(&nexusv1.JoinRequest{Code: "ABCDEF-GHIJKL", DeviceName: "rejoin"}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("no-manager Join err = %v, want CodeFailedPrecondition", err)
	}
	if !strings.Contains(err.Error(), "nexus join") {
		t.Fatalf("no-manager Join err = %v, want it to point at `nexus join --via`", err)
	}

	// Manager recorded, dial fails: Unavailable, not a panic.
	mgrPeer, _ := store.Self()
	if err := store.SetManager(mgrPeer, nil); err != nil {
		t.Fatal(err)
	}
	_, err = wired.Join(ctx, connect.NewRequest(&nexusv1.JoinRequest{Code: "ABCDEF-GHIJKL", DeviceName: "rejoin"}))
	if connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("dial-failed Join err = %v, want CodeUnavailable", err)
	}
}

// stubTransport is a relay.Transport that can never dial: Join's
// manager checks run before any dial, so the stub only needs to exist.
type stubTransport struct{}

func (stubTransport) Dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (relay.Conn, error) {
	return nil, errors.New("stub: no dial")
}

func (stubTransport) Listen(addr netip.AddrPort) error { return nil }
func (stubTransport) Accept(ctx context.Context) (relay.Conn, error) {
	return nil, errors.New("stub: no accept")
}
func (stubTransport) Close() error { return nil }
