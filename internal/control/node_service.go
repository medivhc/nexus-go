package control

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"time"

	"connectrpc.com/connect"
	"github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
)

// NodeService implements nexus.v1.NodeService (DESIGN M3): roster reads
// plus the membership mutations. I2 semantics, stated plainly:
//
//   - ListDevices / GetDevice read the local roster (and its version).
//     The roster is whatever the last join or roster-sync wrote; a
//     member that has not synced yet serves a stale roster, and
//     ListDevices reports the version so the caller can tell.
//   - Revoke / RotateRoot run on the managing device only: they need
//     the root private key, so a member gets FailedPrecondition, not a
//     silent local edit. The implementation is the store call the
//     `nexus revoke` CLI already uses — one code path, not two.
//   - InitNetwork runs the same steps as `nexus init` (InitAsManager,
//     sign the self entry, IssueJoinCode). It is only reachable when
//     the store holds no root at all; a running daemon always holds
//     one (the daemon refuses to start without it), so today this
//     method always answers AlreadyExists / FailedPrecondition. The
//     code is real and unit-tested, for a future daemon that can
//     start before joining — it is not a stub that pretends otherwise.
//   - Join is a RE-join against the manager recorded at join time
//     (manager.json): it reuses relay.JoinWithOptions, then
//     ApplyJoinResult + SetManager, exactly as `nexus join` does.
//     A first join has no recorded manager and no manager address in
//     the frozen JoinRequest, so it answers FailedPrecondition and
//     points at `nexus join <code> --via <addr>`. The daemon wires
//     the transport for this with WithJoiner; without it Join answers
//     Unimplemented rather than panicking on a nil transport.
//
// The service holds no network state of its own: every call re-reads
// the store, so a revoke or a roster-sync that lands mid-call is
// honoured by the next call.
type NodeService struct {
	store *identity.FileStore

	// join wiring (WithJoiner; nil transport = no re-join support).
	transport  relay.Transport
	pool       *relay.PoolImpl
	self       core.PeerID
	deviceName string
	addrs      []string
	// machineID (WithMachineID; R148) is recorded in the self roster
	// entry InitNetwork creates. Empty means unknown.
	machineID string
}

// NewNodeService returns a NodeService over store. The store is the
// daemon's FileStore; the service never creates state of its own.
func NewNodeService(store *identity.FileStore) *NodeService {
	return &NodeService{store: store}
}

// WithJoiner wires the (re-)join path: the daemon's adapted transport,
// its relay pool (for the direct-failed relay fallback), this device's
// identity and name, and the candidate addresses to advertise (the
// daemon's localAddrs). It returns n for chaining into RegisterNode.
func (n *NodeService) WithJoiner(tr relay.Transport, pool *relay.PoolImpl, self core.PeerID, deviceName string, addrs []string) *NodeService {
	n.transport = tr
	n.pool = pool
	n.self = self
	n.deviceName = deviceName
	n.addrs = addrs
	return n
}

// WithMachineID wires this machine's stable id (R148) for the self
// roster entry InitNetwork creates. The daemon passes the id it
// already resolved for the transport handshake; without it the entry
// carries an empty machine id until the daemon's RefreshOwnEntry
// fills it in on the next start.
func (n *NodeService) WithMachineID(id string) *NodeService {
	n.machineID = id
	return n
}

// ListDevices returns the local roster and its version (R03).
func (n *NodeService) ListDevices(ctx context.Context, req *connect.Request[nexusv1.ListDevicesRequest]) (*connect.Response[nexusv1.ListDevicesResponse], error) {
	devices, err := n.store.Roster()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("read roster: %w", err))
	}
	version, err := n.store.RosterVersion()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("read roster version: %w", err))
	}
	return connect.NewResponse(&nexusv1.ListDevicesResponse{
		Devices:       devicesToProto(devices),
		RosterVersion: version,
	}), nil
}

// GetDevice returns one roster entry by human-readable name.
func (n *NodeService) GetDevice(ctx context.Context, req *connect.Request[nexusv1.GetDeviceRequest]) (*connect.Response[nexusv1.GetDeviceResponse], error) {
	name := req.Msg.GetName()
	if name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("device name is empty"))
	}
	devices, err := n.store.Roster()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("read roster: %w", err))
	}
	for _, d := range devices {
		if string(d.Name) == name {
			return connect.NewResponse(&nexusv1.GetDeviceResponse{Device: deviceToProto(d)}), nil
		}
	}
	return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("no device named %q in the roster", name))
}

// InitNetwork creates the network on the first device (R01) and returns
// a join code for the next device. See the type doc for the reachability
// caveat: a running daemon always already holds a root key.
func (n *NodeService) InitNetwork(ctx context.Context, req *connect.Request[nexusv1.InitNetworkRequest]) (*connect.Response[nexusv1.InitNetworkResponse], error) {
	if _, err := n.store.Root(); err == nil {
		return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("this device already holds a root key; it is already the manager of a network"))
	} else if errors.Is(err, identity.ErrNotManagingDevice) {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("this device is already a member of a network; only a device with no network can create one"))
	} else if !errors.Is(err, identity.ErrNoRoot) {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("read root key: %w", err))
	}
	name := req.Msg.GetDeviceName()
	if name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("device_name is empty"))
	}
	// Same steps as cmd/nexus init (minus address advertisement: the
	// service does not know the daemon's listen address, so the self
	// entry carries no candidate addresses; the daemon fixes that up
	// when it starts, and `nexus invite` issues later codes).
	root, err := n.store.InitAsManager()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("create root key: %w", err))
	}
	self, _ := n.store.Self()
	selfDev := core.Device{
		PeerID:    self,
		Name:      core.NodeID(name),
		Caps:      core.CapabilitySet(relay.DefaultCaps()),
		Version:   relay.Version,
		MachineID: n.machineID,
		LastSeen:  time.Now(),
		Online:    true,
	}
	sig, err := identity.SignDevice(root, selfDev)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("sign own roster entry: %w", err))
	}
	if err := n.store.AddDevice(selfDev, sig); err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("admit self to roster: %w", err))
	}
	code, err := n.store.IssueJoinCode(10 * time.Minute)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("create join code: %w", err))
	}
	return connect.NewResponse(&nexusv1.InitNetworkResponse{
		Self:     deviceToProto(selfDev),
		JoinCode: code,
	}), nil
}

// Join re-joins the network recorded in manager.json with a fresh code
// (R02, R62). See the type doc: a first join is out of scope here.
func (n *NodeService) Join(ctx context.Context, req *connect.Request[nexusv1.JoinRequest]) (*connect.Response[nexusv1.JoinResponse], error) {
	code := req.Msg.GetCode()
	if code == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("join code is empty"))
	}
	if n.transport == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("re-join over the control plane is not wired in this daemon; use `nexus join <code> --via <addr>`"))
	}
	rec, err := n.store.Manager()
	if err != nil {
		if errors.Is(err, identity.ErrNoManager) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("no manager recorded for this network; join with `nexus join <code> --via <addr>`"))
		}
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("read manager record: %w", err))
	}
	managerAddrs := managerAddrs(n.store, rec)
	if len(managerAddrs) == 0 {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("the recorded manager has no address; join with `nexus join <code> --via <addr>`"))
	}
	name := req.Msg.GetDeviceName()
	if name == "" {
		name = n.deviceName
	}
	if name == "" {
		name, _ = os.Hostname()
	}
	if name == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("device_name is empty and this device has no name to fall back to"))
	}
	addrs := req.Msg.GetAddrs()
	if len(addrs) == 0 {
		addrs = n.addrs
	}
	joinCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	entry, err := relay.JoinWithOptions(joinCtx, n.transport, managerAddrs, code, name, addrs, n.self, relay.JoinOptions{
		Pool:        n.pool,
		ManagerPeer: rec.Peer,
		ExpectPeer:  rec.Peer,
	})
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("join: %w", err))
	}
	// Same persistence as `nexus join`: the roster entry, then the
	// manager record for the roster syncer. A SetManager failure only
	// disables syncing until a re-join, so it warns instead of
	// failing the join — there is no logger here, and the syncer
	// reports the missing record on its next run.
	if err := n.store.ApplyJoinResult(*entry); err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("save roster: %w", err))
	}
	mgrPeer := entry.Manager
	if mgrPeer == (core.PeerID{}) {
		mgrPeer = rec.Peer
	}
	_ = n.store.SetManager(mgrPeer, managerAddrsFor(n.store, mgrPeer, managerAddrs))
	return connect.NewResponse(&nexusv1.JoinResponse{
		Self:          deviceToProto(entry.Self),
		RootPublicKey: append([]byte(nil), entry.Root...),
		Roster:        devicesToProto(entry.Roster),
		RosterVersion: entry.Version,
	}), nil
}

// Revoke removes a device from the roster (R18). Manager only: the
// store call is the same one `nexus revoke` uses, and the daemon's
// RosterWatcher picks up the version bump within 10s and notifies the
// other members (roster-sync push), so no extra propagation wiring is
// needed here.
func (n *NodeService) Revoke(ctx context.Context, req *connect.Request[nexusv1.RevokeRequest]) (*connect.Response[nexusv1.RevokeResponse], error) {
	peerID := req.Msg.GetPeerId()
	if len(peerID) != 32 {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("peer_id is %d bytes, want 32", len(peerID)))
	}
	var peer core.PeerID
	copy(peer[:], peerID)
	if _, err := n.store.Root(); err != nil {
		if errors.Is(err, identity.ErrNotManagingDevice) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("only the managing device can revoke; this device does not hold the root key"))
		}
		if errors.Is(err, identity.ErrNoRoot) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("this device is in no network"))
		}
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("read root key: %w", err))
	}
	if err := n.store.Revoke(peer); err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("revoke: %w", err))
	}
	version, err := n.store.RosterVersion()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("read roster version: %w", err))
	}
	return connect.NewResponse(&nexusv1.RevokeResponse{RosterVersion: version}), nil
}

// RotateRoot rotates the root key (R75). Manager only; the store
// invalidates the old recovery shares (R144), so the caller must
// re-split and re-copy the recovery code before considering the
// rotation complete — see identity.FileStore.RotateRoot.
func (n *NodeService) RotateRoot(ctx context.Context, req *connect.Request[nexusv1.RotateRootRequest]) (*connect.Response[nexusv1.RotateRootResponse], error) {
	res, err := n.store.RotateRoot()
	if err != nil {
		if errors.Is(err, identity.ErrNotManagingDevice) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("only the managing device can rotate the root key; this device does not hold it"))
		}
		if errors.Is(err, identity.ErrNoRoot) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("this device is in no network"))
		}
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("rotate root: %w", err))
	}
	version, err := n.store.RosterVersion()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("read roster version: %w", err))
	}
	return connect.NewResponse(&nexusv1.RotateRootResponse{
		NewRootPublicKey: append([]byte(nil), res.NewRoot.Public...),
		RosterVersion:    version,
	}), nil
}

// Invite issues a fresh join code for the next device (R02, R62; I3
// P5). Manager only: the same store call `nexus invite` uses
// (IssueJoinCode, single-use, 10 minutes). The response carries the
// manager peer id and root fingerprint so the joiner can verify with
// --expect-peer, plus the manager's advertised addresses for
// `nexus join <code> --via <addr>`.
func (n *NodeService) Invite(ctx context.Context, req *connect.Request[nexusv1.InviteRequest]) (*connect.Response[nexusv1.InviteResponse], error) {
	code, err := n.store.IssueJoinCode(10 * time.Minute)
	if err != nil {
		if errors.Is(err, identity.ErrNotManagingDevice) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("only the managing device can issue join codes; this device does not hold the root key"))
		}
		if errors.Is(err, identity.ErrNoRoot) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("this device is in no network"))
		}
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("issue join code: %w", err))
	}
	root, err := n.store.Root()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("read root key: %w", err))
	}
	self, _ := n.store.Self()
	// Manager addresses: the roster self entry's addresses when known
	// (the daemon's advertised addresses, passed via WithJoiner, as
	// fallback).
	addrs := append([]string(nil), n.addrs...)
	devices, _ := n.store.Roster()
	for _, d := range devices {
		if d.PeerID == self && len(d.Addrs) > 0 {
			addrs = addrs[:0]
			for _, a := range d.Addrs {
				addrs = append(addrs, a.String())
			}
			break
		}
	}
	resp := &nexusv1.InviteResponse{
		Code:            code,
		ManagerPeerId:   append([]byte(nil), self[:]...),
		RootFingerprint: append([]byte(nil), root.Public...),
		ManagerAddrs:    addrs,
	}
	// Manager-recommended relay (I4, legacy 7): the same first
	// relay-capable roster member `nexus invite` puts in the bundle.
	// Empty when there is none — the joiner stays direct-only. The
	// addresses are scored best-first against this manager's own
	// (obs 2): the roster order may lead with a LAN address the
	// joiner cannot reach, so the RPC returns the mesh address
	// first and drops unusable ones instead of dumping Addrs raw.
	if relayDev, ok := relay.SelectRelay(devices, self); ok {
		resp.RelayPeerId = append([]byte(nil), relayDev.PeerID[:]...)
		var selfAddrs []netip.AddrPort
		for _, s := range addrs {
			if ap, err := netip.ParseAddrPort(s); err == nil {
				selfAddrs = append(selfAddrs, ap)
			}
		}
		for _, a := range relay.SortAddrsForJoiner(relayDev.Addrs, selfAddrs) {
			resp.RelayAddrs = append(resp.RelayAddrs, a.String())
		}
	}
	return connect.NewResponse(resp), nil
}

// managerAddrs prefers the manager's current addresses from the local
// roster and falls back to the recorded (possibly stale) ones — the
// same preference the roster syncer uses.
func managerAddrs(store *identity.FileStore, rec identity.ManagerRecord) []netip.AddrPort {
	if roster, err := store.Roster(); err == nil {
		for _, d := range roster {
			if d.PeerID == rec.Peer && len(d.Addrs) > 0 {
				return append([]netip.AddrPort(nil), d.Addrs...)
			}
		}
	}
	return append([]netip.AddrPort(nil), rec.Addrs...)
}

// managerAddrsFor mirrors cmd/nexus join's address choice for the
// SetManager record: the manager's roster addresses when known, else
// the addresses the join just used.
func managerAddrsFor(store *identity.FileStore, peer core.PeerID, fallback []netip.AddrPort) []netip.AddrPort {
	if roster, err := store.Roster(); err == nil {
		for _, d := range roster {
			if d.PeerID == peer && len(d.Addrs) > 0 {
				return append([]netip.AddrPort(nil), d.Addrs...)
			}
		}
	}
	return append([]netip.AddrPort(nil), fallback...)
}

// deviceToProto converts a roster device to its wire form. relay has an
// unexported twin (deviceToProto) that this package cannot reuse; the
// mapping is kept identical (peer_id bytes, name, addrs as strings,
// caps, version, last-seen unix, online).
func deviceToProto(d core.Device) *nexusv1.Device {
	addrs := make([]string, len(d.Addrs))
	for i, a := range d.Addrs {
		addrs[i] = a.String()
	}
	return &nexusv1.Device{
		PeerId:       append([]byte(nil), d.PeerID[:]...),
		Name:         string(d.Name),
		Addrs:        addrs,
		Caps:         d.Caps,
		Version:      d.Version,
		LastSeenUnix: d.LastSeen.Unix(),
		Online:       d.Online,
		MachineId:    d.MachineID,
	}
}

// devicesToProto converts a roster to wire form, preserving order.
func devicesToProto(ds []core.Device) []*nexusv1.Device {
	out := make([]*nexusv1.Device, len(ds))
	for i, d := range ds {
		out[i] = deviceToProto(d)
	}
	return out
}

var _ nexusv1connect.NodeServiceHandler = (*NodeService)(nil)
