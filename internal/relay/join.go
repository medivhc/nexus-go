package relay

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/transport"
	"google.golang.org/protobuf/proto"
)

// JoinCodeVerifier checks a presented join code. The manager remembers the
// codes it issued (see doc.go): verification is code present, unexpired,
// unrevoked. When M2 lands the root-bound code format, the check gains the
// signature verification behind this same interface.
type JoinCodeVerifier interface {
	VerifyCode(code string) error
}

// RosterVersioner is the optional Store extension reporting the roster
// version. identity.Store does not expose it; JoinHandler uses it when
// present and falls back to len(roster) otherwise.
type RosterVersioner interface {
	RosterVersion() uint64
}

func rosterVersion(store identity.Store, roster []core.Device) uint64 {
	if v, ok := store.(RosterVersioner); ok {
		return v.RosterVersion()
	}
	return uint64(len(roster))
}

// JoinHandler serves the manager side of the join protocol on one 0x01
// control stream (DESIGN M6, R02/R62/R126/R129).
//
// Stream layout (after the kind byte, already consumed by the dispatcher):
//
//	client -> Handshake (wire.Handshake: caps + version)
//	client -> JoinRequest (node.proto: code, device_name, addrs)
//	manager -> status frame: ok + JoinResponse, or error + reason text
//
// The joining device's PeerID comes from the authenticated QUIC connection
// (Conn.PeerID, i.e. the TLS certificate), never from the request: a
// joiner cannot claim someone else's identity. The manager signs the new
// roster entry with the root key and admits it via Store.AddDevice, which
// re-verifies the root signature; a bad signature refuses the join.
type JoinHandler struct {
	Store    identity.Store
	Verifier JoinCodeVerifier
	// Logger, if non-nil, receives one line per refused join.
	Logger interface {
		Printf(format string, args ...any)
	}
}

func (h *JoinHandler) logf(format string, args ...any) {
	if h.Logger != nil {
		h.Logger.Printf(format, args...)
	}
}

// Handle runs one join exchange on stream. It returns nil on success
// (response sent) or an error describing the refusal; in both cases the
// peer gets a status frame with the outcome, except when the stream itself
// is unreadable.
func (h *JoinHandler) Handle(ctx context.Context, conn Conn, stream Stream) error {
	peer, err := conn.PeerID()
	if err != nil {
		return fmt.Errorf("join: unauthenticated peer: %w", err)
	}

	fail := func(err error) error {
		_ = WriteStatusFrame(stream, false, []byte(err.Error()))
		h.logf("join refused peer=%x: %v", peer, err)
		return err
	}

	var hs nexusv1.Handshake
	if err := ReadFrame(stream, &hs); err != nil {
		return fmt.Errorf("join: read handshake: %w", err)
	}
	if hs.GetVersion() == "" {
		return fail(errors.New("join: handshake carries no version"))
	}

	var req nexusv1.JoinRequest
	if err := ReadFrame(stream, &req); err != nil {
		return fmt.Errorf("join: read join request: %w", err)
	}
	if req.GetCode() == "" {
		return fail(errors.New("join: empty join code"))
	}
	if req.GetDeviceName() == "" {
		return fail(errors.New("join: empty device name"))
	}
	if err := h.Verifier.VerifyCode(req.GetCode()); err != nil {
		return fail(fmt.Errorf("join: code rejected: %w", err))
	}

	addrs := make([]netip.AddrPort, 0, len(req.GetAddrs()))
	for _, s := range req.GetAddrs() {
		a, err := netip.ParseAddrPort(s)
		if err != nil {
			return fail(fmt.Errorf("join: bad address %q: %w", s, err))
		}
		addrs = append(addrs, a)
	}

	dev := core.Device{
		PeerID:   peer,
		Name:     core.NodeID(req.GetDeviceName()),
		Addrs:    addrs,
		Caps:     hs.GetCaps(),
		Version:  hs.GetVersion(),
		LastSeen: time.Now(),
		Online:   true,
	}

	root, err := h.Store.Root()
	if err != nil {
		return fail(fmt.Errorf("join: this device holds no root key: %w", err))
	}
	sig, err := SignRosterEntry(root, dev)
	if err != nil {
		return fail(fmt.Errorf("join: sign roster entry: %w", err))
	}
	if err := h.Store.AddDevice(dev, sig); err != nil {
		return fail(fmt.Errorf("join: roster entry rejected: %w", err))
	}

	roster, err := h.Store.Roster()
	if err != nil {
		return fail(fmt.Errorf("join: read roster: %w", err))
	}
	resp := &nexusv1.JoinResponse{
		Self:          deviceToProto(dev),
		RootPublicKey: []byte(root.Public),
		Roster:        devicesToProto(roster),
		RosterVersion: rosterVersion(h.Store, roster),
	}
	b, err := proto.Marshal(resp)
	if err != nil {
		return fmt.Errorf("join: marshal response: %w", err)
	}
	if err := WriteStatusFrame(stream, true, b); err != nil {
		return fmt.Errorf("join: write response: %w", err)
	}
	return nil
}

// Join runs the joining side of the protocol (R02/R62): dial the manager,
// announce capabilities, present the code, and return what the manager
// records: self as rostered, the root public key, the roster, its version.
//
// The manager address is passed in (I1 simplification: --via <addr> or
// NEXUS_MANAGER; automatic discovery is a later iteration). The manager's
// PeerID is unknown before joining, so Dial is called with a zero PeerID;
// the manager's identity is learned from its certificate and returned in
// the roster entry's Self/Roster, not trusted from the request.
//
// The returned RosterEntry is verified structurally (self matches our
// identity, root key is 32 bytes, every roster peer_id is 32 bytes).
// Roster-entry root signatures are checked on the manager side by
// Store.AddDevice and on the joining side when the entry is persisted
// through a verifying store; the JoinResponse proto carries no per-entry
// signature field.
func Join(ctx context.Context, tr Transport, managerAddrs []netip.AddrPort, code, deviceName string, addrs []string, self core.PeerID) (*identity.RosterEntry, error) {
	if len(managerAddrs) == 0 {
		return nil, errors.New("join: no manager address (use --via <addr> or NEXUS_MANAGER)")
	}
	if code == "" {
		return nil, errors.New("join: empty join code")
	}
	if deviceName == "" {
		return nil, errors.New("join: empty device name")
	}

	conn, err := tr.Dial(ctx, core.PeerID{}, managerAddrs)
	if err != nil {
		return nil, fmt.Errorf("join: dial manager: %w", err)
	}
	defer conn.Close()

	stream, err := conn.OpenStream(transport.StreamControl)
	if err != nil {
		return nil, fmt.Errorf("join: open control stream: %w", err)
	}
	defer stream.Close()

	if err := WriteKind(stream, byte(transport.StreamControl)); err != nil {
		return nil, fmt.Errorf("join: write stream kind: %w", err)
	}
	// The capability exchange M1 owns at the QUIC layer is mirrored here
	// at the stream layer (wire.Handshake): the manager records the
	// joiner's caps in the roster entry.
	if err := WriteFrame(stream, &nexusv1.Handshake{
		Caps:       DefaultCaps(),
		Version:    Version,
		DeviceName: deviceName,
	}); err != nil {
		return nil, fmt.Errorf("join: write handshake: %w", err)
	}
	if err := WriteFrame(stream, &nexusv1.JoinRequest{
		Code:       code,
		DeviceName: deviceName,
		Addrs:      addrs,
	}); err != nil {
		return nil, fmt.Errorf("join: write join request: %w", err)
	}

	body, err := ReadStatusFrame(stream)
	if err != nil {
		return nil, fmt.Errorf("join: manager refused: %w", err)
	}
	var resp nexusv1.JoinResponse
	if err := proto.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("join: bad join response: %w", err)
	}
	return toRosterEntry(&resp, self)
}

func toRosterEntry(resp *nexusv1.JoinResponse, self core.PeerID) (*identity.RosterEntry, error) {
	if resp.GetSelf() == nil {
		return nil, errors.New("join: response has no self device")
	}
	selfDev, err := deviceFromProto(resp.GetSelf())
	if err != nil {
		return nil, fmt.Errorf("join: bad self device: %w", err)
	}
	if selfDev.PeerID != self {
		return nil, errors.New("join: manager rostered a different identity than ours")
	}
	if len(resp.GetRootPublicKey()) != 32 {
		return nil, errors.New("join: root public key is not 32 bytes")
	}
	roster := make([]core.Device, 0, len(resp.GetRoster()))
	for i, pd := range resp.GetRoster() {
		d, err := deviceFromProto(pd)
		if err != nil {
			return nil, fmt.Errorf("join: bad roster entry %d: %w", i, err)
		}
		roster = append(roster, d)
	}
	return &identity.RosterEntry{
		Self:    selfDev,
		Root:    append([]byte(nil), resp.GetRootPublicKey()...),
		Roster:  roster,
		Version: resp.GetRosterVersion(),
	}, nil
}

// deviceToProto converts a roster device to its wire form.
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
	}
}

func devicesToProto(ds []core.Device) []*nexusv1.Device {
	out := make([]*nexusv1.Device, len(ds))
	for i, d := range ds {
		out[i] = deviceToProto(d)
	}
	return out
}

// deviceFromProto converts a wire device to a roster device, validating
// the peer_id length (a malformed roster is rejected, not trusted).
func deviceFromProto(pd *nexusv1.Device) (core.Device, error) {
	if pd == nil {
		return core.Device{}, errors.New("nil device")
	}
	if len(pd.GetPeerId()) != 32 {
		return core.Device{}, fmt.Errorf("peer_id is %d bytes, want 32", len(pd.GetPeerId()))
	}
	var id core.PeerID
	copy(id[:], pd.GetPeerId())
	addrs := make([]netip.AddrPort, 0, len(pd.GetAddrs()))
	for _, s := range pd.GetAddrs() {
		a, err := netip.ParseAddrPort(s)
		if err != nil {
			return core.Device{}, fmt.Errorf("bad address %q: %w", s, err)
		}
		addrs = append(addrs, a)
	}
	return core.Device{
		PeerID:   id,
		Name:     core.NodeID(pd.GetName()),
		Addrs:    addrs,
		Caps:     pd.GetCaps(),
		Version:  pd.GetVersion(),
		LastSeen: time.Unix(pd.GetLastSeenUnix(), 0),
		Online:   pd.GetOnline(),
	}, nil
}
