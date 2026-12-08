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
//
// Check and Consume are split on purpose: the handler checks the code,
// signs the roster entry and sends the response, and consumes the code
// only after the response is on the wire — so a failed response write
// does not burn the code. Verify-then-send (one call that consumes)
// has exactly that failure mode and must not be used here.
type JoinCodeVerifier interface {
	// CheckCode validates a code without consuming it; a code that
	// passes is still usable.
	CheckCode(code string) error
	// ConsumeCode spends a code so it can never admit a second device.
	// It re-validates first, so a concurrent spend loses here.
	ConsumeCode(code string) error
}

// RosterVersioner is the optional Store extension reporting the roster
// version. identity.Store does not expose it; JoinHandler uses it when
// present and falls back to len(roster) otherwise.
//
// The signature matches identity.FileStore.RosterVersion
// (uint64, error): an earlier (uint64) form never matched the store, so
// the assertion always failed and every manager fell back to
// len(roster) — which is how two managers of one network reported
// different versions.
type RosterVersioner interface {
	RosterVersion() (uint64, error)
}

func rosterVersion(store identity.Store, roster []core.Device) uint64 {
	if v, ok := store.(RosterVersioner); ok {
		if n, err := v.RosterVersion(); err == nil {
			return n
		}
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
	return h.HandleAs(ctx, peer, stream)
}

// HandleAs is Handle with the peer identity supplied directly. The
// server's direct path calls Handle (identity from the QUIC connection);
// the relay termination endpoint calls HandleAs with the requester named
// in the relay establishment frame, because there the connection's peer
// is the relay, not the joiner.
//
// Code lifecycle: check the code, sign the entry, send the response, and
// only then consume the code — a response write that fails leaves the
// code usable, so the joiner can retry with the same code. (The reverse
// order — consume first — burns the code whenever the response is lost.)
// The check-then-consume split admits a narrow race: two joins presenting
// the same code at once can both pass Check; the second Consume then
// fails, but the device is already admitted. That race needs a
// check-and-consume under one lock to close, which cannot span the
// sign-and-send round-trip; single-use still holds for every sequential
// join, and a failed Consume after a sent response is logged, not
// treated as a failed join.
func (h *JoinHandler) HandleAs(ctx context.Context, peer core.PeerID, stream Stream) error {
	// Bound the opening reads: a peer that opens a stream and then goes
	// silent must not hold this handler goroutine forever.
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))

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
	// No further reads happen in this handler; lift the deadline before
	// the (potentially slow) signing and response write.
	clearReadDeadline(stream)
	if req.GetCode() == "" {
		return fail(errors.New("join: empty join code"))
	}
	if req.GetDeviceName() == "" {
		return fail(errors.New("join: empty device name"))
	}
	if err := h.Verifier.CheckCode(req.GetCode()); err != nil {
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
		// The response never reached the joiner: do NOT consume the
		// code, so the same code still admits a retry.
		return fmt.Errorf("join: write response: %w", err)
	}
	if err := h.Verifier.ConsumeCode(req.GetCode()); err != nil {
		// The join already succeeded and the response is sent; the
		// device is admitted. A failed consume (concurrent spend of
		// the same code, or a revoke racing the join) is an anomaly
		// to log, not a reason to report the join as failed.
		h.logf("join code consume failed after success peer=%x: %v", peer, err)
	}
	return nil
}

// JoinOptions carries the optional relay path for joining. Join itself
// takes none of it and always dials direct.
type JoinOptions struct {
	// Pool supplies relay candidates for automatic fallback, from the
	// joiner's local roster (NewPool over the local store). Nil means
	// no fallback: direct dial or nothing.
	Pool *PoolImpl
	// ManagerPeer is the manager's identity, needed to address a
	// relayed dial at it (the establishment frame names the target).
	// Zero means unknown, and relay fallback is unavailable: a
	// first-time joiner that has never seen the manager cannot name
	// it. Resolve it from the local roster when re-joining.
	ManagerPeer core.PeerID
	// ViaRelay, when set, forces the join through the relay at this
	// address (dialViaAddr: no roster entry for the relay needed) and
	// skips the direct attempt entirely, so a successful join proves
	// the relay path works. Requires ManagerPeer.
	ViaRelay *netip.AddrPort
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
//
// Join always dials direct. For the relay path use JoinWithOptions.
func Join(ctx context.Context, tr Transport, managerAddrs []netip.AddrPort, code, deviceName string, addrs []string, self core.PeerID) (*identity.RosterEntry, error) {
	return JoinWithOptions(ctx, tr, managerAddrs, code, deviceName, addrs, self, JoinOptions{})
}

// JoinWithOptions is Join with the optional relay path from opts:
//
//   - ViaRelay set: dial the manager through the relay at that address
//     (0x05 stream relay, DialVia — never DialRelay, whose source-address
//     behaviour is unverified) and skip the direct attempt.
//   - Otherwise: try the manager addresses direct; if every direct dial
//     fails and opts.Pool != nil and opts.ManagerPeer is known, fall back
//     to Pool.DialViaAny over the roster's relay candidates. The pool
//     excludes self and the target, so with only two nodes in the local
//     roster there are no candidates and the fallback cannot trigger —
//     it needs a third relay-capable node (e.g. racknerd) in the roster.
func JoinWithOptions(ctx context.Context, tr Transport, managerAddrs []netip.AddrPort, code, deviceName string, addrs []string, self core.PeerID, opts JoinOptions) (*identity.RosterEntry, error) {
	if len(managerAddrs) == 0 {
		return nil, errors.New("join: no manager address (use --via <addr> or NEXUS_MANAGER)")
	}
	if code == "" {
		return nil, errors.New("join: empty join code")
	}
	if deviceName == "" {
		return nil, errors.New("join: empty device name")
	}

	conn, err := dialManager(ctx, tr, managerAddrs, opts)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return joinOverConn(conn, code, deviceName, addrs, self)
}

// dialManager establishes the connection Join runs over: forced relay,
// direct, or direct with relay fallback, per opts.
func dialManager(ctx context.Context, tr Transport, managerAddrs []netip.AddrPort, opts JoinOptions) (Conn, error) {
	if opts.ViaRelay != nil {
		if opts.ManagerPeer == (core.PeerID{}) {
			return nil, errors.New("join: --via-relay needs the manager's identity (not in the local roster; re-join from a device that already holds the roster, or join direct first)")
		}
		conn, err := dialViaAddr(ctx, tr, *opts.ViaRelay, opts.ManagerPeer)
		if err != nil {
			return nil, fmt.Errorf("join: dial manager via relay %s: %w", opts.ViaRelay, err)
		}
		return conn, nil
	}

	conn, err := tr.Dial(ctx, core.PeerID{}, managerAddrs)
	if err == nil {
		return conn, nil
	}
	directErr := err
	if opts.Pool == nil || opts.ManagerPeer == (core.PeerID{}) {
		return nil, fmt.Errorf("join: dial manager: %w", directErr)
	}
	relayConn, _, err := opts.Pool.DialViaAny(ctx, opts.ManagerPeer)
	if err != nil {
		return nil, fmt.Errorf("join: dial manager: direct failed (%v) and relay fallback failed (%w)", directErr, err)
	}
	return relayConn, nil
}

// joinOverConn runs the join exchange over an established connection
// (direct or relayed): open the control stream, present the code, and
// return the manager's answer.
func joinOverConn(conn Conn, code, deviceName string, addrs []string, self core.PeerID) (*identity.RosterEntry, error) {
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

	// Bound the wait for the manager's answer: stream reads do not watch
	// ctx, so without a deadline a silent manager would hold this join
	// past the caller's timeout.
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	body, err := ReadStatusFrame(stream)
	clearReadDeadline(stream)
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
