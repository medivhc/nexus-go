// NAT type probing and hole-punch coordination (I4, legacy 16; R130).
//
// NAT classification is done by comparing what a peer observes against
// what we sent from: dial the same peer from two different local UDP
// sockets and compare the observed external ports. The peer reports
// the address it saw via control op 0x04 (see handleNATProbe in
// server.go): the server answers with the remote address of the
// connection, taken from the transport, never from what the client
// claims.
//
//   - observed == local (addr and port) on both probes: no NAT (Open).
//   - observed differs, but the external port is the same on both
//     probes: address/port mapping is endpoint-independent (Cone —
//     full-cone vs restricted-cone needs a probe from a third party
//     and is out of scope for V1; both behave the same for hole
//     punching through a rendezvous).
//   - observed external port differs between probes: endpoint-dependent
//     mapping (Symmetric) — hole punching needs port prediction and
//     usually fails; the rendezvous still hands out candidates and the
//     caller falls back to a relay.
//   - only one probe available: NAT is detected but the subtype is
//     Unknown.
//
// Rendezvous (hole-punch coordination): the manager holds a registry of
// each member's observed candidate addresses (control op 0x05). A peer
// that wants to punch to another asks the manager for that peer's
// candidates and tries them directly; the manager never dials anyone
// itself. Registry entries expire (5 minutes); a stale entry is
// reported as absent, never as an address.
package relay

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/transport"
)

// NATType is the result of NAT probing (R130).
type NATType string

const (
	// NATOpen: no address translation observed.
	NATOpen NATType = "open"
	// NATCone: endpoint-independent mapping (full or restricted cone).
	NATCone NATType = "cone"
	// NATSymmetric: endpoint-dependent mapping.
	NATSymmetric NATType = "symmetric"
	// NATUnknown: a NAT was detected but only one probe ran, so the
	// subtype cannot be told apart.
	NATUnknown NATType = "unknown"
)

// NATProbeResult is one NAT probe run.
type NATProbeResult struct {
	Type NATType
	// Observed is the address the peer saw for the first probe.
	Observed netip.AddrPort
	// Observed2 is the address the peer saw for the second probe
	// (zero when only one probe ran).
	Observed2 netip.AddrPort
	// Local is our local socket address for the first probe.
	Local netip.AddrPort
}

// remoteAddrConn is the optional Conn extension a NAT probe reads the
// transport-level addresses from. transport's connAdapter implements
// it; fakes may not, in which case probing reports "unavailable"
// instead of inventing addresses.
type remoteAddrConn interface {
	RemoteAddr() net.Addr
	LocalAddr() net.Addr
}

// ProbeNATAddr dials peer once via dial and asks it (op 0x04) what
// address it saw. It returns the observed and local addresses; the
// caller runs it twice (two transports = two local sockets) and
// classifies with ClassifyNAT.
func ProbeNATAddr(ctx context.Context, dial func(context.Context, core.PeerID, []netip.AddrPort) (Conn, error), peer core.PeerID, addrs []netip.AddrPort) (observed, local netip.AddrPort, err error) {
	conn, err := dial(ctx, peer, addrs)
	if err != nil {
		return observed, local, fmt.Errorf("relay: nat probe dial: %w", err)
	}
	defer conn.Close()
	if ra, ok := conn.(remoteAddrConn); ok && ra.LocalAddr() != nil {
		if ap, perr := netip.ParseAddrPort(ra.LocalAddr().String()); perr == nil {
			local = ap
		}
	}
	st, err := conn.OpenStream(transport.StreamControl)
	if err != nil {
		return observed, local, fmt.Errorf("relay: nat probe open stream: %w", err)
	}
	defer st.Close()
	if err := WriteKind(st, byte(transport.StreamControl)); err != nil {
		return observed, local, fmt.Errorf("relay: nat probe write kind: %w", err)
	}
	if err := writeControlOp(st, controlOpNATProbe); err != nil {
		return observed, local, fmt.Errorf("relay: nat probe write op: %w", err)
	}
	setReadDeadline(st, time.Now().Add(joinReadTimeout))
	body, err := ReadStatusFrame(st)
	clearReadDeadline(st)
	if err != nil {
		return observed, local, fmt.Errorf("relay: nat probe read reply: %w", err)
	}
	observed, err = netip.ParseAddrPort(string(body))
	if err != nil {
		return observed, local, fmt.Errorf("relay: nat probe bad observed address %q: %w", body, err)
	}
	return observed, local, nil
}

// ClassifyNAT turns one or two probe observations into a NATType. With
// a single observation only Open vs Unknown can be told apart.
func ClassifyNAT(obs1, local1 netip.AddrPort, obs2 netip.AddrPort) NATType {
	if obs1 == local1 && local1.IsValid() {
		return NATOpen
	}
	if !obs2.IsValid() {
		return NATUnknown
	}
	if obs1.Port() == obs2.Port() {
		return NATCone
	}
	return NATSymmetric
}

// --- Rendezvous registry (hole-punch coordination) ---

// RendezvousTTL bounds how long a registered candidate set is handed
// out. Basis: NAT mappings churn on the order of minutes; a 5-minute
// entry matches the roster sync cadence, and a stale entry is worse
// than none (the caller would punch at a dead mapping).
const RendezvousTTL = 5 * time.Minute

// RendezvousRegistry is the manager-side store of observed candidate
// addresses per peer (op 0x05). It is safe for concurrent use.
type RendezvousRegistry struct {
	TTL time.Duration

	mu      sync.Mutex
	byPeer  map[core.PeerID][]netip.AddrPort
	expires map[core.PeerID]time.Time
}

// NewRendezvousRegistry returns an empty registry.
func NewRendezvousRegistry() *RendezvousRegistry {
	return &RendezvousRegistry{TTL: RendezvousTTL, byPeer: map[core.PeerID][]netip.AddrPort{}, expires: map[core.PeerID]time.Time{}}
}

func (r *RendezvousRegistry) ttl() time.Duration {
	if r.TTL > 0 {
		return r.TTL
	}
	return RendezvousTTL
}

// Register stores peer's candidate addresses, replacing any older set.
func (r *RendezvousRegistry) Register(peer core.PeerID, addrs []netip.AddrPort) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.byPeer[peer] = append([]netip.AddrPort(nil), addrs...)
	r.expires[peer] = time.Now().Add(r.ttl())
}

// Lookup returns peer's candidates, or ok=false when none are known or
// they expired. Expired entries are dropped on sight.
func (r *RendezvousRegistry) Lookup(peer core.PeerID) ([]netip.AddrPort, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	addrs, ok := r.byPeer[peer]
	if !ok {
		return nil, false
	}
	if time.Now().After(r.expires[peer]) {
		delete(r.byPeer, peer)
		delete(r.expires, peer)
		return nil, false
	}
	return append([]netip.AddrPort(nil), addrs...), true
}

// rendezvousRequest is the op 0x05 frame payload (JSON): who the
// requester wants to reach, and its own candidates to register.
type rendezvousRequest struct {
	Target     string   `json:"target"` // hex PeerID
	Candidates []string `json:"candidates"`
}

// rendezvousResponse is the op 0x05 status-frame body (JSON): the
// target's registered candidates (empty when unknown).
type rendezvousResponse struct {
	Candidates []string `json:"candidates"`
}

// RendezvousExchange registers myAddrs with the manager at managerAddr
// and asks for peer's candidates (op 0x05). It returns the peer's
// candidates, or an empty slice when the manager knows none — that is
// not an error: the caller falls back to a relay.
func RendezvousExchange(ctx context.Context, tr Transport, manager core.PeerID, managerAddrs []netip.AddrPort, peer core.PeerID, myAddrs []netip.AddrPort) ([]netip.AddrPort, error) {
	conn, err := tr.Dial(ctx, manager, managerAddrs)
	if err != nil {
		return nil, fmt.Errorf("relay: rendezvous dial manager: %w", err)
	}
	defer conn.Close()
	st, err := conn.OpenStream(transport.StreamControl)
	if err != nil {
		return nil, fmt.Errorf("relay: rendezvous open stream: %w", err)
	}
	defer st.Close()
	if err := WriteKind(st, byte(transport.StreamControl)); err != nil {
		return nil, fmt.Errorf("relay: rendezvous write kind: %w", err)
	}
	if err := writeControlOp(st, controlOpRendezvous); err != nil {
		return nil, fmt.Errorf("relay: rendezvous write op: %w", err)
	}
	req := rendezvousRequest{Target: fmt.Sprintf("%x", peer)}
	for _, ap := range myAddrs {
		req.Candidates = append(req.Candidates, ap.String())
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if err := WriteFrame(st, &nexusv1.RelayFrame{TargetPeerId: append([]byte(nil), peer[:]...), Payload: body}); err != nil {
		return nil, fmt.Errorf("relay: rendezvous write request: %w", err)
	}
	setReadDeadline(st, time.Now().Add(joinReadTimeout))
	respBody, err := ReadStatusFrame(st)
	clearReadDeadline(st)
	if err != nil {
		return nil, fmt.Errorf("relay: rendezvous read reply: %w", err)
	}
	var resp rendezvousResponse
	if err := json.Unmarshal(respBody, &resp); err != nil {
		return nil, fmt.Errorf("relay: rendezvous bad reply: %w", err)
	}
	var out []netip.AddrPort
	for _, s := range resp.Candidates {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return nil, fmt.Errorf("relay: rendezvous bad candidate %q: %w", s, err)
		}
		out = append(out, ap)
	}
	return out, nil
}

var errNoRendezvousPeer = errors.New("relay: rendezvous target unknown")

// handleNATProbe answers a NAT probe (op 0x04, R130): the status-frame
// body is the remote address this server observed for the connection.
// Only roster members may probe, and only on a direct connection —
// over a relay the observed address would be the relay's.
func (s *Server) handleNATProbe(conn Conn, peer core.PeerID, stream Stream) error {
	if !isAdmittedMember(s.Store, peer) {
		s.logf("nat probe from non-member/revoked peer %x: refusing", peer)
		return fmt.Errorf("relay: nat probe from non-member peer %x", peer)
	}
	if conn == nil {
		return fmt.Errorf("relay: nat probe is direct-only; use a direct connection")
	}
	ra, ok := conn.(remoteAddrConn)
	if !ok || ra.RemoteAddr() == nil {
		return fmt.Errorf("relay: nat probe: connection exposes no remote address")
	}
	observed := ra.RemoteAddr().String()
	setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
	err := WriteStatusFrame(stream, true, []byte(observed))
	clearWriteDeadline(stream)
	return err
}

// handleRendezvous answers a rendezvous exchange (op 0x05, R130): it
// registers the requester's candidates and returns the target's
// registered candidates (possibly none). Only roster members may use
// the rendezvous, and the target must be a member too — a member
// cannot use the manager to learn a stranger's address.
func (s *Server) handleRendezvous(peer core.PeerID, stream Stream) error {
	s.init()
	if !isAdmittedMember(s.Store, peer) {
		s.logf("rendezvous from non-member/revoked peer %x: refusing", peer)
		return fmt.Errorf("relay: rendezvous from non-member peer %x", peer)
	}
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	var fr nexusv1.RelayFrame
	if err := ReadFrame(stream, &fr); err != nil {
		clearReadDeadline(stream)
		return fmt.Errorf("relay: rendezvous read request: %w", err)
	}
	clearReadDeadline(stream)
	var req rendezvousRequest
	if err := json.Unmarshal(fr.GetPayload(), &req); err != nil {
		return fmt.Errorf("relay: rendezvous bad request: %w", err)
	}
	targetRaw, err := hex.DecodeString(req.Target)
	if err != nil || len(targetRaw) != 32 {
		return fmt.Errorf("relay: rendezvous bad target %q", req.Target)
	}
	var target core.PeerID
	copy(target[:], targetRaw)
	if !isRosterMember(s.Store, target) {
		return fmt.Errorf("relay: rendezvous target %x is not a roster member", target)
	}
	var mine []netip.AddrPort
	for _, cs := range req.Candidates {
		ap, err := netip.ParseAddrPort(cs)
		if err != nil {
			return fmt.Errorf("relay: rendezvous bad candidate %q: %w", cs, err)
		}
		mine = append(mine, ap)
	}
	s.Rendezvous.Register(peer, mine)
	cands, _ := s.Rendezvous.Lookup(target)
	resp := rendezvousResponse{}
	for _, ap := range cands {
		resp.Candidates = append(resp.Candidates, ap.String())
	}
	body, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
	err = WriteStatusFrame(stream, true, body)
	clearWriteDeadline(stream)
	return err
}
