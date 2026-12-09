// LAN discovery (I4, legacy 16; R131).
//
// LAN candidates are addresses a peer is reachable at inside a local
// network (RFC1918 / link-local). They must never leak outside that
// network: a candidate learned on one LAN is only ever offered to a
// requester on the same subnet, and LAN candidates are never written
// into the roster (the roster is distributed network-wide; a LAN
// address in it would be handed to every member, including ones on
// other networks). The enforcement point is LANRegistry.CandidatesFor,
// which gates on same-/24, and every share/withhold is logged so the
// "no leak" claim is auditable in the log (DESIGN M6 acceptance).
package relay

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// MeshPrefix is the EasyTier mesh subnet: the addresses peers are
// actually reachable at. Roster advertisement prefers it (see
// localAddrs), and dial scoring treats same-/24 as best (see
// SortAddrsForJoiner).
var MeshPrefix = netip.MustParsePrefix("10.144.144.0/24")

// BenchmarkPrefix is 198.18.0.0/15 (CGNAT benchmarking space): never
// a peer-reachable dial address. Two things live there that must
// never be advertised or dialed: the .internal DNS allocation range
// (internalDNSRange, same prefix) and local TUN-gateway addresses
// such as Clash's 198.18.0.1 on SH-YF (minor 5: the roster carried
// 198.18.0.1:4433, which no peer can reach). Both the advertise leg
// (localAddrs) and the dial leg (SortAddrsForJoiner) drop it.
var BenchmarkPrefix = netip.MustParsePrefix("198.18.0.0/15")

// IsLANAddr reports whether ip is a LAN address: RFC1918 private,
// unique-local, or link-local. Public and mesh addresses are not LAN.
func IsLANAddr(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	return ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

// IsLANAddrPort is IsLANAddr on the address part of ap.
func IsLANAddrPort(ap netip.AddrPort) bool { return IsLANAddr(ap.Addr()) }

// sameLAN24 reports whether a and b share a /24 (IPv4) or /64 (IPv6)
// prefix: the "same local network" test. A requester on another subnet
// — let alone another network — is not local to this candidate.
func sameLAN24(a, b netip.Addr) bool {
	if !a.IsValid() || !b.IsValid() || a.Is4() != b.Is4() {
		return false
	}
	if a.Is4() {
		a4, b4 := a.As4(), b.As4()
		return a4[0] == b4[0] && a4[1] == b4[1] && a4[2] == b4[2]
	}
	a16, b16 := a.As16(), b.As16()
	for i := 0; i < 8; i++ {
		if a16[i] != b16[i] {
			return false
		}
	}
	return true
}

// LANCandidate is one peer reachable on a LAN, as learned locally.
type LANCandidate struct {
	Peer  core.PeerID
	Addrs []netip.AddrPort
	// SeenAt is when the candidate was last observed.
	SeenAt time.Time
}

// LANRegistry holds LAN candidates learned by local discovery. It is
// the only place they live: they are never added to the roster, never
// synced, never handed to a non-local requester.
type LANRegistry struct {
	// Logger, if non-nil, receives one line per share/withhold so the
	// no-leak rule is auditable.
	Logger interface {
		Printf(format string, args ...any)
	}

	mu     sync.Mutex
	byPeer map[core.PeerID][]netip.AddrPort
	seen   map[core.PeerID]time.Time
}

func (r *LANRegistry) logf(format string, args ...any) {
	if r.Logger != nil {
		r.Logger.Printf(format, args...)
	}
}

// Learn records peer's LAN addresses (non-LAN addresses are dropped
// silently: the registry only ever holds LAN addresses).
func (r *LANRegistry) Learn(peer core.PeerID, addrs []netip.AddrPort) {
	var lan []netip.AddrPort
	for _, ap := range addrs {
		if IsLANAddrPort(ap) {
			lan = append(lan, ap)
		}
	}
	if len(lan) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byPeer == nil {
		r.byPeer = map[core.PeerID][]netip.AddrPort{}
		r.seen = map[core.PeerID]time.Time{}
	}
	r.byPeer[peer] = append([]netip.AddrPort(nil), lan...)
	r.seen[peer] = time.Now()
}

// CandidatesFor returns the LAN candidates a requester at requesterAddr
// may be told about: only peers whose LAN address shares the
// requester's /24. A requester elsewhere gets nothing — and the
// refusal is logged, so a leak would show up as a missing log line
// pattern, not as silent success.
func (r *LANRegistry) CandidatesFor(requesterAddr netip.Addr) []LANCandidate {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []LANCandidate
	for peer, addrs := range r.byPeer {
		var shared []netip.AddrPort
		for _, ap := range addrs {
			if sameLAN24(ap.Addr(), requesterAddr) {
				shared = append(shared, ap)
			}
		}
		if len(shared) == 0 {
			r.logf("lan candidate withheld: peer %x not on requester subnet %s", peer, requesterAddr)
			continue
		}
		r.logf("lan candidate shared: peer %x to local requester %s", peer, requesterAddr)
		out = append(out, LANCandidate{Peer: peer, Addrs: shared, SeenAt: r.seen[peer]})
	}
	return out
}

// --- LAN broadcast discovery (wire) ---
//
// A node announces itself on each LAN with a UDP broadcast:
// "nexus-lan/1 <peerid-hex>". A node running a listener replies on
// the same port with "nexus-lan/1 <peerid-hex> <addr:port>". The
// exchange is LAN-scoped by construction (broadcasts do not cross
// routers) and the reply is only trusted as a candidate after the
// registry's subnet gate — a spoofed reply from another subnet is
// still withheld by CandidatesFor.
//
// The broadcast socket is injected (net.PacketConn) so tests can use
// an in-memory pair and production passes a real UDP socket; the
// sandbox blocks real UDP, so live discovery is verified on real
// machines only.

const (
	// LANDiscoveryPort is the UDP port LAN discovery uses.
	LANDiscoveryPort = 14433
	lanProbePrefix   = "nexus-lan/1 "
)

// LANProbePacket builds the broadcast announcement for self.
func LANProbePacket(self core.PeerID) []byte {
	return []byte(lanProbePrefix + fmt.Sprintf("%x", self))
}

// LANReplyPacket builds a discovery reply for self at addr.
func LANReplyPacket(self core.PeerID, addr netip.AddrPort) []byte {
	return []byte(lanProbePrefix + fmt.Sprintf("%x", self) + " " + addr.String())
}

// ParseLANPacket parses a probe or reply packet. The returned addr is
// empty for a probe (no address claimed yet).
func ParseLANPacket(b []byte) (peer core.PeerID, addr netip.AddrPort, isReply bool, err error) {
	s := string(b)
	if !strings.HasPrefix(s, lanProbePrefix) {
		return peer, addr, false, fmt.Errorf("relay: not a nexus-lan packet")
	}
	rest := strings.TrimPrefix(s, lanProbePrefix)
	parts := strings.Fields(rest)
	if len(parts) < 1 || len(parts) > 2 {
		return peer, addr, false, fmt.Errorf("relay: malformed nexus-lan packet")
	}
	raw, derr := hex.DecodeString(parts[0])
	if derr != nil || len(raw) != 32 {
		return peer, addr, false, fmt.Errorf("relay: malformed nexus-lan peer id")
	}
	copy(peer[:], raw)
	if len(parts) == 2 {
		ap, perr := netip.ParseAddrPort(parts[1])
		if perr != nil {
			return peer, addr, false, fmt.Errorf("relay: malformed nexus-lan addr %q: %w", parts[1], perr)
		}
		return peer, ap, true, nil
	}
	return peer, netip.AddrPort{}, false, nil
}

// DiscoverLAN broadcasts a probe on pc and collects replies until ctx
// ends. pc must already be bound (broadcast enabled by the caller);
// replies are returned as candidates (unfiltered — the caller feeds
// them to LANRegistry.Learn, which drops non-LAN addresses). The
// broadcast address is derived from pc's local address when it is a
// directed broadcast; callers pass the broadcast target explicitly.
func DiscoverLAN(ctx context.Context, pc net.PacketConn, self core.PeerID, broadcast net.Addr) ([]LANCandidate, error) {
	if _, err := pc.WriteTo(LANProbePacket(self), broadcast); err != nil {
		return nil, fmt.Errorf("relay: lan probe broadcast: %w", err)
	}
	var out []LANCandidate
	buf := make([]byte, 1024)
	for {
		// Deadline the read on ctx: PacketConn reads do not watch
		// ctx, so each iteration waits at most 200ms and re-checks.
		_ = pc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				select {
				case <-ctx.Done():
					return out, nil
				default:
					continue
				}
			}
			return out, fmt.Errorf("relay: lan discovery read: %w", err)
		}
		peer, addr, isReply, perr := ParseLANPacket(buf[:n])
		if perr != nil || !isReply || peer == self {
			continue
		}
		out = append(out, LANCandidate{Peer: peer, Addrs: []netip.AddrPort{addr}, SeenAt: time.Now()})
	}
}
