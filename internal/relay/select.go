package relay

import (
	"bytes"
	"net/netip"
	"sort"

	"github.com/medivhc/nexus-go/internal/core"
)

// SelectRelay picks the manager-recommended relay for a first join
// through the relay (I4, legacy 7): the first relay-capable roster
// member other than self, with at least one candidate address. With
// no such member it reports false and the join stays direct-only.
// The CLI invite bundle and the Invite RPC share this function, so
// both recommend the same relay.
func SelectRelay(roster []core.Device, self core.PeerID) (core.Device, bool) {
	for _, d := range roster {
		if d.PeerID == self {
			continue
		}
		if d.Caps["relay"] != "1" {
			continue
		}
		if len(d.Addrs) == 0 {
			continue
		}
		return d, true
	}
	return core.Device{}, false
}

// SortAddrsForJoiner orders a peer's addresses best-first for a
// joiner reaching it from the manager's network position (obs 2).
// A roster entry collects every address a device ever announced —
// mesh, LAN, VPN — and the first one is whatever the announcer
// listed first, which may be a LAN address the joiner cannot reach:
// NU announced 192.168.55.223:15441 first, and xc cannot reach it,
// so an invite bundle carrying Addrs[0] sent the joiner to a dead
// address. The joiner cannot know which of the peer's addresses
// shares its own network, so the manager scores by proximity to ITS
// OWN addresses: a relay address on the manager's subnet is
// reachable from the manager's network position, which is the
// joiner's best available proxy for reachability.
//
// Scoring, best first:
//
//	0 — same /24 (IPv4) or /64 (IPv6) as one of the manager's own
//	    addresses: same subnet (the mesh 10.144.144.0/24 is the
//	    common case — the manager and the relay share it).
//	1 — same /16 (IPv4) or /48 (IPv6): same larger network.
//	2 — global unicast: reachable from anywhere the joiner has
//	    internet. (Go's IsGlobalUnicast is true for private
//	    addresses too, so the private check below runs first and
//	    private addresses never land here.)
//	3 — other private (RFC1918 / ULA): reachable only if the joiner
//	    happens to share that LAN — last resort.
//	4 — anything else left (an address that is neither private nor
//	    global-unicast by netip's definitions).
//
// Dropped outright: unspecified, loopback, multicast, link-local.
// The sort is stable, so equal scores keep roster order. The result
// may be empty when nothing is usable; the caller then omits the
// relay instead of advertising a dead address.
func SortAddrsForJoiner(addrs []netip.AddrPort, selfAddrs []netip.AddrPort) []netip.AddrPort {
	type scored struct {
		ap    netip.AddrPort
		score int
	}
	kept := make([]scored, 0, len(addrs))
	for _, ap := range addrs {
		if s, ok := relayAddrScore(ap.Addr(), selfAddrs); ok {
			kept = append(kept, scored{ap, s})
		}
	}
	sort.SliceStable(kept, func(i, j int) bool { return kept[i].score < kept[j].score })
	out := make([]netip.AddrPort, len(kept))
	for i, k := range kept {
		out[i] = k.ap
	}
	return out
}

func relayAddrScore(a netip.Addr, selfAddrs []netip.AddrPort) (int, bool) {
	if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() {
		return 0, false
	}
	// Dropped outright (minor 5): 198.18.0.0/15 is never a
	// peer-reachable address — it holds the .internal DNS
	// allocation range and local TUN gateways (e.g. Clash's
	// 198.18.0.1). Stale roster entries may still carry it;
	// never spend a dial on it.
	if BenchmarkPrefix.Contains(a) {
		return 0, false
	}
	for _, s := range selfAddrs {
		if sharePrefix(a, s.Addr(), 24, 64) {
			return 0, true
		}
	}
	for _, s := range selfAddrs {
		if sharePrefix(a, s.Addr(), 16, 48) {
			return 1, true
		}
	}
	// netip's IsGlobalUnicast is true for private addresses too (it
	// means "not special", not "public" — verified: 192.168.1.5 and
	// 203.0.113.7 both report global=true), so the private check
	// must come first. A private address is reachable only from its
	// own LAN; a public one from anywhere.
	if a.IsPrivate() {
		return 3, true
	}
	if a.IsGlobalUnicast() {
		return 2, true
	}
	return 4, true
}

// sharePrefix reports whether a and b share a prefix of v4Bits
// (both IPv4) or v6Bits (both IPv6). Only byte-aligned lengths are
// used (/24, /16, /64, /48), so a byte comparison is exact.
func sharePrefix(a, b netip.Addr, v4Bits, v6Bits int) bool {
	if a.Is4() && b.Is4() {
		x, y := a.As4(), b.As4()
		n := v4Bits / 8
		return bytes.Equal(x[:n], y[:n])
	}
	if a.Is6() && b.Is6() {
		x, y := a.As16(), b.As16()
		n := v6Bits / 8
		return bytes.Equal(x[:n], y[:n])
	}
	return false
}
