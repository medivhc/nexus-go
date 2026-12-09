package main

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"github.com/medivhc/nexus-go/internal/core"
)

// Invite bundle (I4, legacy 7): a single copy-pasteable string that
// carries everything a first-time joiner needs — the code, the
// manager's PeerID and address, and (when one exists) a relay's PeerID
// and address for joining through a relay:
//
//	nexus://join/<code>?manager=<peerhex>&addr=<host:port>[&addr=...][&relay=<peerhex>@<host:port>]
//
// `nexus invite` prints it; `nexus join <bundle>` parses it. The
// manager PeerID becomes --expect-peer (so the identify pre-flight
// authenticates the manager before the code is presented), the manager
// addresses become --via when no --via is given, and the relay becomes
// --via-relay with its PeerID verified at dial time (JoinOptions.
// ExpectRelay: the relay's TLS certificate must carry that PeerID —
// without it, anyone answering at the relay address would be trusted
// as the relay).
//
// The bundle is a convenience encoding of the existing flags, not a
// new trust root: the code is still single-use, the manager is still
// authenticated by its device key (identify), and the root fingerprint
// is still verified by --expect-root-fingerprint when supplied.

// JoinBundle is a parsed invite bundle.
type JoinBundle struct {
	// Code is the join code from the URL path.
	Code string
	// Manager is the manager's PeerID (the bundle's manager query).
	Manager core.PeerID
	// ManagerAddrs are the manager's addresses, in bundle order.
	ManagerAddrs []netip.AddrPort
	// Relay is the relay's PeerID; zero when the bundle names no
	// relay. RelayAddr is its address.
	Relay     core.PeerID
	RelayAddr netip.AddrPort
	// HasRelay reports whether the bundle names a relay.
	HasRelay bool
}

// buildJoinBundle renders a bundle. managerAddrs must be non-empty;
// relay is included only when hasRelay.
func buildJoinBundle(code string, manager core.PeerID, managerAddrs []netip.AddrPort, relay core.PeerID, relayAddr netip.AddrPort, hasRelay bool) string {
	q := url.Values{}
	q.Set("manager", hex.EncodeToString(manager[:]))
	for _, a := range managerAddrs {
		q.Add("addr", a.String())
	}
	if hasRelay {
		q.Set("relay", hex.EncodeToString(relay[:])+"@"+relayAddr.String())
	}
	return "nexus://join/" + url.PathEscape(code) + "?" + q.Encode()
}

// parseJoinBundle parses a nexus://join/... bundle. A bare code is
// not a bundle — callers check the prefix first.
func parseJoinBundle(s string) (*JoinBundle, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("bad invite bundle %q: %w", s, err)
	}
	if u.Scheme != "nexus" || u.Host != "join" {
		return nil, fmt.Errorf("bad invite bundle %q: want nexus://join/<code>?manager=...&addr=...", s)
	}
	code, err := url.PathUnescape(strings.TrimPrefix(u.Path, "/"))
	if err != nil || code == "" || strings.Contains(code, "/") {
		return nil, fmt.Errorf("bad invite bundle %q: want a join code in the path", s)
	}
	q := u.Query()
	manager, err := parseBundlePeer(q.Get("manager"), "manager")
	if err != nil {
		return nil, fmt.Errorf("bad invite bundle %q: %w", s, err)
	}
	addrs := q["addr"]
	if len(addrs) == 0 {
		return nil, fmt.Errorf("bad invite bundle %q: missing addr (want at least one manager address)", s)
	}
	var managerAddrs []netip.AddrPort
	for _, a := range addrs {
		ap, err := parseManagerAddr(a)
		if err != nil {
			return nil, fmt.Errorf("bad invite bundle %q: bad manager address %q: %w", s, a, err)
		}
		managerAddrs = append(managerAddrs, ap)
	}
	b := &JoinBundle{Code: code, Manager: manager, ManagerAddrs: managerAddrs}
	if r := q.Get("relay"); r != "" {
		peerHex, addrStr, ok := strings.Cut(r, "@")
		if !ok {
			return nil, fmt.Errorf("bad invite bundle %q: bad relay %q (want <peerhex>@<addr>)", s, r)
		}
		relay, err := parseBundlePeer(peerHex, "relay")
		if err != nil {
			return nil, fmt.Errorf("bad invite bundle %q: %w", s, err)
		}
		ap, err := parseManagerAddr(addrStr)
		if err != nil {
			return nil, fmt.Errorf("bad invite bundle %q: bad relay address %q: %w", s, addrStr, err)
		}
		b.Relay, b.RelayAddr, b.HasRelay = relay, ap, true
	}
	return b, nil
}

// parseBundlePeer parses one 64-hex PeerID query value; the all-zero
// value is rejected (it would silently disable the check).
func parseBundlePeer(s, what string) (core.PeerID, error) {
	var id core.PeerID
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return id, fmt.Errorf("bad %s %q: want 64 hex characters", what, s)
	}
	copy(id[:], b)
	if id == (core.PeerID{}) {
		return id, fmt.Errorf("bad %s %q: the all-zero value is not a valid PeerID", what, s)
	}
	return id, nil
}

// selectRelay returns the first relay-capable roster member excluding
// self that has addresses — the relay `nexus invite` puts in the
// bundle — or false when there is none. Relay-capable means the
// member's caps carry relay=1 (DefaultCaps gives it to every member).
// Roster order is join order, so the choice is deterministic for a
// given roster.
func selectRelay(roster []core.Device, self core.PeerID) (core.Device, bool) {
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
