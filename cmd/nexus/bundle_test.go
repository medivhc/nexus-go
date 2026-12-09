package main

import (
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"

	"github.com/medivhc/nexus-go/internal/core"
)

func mustPeerHex(t *testing.T, b byte) core.PeerID {
	t.Helper()
	var p core.PeerID
	for i := range p {
		p[i] = b
	}
	return p
}

func TestBundleRoundTrip(t *testing.T) {
	mgr := mustPeerHex(t, 0x11)
	relay := mustPeerHex(t, 0x22)
	addrs := []netip.AddrPort{
		netip.MustParseAddrPort("10.0.0.1:4433"),
		netip.MustParseAddrPort("10.0.0.2:4433"),
	}
	bundle := buildJoinBundle("ABCDEF-GHIJKL", mgr, addrs, relay, netip.MustParseAddrPort("10.0.0.9:4433"), true)
	if !strings.HasPrefix(bundle, "nexus://join/ABCDEF-GHIJKL?") {
		t.Fatalf("bundle = %q, want nexus://join/<code>?...", bundle)
	}
	got, err := parseJoinBundle(bundle)
	if err != nil {
		t.Fatalf("parse built bundle: %v", err)
	}
	if got.Code != "ABCDEF-GHIJKL" || got.Manager != mgr || !got.HasRelay || got.Relay != relay {
		t.Fatalf("parsed bundle = %+v, want code ABCDEF-GHIJKL, manager %x, relay %x", got, mgr, relay)
	}
	if got.RelayAddr != netip.MustParseAddrPort("10.0.0.9:4433") {
		t.Fatalf("relay addr = %v, want 10.0.0.9:4433", got.RelayAddr)
	}
	if len(got.ManagerAddrs) != 2 || got.ManagerAddrs[0] != addrs[0] || got.ManagerAddrs[1] != addrs[1] {
		t.Fatalf("manager addrs = %v, want %v", got.ManagerAddrs, addrs)
	}
}

func TestBundleRoundTripNoRelay(t *testing.T) {
	mgr := mustPeerHex(t, 0x33)
	bundle := buildJoinBundle("ABCDEF-GHIJKL", mgr, []netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:4433")}, core.PeerID{}, netip.AddrPort{}, false)
	if strings.Contains(bundle, "relay=") {
		t.Fatalf("bundle without a relay must not carry one: %q", bundle)
	}
	got, err := parseJoinBundle(bundle)
	if err != nil {
		t.Fatalf("parse built bundle: %v", err)
	}
	if got.HasRelay {
		t.Fatal("parsed bundle reports a relay it does not carry")
	}
}

func TestBundleParseErrors(t *testing.T) {
	mgr := mustPeerHex(t, 0x11)
	relay := mustPeerHex(t, 0x22)
	mgrHex := hex.EncodeToString(mgr[:])
	relayHex := hex.EncodeToString(relay[:])
	zeroHex := hex.EncodeToString(make([]byte, 32))
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"bare code is not a bundle", "ABCDEF-GHIJKL", "nexus://join"},
		{"wrong scheme", "https://join/ABCDEF-GHIJKL?manager=" + mgrHex + "&addr=10.0.0.1:4433", "nexus://join"},
		{"wrong host", "nexus://invite/ABCDEF-GHIJKL?manager=" + mgrHex + "&addr=10.0.0.1:4433", "nexus://join"},
		{"empty code", "nexus://join/?manager=" + mgrHex + "&addr=10.0.0.1:4433", "join code"},
		{"missing manager", "nexus://join/ABCDEF-GHIJKL?addr=10.0.0.1:4433", "manager"},
		{"short manager", "nexus://join/ABCDEF-GHIJKL?manager=abcd&addr=10.0.0.1:4433", "manager"},
		{"zero manager", "nexus://join/ABCDEF-GHIJKL?manager=" + zeroHex + "&addr=10.0.0.1:4433", "all-zero"},
		{"missing addr", "nexus://join/ABCDEF-GHIJKL?manager=" + mgrHex, "addr"},
		{"bad addr", "nexus://join/ABCDEF-GHIJKL?manager=" + mgrHex + "&addr=garbage:::1", "manager address"},
		{"bad relay shape", "nexus://join/ABCDEF-GHIJKL?manager=" + mgrHex + "&addr=10.0.0.1:4433&relay=" + relayHex, "<peerhex>@<addr>"},
		{"bad relay peer", "nexus://join/ABCDEF-GHIJKL?manager=" + mgrHex + "&addr=10.0.0.1:4433&relay=abcd@10.0.0.9:4433", "relay"},
		{"zero relay", "nexus://join/ABCDEF-GHIJKL?manager=" + mgrHex + "&addr=10.0.0.1:4433&relay=" + zeroHex + "@10.0.0.9:4433", "all-zero"},
		{"bad relay addr", "nexus://join/ABCDEF-GHIJKL?manager=" + mgrHex + "&addr=10.0.0.1:4433&relay=" + relayHex + "@garbage:::1", "relay address"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseJoinBundle(tc.in); err == nil {
				t.Fatalf("parse %q succeeded, want an error", tc.in)
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("parse %q error = %v, want it to mention %q", tc.in, err, tc.want)
			}
		})
	}
}

func TestSelectRelay(t *testing.T) {
	self := mustPeerHex(t, 0x01)
	withAddrs := func(p core.PeerID, relay string) core.Device {
		return core.Device{PeerID: p, Name: "d", Addrs: []netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:4433")}, Caps: map[string]string{"relay": relay}}
	}
	// Self is relay-capable but must be skipped; the next member
	// without relay caps is skipped; the addr-less relay member is
	// skipped; the first usable relay member wins.
	roster := []core.Device{
		withAddrs(self, "1"),
		withAddrs(mustPeerHex(t, 0x02), "0"),
		{PeerID: mustPeerHex(t, 0x03), Name: "noaddr", Caps: map[string]string{"relay": "1"}},
		withAddrs(mustPeerHex(t, 0x04), "1"),
		withAddrs(mustPeerHex(t, 0x05), "1"),
	}
	got, ok := selectRelay(roster, self)
	if !ok || got.PeerID != mustPeerHex(t, 0x04) {
		t.Fatalf("selectRelay = %x %v, want 0404… and true", got.PeerID, ok)
	}
	if _, ok := selectRelay([]core.Device{withAddrs(self, "1")}, self); ok {
		t.Fatal("selectRelay found a relay in a roster with only self")
	}
	if _, ok := selectRelay([]core.Device{withAddrs(mustPeerHex(t, 0x02), "0")}, self); ok {
		t.Fatal("selectRelay found a relay in a roster with no relay-capable member")
	}
}
