package main

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParseMixedArgs(t *testing.T) {
	pos, flags, err := parseMixedArgs([]string{"ABCDEF-GHIJKL", "--via", "10.0.0.4:4433", "--name", "laptop"})
	if err != nil {
		t.Fatal(err)
	}
	if len(pos) != 1 || pos[0] != "ABCDEF-GHIJKL" {
		t.Fatalf("pos = %v", pos)
	}
	if flags["via"] != "10.0.0.4:4433" || flags["name"] != "laptop" {
		t.Fatalf("flags = %v", flags)
	}

	// --flag=value form, flags before the positional.
	pos, flags, err = parseMixedArgs([]string{"--via=10.0.0.4", "CODE"})
	if err != nil {
		t.Fatal(err)
	}
	if pos[0] != "CODE" || flags["via"] != "10.0.0.4" {
		t.Fatalf("pos = %v flags = %v", pos, flags)
	}

	// Missing flag value is an error.
	if _, _, err := parseMixedArgs([]string{"CODE", "--via"}); err == nil {
		t.Fatal("expected error for flag without a value")
	}
}

func TestCheckFlags(t *testing.T) {
	if err := checkFlags(map[string]string{"via": "x"}, "via", "name"); err != nil {
		t.Fatal(err)
	}
	if err := checkFlags(map[string]string{"bogus": "x"}, "via", "name"); err == nil {
		t.Fatal("expected unknown flag to be rejected")
	}
}

func TestParseManagerAddrHostname(t *testing.T) {
	// Hostname resolution (m3): localhost resolves, default port :4433.
	a, err := parseManagerAddr("localhost")
	if err != nil {
		t.Fatal(err)
	}
	if !a.Addr().IsLoopback() || a.Port() != 4433 {
		t.Fatalf("localhost = %v, want loopback:4433", a)
	}
	a, err = parseManagerAddr("localhost:9999")
	if err != nil {
		t.Fatal(err)
	}
	if a.Port() != 9999 {
		t.Fatalf("localhost:9999 port = %d, want 9999", a.Port())
	}
	// IP literals keep working exactly as before.
	a, err = parseManagerAddr("10.0.0.4:1234")
	if err != nil {
		t.Fatal(err)
	}
	if a.Addr().String() != "10.0.0.4" || a.Port() != 1234 {
		t.Fatalf("10.0.0.4:1234 = %v", a)
	}
	// Unresolvable garbage still errors (with the old IP-parser text).
	if _, err := parseManagerAddr("not an addr"); err == nil {
		t.Fatal("expected error for unresolvable manager address")
	}
	if _, err := parseManagerAddr("256.256.256.256"); err == nil {
		t.Fatal("expected error for an invalid IP literal as hostname")
	}
}

// TestParseManagerAddrsAllIPs (N12): a hostname resolves to EVERY
// address, not just the first — --via must try each in turn.
//
// The expected set is resolved independently with the same resolver
// call the product code uses (net.DefaultResolver.LookupNetIP, "ip"),
// instead of hardcoding 127.0.0.1 + ::1: whether localhost carries
// both families depends on the machine's resolver — on some hosts
// (e.g. xc-pc-linux) Go's resolver returns only 127.0.0.1 even though
// ::1 exists in /etc/hosts, so a hardcoded dual-stack expectation
// fails there for an environment reason, not a product bug. Comparing
// against the live resolver set keeps the test environment-independent
// while still catching the regression it exists for: if
// parseManagerAddrs returned only the first address, the set would
// differ whenever the resolver returns more than one (as it does on
// dual-stack hosts). The port is asserted on every address.
func TestParseManagerAddrsAllIPs(t *testing.T) {
	// resolveHostAddrs returns the set of addresses the system
	// resolver currently reports for host, with port applied.
	// It mirrors the product code's lookup (same resolver, same
	// "ip" network, same Unmap + dedup) so the comparison is
	// apples-to-apples; the test's value is in the set comparison,
	// not in re-implementing resolution.
	resolveHostAddrs := func(host string, port int) map[netip.AddrPort]bool {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			t.Fatalf("resolving %q: %v", host, err)
		}
		want := map[netip.AddrPort]bool{}
		for _, ip := range ips {
			want[netip.AddrPortFrom(ip.Unmap(), uint16(port))] = true
		}
		if len(want) == 0 {
			t.Fatalf("resolving %q: no addresses", host)
		}
		return want
	}
	// assertExactSet fails unless got contains exactly the addresses
	// in want (same members, no extras, no omissions), each on port.
	assertExactSet := func(got []netip.AddrPort, want map[netip.AddrPort]bool, port int, input string) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s = %v, want %v", input, got, want)
		}
		for _, a := range got {
			if !want[a] {
				t.Fatalf("%s = %v, want %v", input, got, want)
			}
			if int(a.Port()) != port {
				t.Fatalf("%s addr %v has port %d, want %d", input, a, a.Port(), port)
			}
		}
	}

	want := resolveHostAddrs("localhost", 4433)
	t.Logf("localhost resolves to %d address(es): %v", len(want), want)
	addrs, err := parseManagerAddrs("localhost")
	if err != nil {
		t.Fatal(err)
	}
	assertExactSet(addrs, want, 4433, "localhost")

	// An explicit port is preserved on every resolved address.
	want9999 := resolveHostAddrs("localhost", 9999)
	addrs, err = parseManagerAddrs("localhost:9999")
	if err != nil {
		t.Fatal(err)
	}
	assertExactSet(addrs, want9999, 9999, "localhost:9999")
	// An IP literal yields exactly itself; a bare host defaults to
	// :4433.
	addrs, err = parseManagerAddrs("10.0.0.4:1234")
	if err != nil || len(addrs) != 1 || addrs[0].String() != "10.0.0.4:1234" {
		t.Fatalf("10.0.0.4:1234 = %v, %v, want [10.0.0.4:1234]", addrs, err)
	}
	addrs, err = parseManagerAddrs("10.0.0.4")
	if err != nil || len(addrs) != 1 || addrs[0].Port() != 4433 {
		t.Fatalf("10.0.0.4 = %v, %v, want [10.0.0.4:4433]", addrs, err)
	}
	// Unresolvable garbage still errors.
	if _, err := parseManagerAddrs("not an addr"); err == nil {
		t.Fatal("expected error for unresolvable manager address")
	}
}

func TestJoinBadListen(t *testing.T) {
	err := cmdJoin([]string{"ABCDEF-GHIJKL", "--via", "127.0.0.1:4433", "--listen", "bogus"})
	if err == nil {
		t.Fatal("expected error for bad --listen")
	}
	if got := err.Error(); !strings.Contains(got, "bad --listen") {
		t.Fatalf("error = %v, want bad --listen", err)
	}
}

func TestNormalizeListenAddr(t *testing.T) {
	a, err := normalizeListenAddr(":4433")
	if err != nil {
		t.Fatal(err)
	}
	if a.Port() != 4433 {
		t.Fatalf("port = %d, want 4433", a.Port())
	}
	if _, err := normalizeListenAddr("not an addr"); err == nil {
		t.Fatal("expected bad listen address to be rejected")
	}
	if _, err := parseManagerAddr("10.0.0.4"); err != nil {
		t.Fatal(err)
	} else if a2, _ := parseManagerAddr("10.0.0.4"); a2.Port() != 4433 {
		t.Fatalf("bare host port = %d, want 4433", a2.Port())
	}
}
