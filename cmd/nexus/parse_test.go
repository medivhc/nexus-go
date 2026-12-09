package main

import (
	"net/netip"
	"strings"
	"testing"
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
// address, not just the first — localhost carries both families here,
// and --via must try each in turn.
func TestParseManagerAddrsAllIPs(t *testing.T) {
	addrs, err := parseManagerAddrs("localhost")
	if err != nil {
		t.Fatal(err)
	}
	want := map[netip.AddrPort]bool{
		netip.MustParseAddrPort("127.0.0.1:4433"): true,
		netip.MustParseAddrPort("[::1]:4433"):     true,
	}
	if len(addrs) != len(want) {
		t.Fatalf("localhost = %v, want %v", addrs, want)
	}
	for _, a := range addrs {
		if !want[a] {
			t.Fatalf("localhost = %v, want %v", addrs, want)
		}
		if a.Port() != 4433 {
			t.Fatalf("localhost addr %v has port %d, want 4433", a, a.Port())
		}
	}
	// An explicit port is preserved on every resolved address.
	addrs, err = parseManagerAddrs("localhost:9999")
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != len(want) {
		t.Fatalf("localhost:9999 = %v, want %d addresses", addrs, len(want))
	}
	for _, a := range addrs {
		if a.Port() != 9999 {
			t.Fatalf("localhost:9999 addr %v has port %d, want 9999", a, a.Port())
		}
	}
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
