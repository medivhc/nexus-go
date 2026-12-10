package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
)

// TestJoinExpectPeerBadHex: a malformed --expect-peer fails fast with a
// clear message, before any store or transport is touched.
func TestJoinExpectPeerBadHex(t *testing.T) {
	err := cmdJoin([]string{"ABCDEF-GHIJKL", "--via", "127.0.0.1:14433", "--expect-peer", "xyz"})
	if err == nil {
		t.Fatal("expected error for malformed --expect-peer")
	}
	if !strings.Contains(err.Error(), "bad --expect-peer") {
		t.Fatalf("error = %v, want a bad --expect-peer message", err)
	}
}

// TestJoinExpectPeerShortHex: a hex value of the wrong length (62
// characters, 31 bytes) is rejected, not silently truncated.
func TestJoinExpectPeerShortHex(t *testing.T) {
	short := strings.Repeat("ab", 31)
	err := cmdJoin([]string{"ABCDEF-GHIJKL", "--via", "127.0.0.1:14433", "--expect-peer", short})
	if err == nil {
		t.Fatal("expected error for short --expect-peer")
	}
	if !strings.Contains(err.Error(), "bad --expect-peer") {
		t.Fatalf("error = %v, want a bad --expect-peer message", err)
	}
}

// TestJoinExpectPeerAllZero: the all-zero value is rejected, not treated
// as "no expectation". relay uses the zero PeerID as the sentinel for an
// unset ExpectPeer, so accepting 0000…0 would silently disable the check
// the user explicitly asked for (live-test catch 2026-12-09).
func TestJoinExpectPeerAllZero(t *testing.T) {
	zero := strings.Repeat("00", 32)
	err := cmdJoin([]string{"ABCDEF-GHIJKL", "--via", "127.0.0.1:14433", "--expect-peer", zero})
	if err == nil {
		t.Fatal("expected error for all-zero --expect-peer")
	}
	if !strings.Contains(err.Error(), "bad --expect-peer") {
		t.Fatalf("error = %v, want a bad --expect-peer message", err)
	}
}

// TestJoinExpectRootFingerprintBadHex: a malformed
// --expect-root-fingerprint fails fast with a clear message, before
// any store or transport is touched.
func TestJoinExpectRootFingerprintBadHex(t *testing.T) {
	err := cmdJoin([]string{"ABCDEF-GHIJKL", "--via", "127.0.0.1:14433", "--expect-root-fingerprint", "xyz"})
	if err == nil {
		t.Fatal("expected error for malformed --expect-root-fingerprint")
	}
	if !strings.Contains(err.Error(), "bad --expect-root-fingerprint") {
		t.Fatalf("error = %v, want a bad --expect-root-fingerprint message", err)
	}
}

// TestJoinExpectRootFingerprintShortHex: a hex value of the wrong
// length (62 characters, 31 bytes) is rejected, not silently
// truncated.
func TestJoinExpectRootFingerprintShortHex(t *testing.T) {
	short := strings.Repeat("ab", 31)
	err := cmdJoin([]string{"ABCDEF-GHIJKL", "--via", "127.0.0.1:14433", "--expect-root-fingerprint", short})
	if err == nil {
		t.Fatal("expected error for short --expect-root-fingerprint")
	}
	if !strings.Contains(err.Error(), "bad --expect-root-fingerprint") {
		t.Fatalf("error = %v, want a bad --expect-root-fingerprint message", err)
	}
}

// TestJoinExpectRootFingerprintAllZero: the all-zero value is rejected,
// not treated as "no expectation" — the same sentinel collision as
// --expect-peer (relay uses the zero PeerID for an unset expectation).
func TestJoinExpectRootFingerprintAllZero(t *testing.T) {
	zero := strings.Repeat("00", 32)
	err := cmdJoin([]string{"ABCDEF-GHIJKL", "--via", "127.0.0.1:14433", "--expect-root-fingerprint", zero})
	if err == nil {
		t.Fatal("expected error for all-zero --expect-root-fingerprint")
	}
	if !strings.Contains(err.Error(), "bad --expect-root-fingerprint") {
		t.Fatalf("error = %v, want a bad --expect-root-fingerprint message", err)
	}
}

// TestManagerAddrsForIncludesVia: the addresses recorded for the
// manager at join time must include the --via address that
// demonstrably worked, even when the roster's manager entry holds
// different (stale) addresses — otherwise a stale roster entry
// leaves the member no way back to the manager (the :4433/:14533
// case: init recorded the default port, the daemon listens
// elsewhere, and the recorded fallback held the same lie).
func TestManagerAddrsForIncludesVia(t *testing.T) {
	mgr, err := identity.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatal(err)
	}
	mgrID, _ := mgr.Self()
	// The manager's own entry, as init wrote it: default :4433.
	mgrDev := core.Device{
		PeerID:   mgrID,
		Name:     "xc-pc-linux",
		Addrs:    []netip.AddrPort{netip.MustParseAddrPort("10.144.144.4:4433")},
		Version:  "0.1.0",
		LastSeen: time.Now(),
	}
	sig, err := identity.SignDevice(root, mgrDev)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.AddDevice(mgrDev, sig); err != nil {
		t.Fatal(err)
	}
	// A member that joined over --via 10.144.144.4:14533.
	member, err := identity.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	memberID, _ := member.Self()
	memberDev := core.Device{PeerID: memberID, Name: "nu-sh-1217", Version: "0.1.0"}
	sig, err = identity.SignDevice(root, memberDev)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.AddDevice(memberDev, sig); err != nil {
		t.Fatal(err)
	}
	roster, err := mgr.Roster()
	if err != nil {
		t.Fatal(err)
	}
	version, err := mgr.RosterVersion()
	if err != nil {
		t.Fatal(err)
	}
	entry := identity.RosterEntry{Self: memberDev, Root: root.Public, Roster: roster, Version: version}
	if err := member.ApplyJoinResult(entry); err != nil {
		t.Fatal(err)
	}
	via := netip.MustParseAddrPort("10.144.144.4:14533")
	got := managerAddrsFor(member, mgrID, via)
	want := []netip.AddrPort{
		netip.MustParseAddrPort("10.144.144.4:4433"),
		netip.MustParseAddrPort("10.144.144.4:14533"),
	}
	if len(got) != len(want) {
		t.Fatalf("managerAddrsFor = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("managerAddrsFor = %v, want %v (roster first, --via appended)", got, want)
		}
	}
	// When the roster already holds the --via address, it is not
	// duplicated.
	got = managerAddrsFor(member, mgrID, netip.MustParseAddrPort("10.144.144.4:4433"))
	if len(got) != 1 || got[0] != netip.MustParseAddrPort("10.144.144.4:4433") {
		t.Fatalf("managerAddrsFor (via already recorded) = %v, want [10.144.144.4:4433]", got)
	}
}

// TestOrderAdvertisedAddrs (minor 5): the Clash TUN gateway
// 198.18.0.1 and the rest of 198.18.0.0/15 are never advertised;
// the mesh address comes first so the printed manager address is
// the reachable one.
func TestOrderAdvertisedAddrs(t *testing.T) {
	ips := []netip.Addr{
		netip.MustParseAddr("192.168.1.5"),
		netip.MustParseAddr("198.18.0.1"),
		netip.MustParseAddr("10.144.144.3"),
		netip.MustParseAddr("198.19.200.3"),
		netip.MustParseAddr("172.17.0.5"),
		netip.MustParseAddr("203.0.113.7"),
	}
	got := orderAdvertisedAddrs(ips, 4433)
	want := []string{"10.144.144.3:4433", "192.168.1.5:4433", "172.17.0.5:4433", "203.0.113.7:4433"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i, w := range want {
		if got[i] != w {
			t.Fatalf("position %d: got %v, want %v (full: %v)", i, got[i], w, got)
		}
	}
	if len(orderAdvertisedAddrs([]netip.Addr{netip.MustParseAddr("198.18.0.1")}, 4433)) != 0 {
		t.Fatalf("benchmark-only input must advertise nothing")
	}
}
