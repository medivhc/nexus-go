package identity

import (
	"net/netip"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// TestDeviceSigningBytesIgnoresAddrStamps (I5-E2, m4): per-address
// timestamps live outside the root signature — changing only the
// stamps must not invalidate an entry's signature, or every
// re-announcement would need a fresh root signature (and a roster
// version bump) just for a clock tick. The mirror of
// TestDeviceSigningBytesCoversAddrsAndCaps: addresses ARE covered,
// their timestamps are NOT.
func TestDeviceSigningBytesIgnoresAddrStamps(t *testing.T) {
	mgr := openTestStore(t)
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	peerID, _, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	addr := netip.MustParseAddrPort("10.0.0.4:4433")
	dev := core.Device{
		PeerID: peerID, Name: "laptop", Version: "0.1.0",
		Addrs: []netip.AddrPort{addr},
	}
	sig, err := SignDevice(root, dev)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	// The same entry with stamps added verifies under the same sig.
	stamped := dev
	stamped.AddrStamps = map[netip.AddrPort]core.AddrStamp{
		addr: {FirstSeen: time.Now().Add(-time.Hour), LastSeen: time.Now()},
	}
	if err := mgr.AddDevice(stamped, sig); err != nil {
		t.Fatalf("AddDevice with stamped entry = %v, want nil (stamps are outside the signature)", err)
	}
	// And re-stamping again (a later re-announcement) still verifies.
	restamped := stamped
	restamped.AddrStamps = map[netip.AddrPort]core.AddrStamp{
		addr: {FirstSeen: time.Now().Add(-time.Hour), LastSeen: time.Now().Add(time.Hour)},
	}
	if err := mgr.AddDevice(restamped, sig); err != nil {
		t.Fatalf("AddDevice with re-stamped entry = %v, want nil", err)
	}
}

// TestAddDeviceMergesAddrStamps (I5-E2, m4): a re-add must never wipe
// the manager's per-address timestamps — a synced copy of an entry
// carries no stamps (the wire form has none), so merging keeps the
// older FirstSeen and the newer LastSeen per address, stamps first
// sight with now, and drops stamps for addresses no longer listed.
func TestAddDeviceMergesAddrStamps(t *testing.T) {
	mgr := openTestStore(t)
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	peerID, _, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	a1 := netip.MustParseAddrPort("10.0.0.4:4433")
	a2 := netip.MustParseAddrPort("10.0.0.4:4434")
	firstSeen := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	lastSeen := time.Now().Add(-time.Hour).Truncate(time.Second)
	dev := core.Device{
		PeerID: peerID, Name: "laptop", Version: "0.1.0",
		Addrs: []netip.AddrPort{a1},
		AddrStamps: map[netip.AddrPort]core.AddrStamp{
			a1: {FirstSeen: firstSeen, LastSeen: lastSeen},
		},
	}
	add := func(d core.Device) {
		t.Helper()
		sig, err := SignDevice(root, d)
		if err != nil {
			t.Fatalf("SignDevice: %v", err)
		}
		if err := mgr.AddDevice(d, sig); err != nil {
			t.Fatalf("AddDevice: %v", err)
		}
	}
	add(dev)

	// Re-add with no stamps (a synced copy): the old stamps survive.
	plain := dev
	plain.AddrStamps = nil
	add(plain)
	got := rosterDevice(t, mgr, peerID)
	if s := got.AddrStamps[a1]; !s.FirstSeen.Equal(firstSeen) || !s.LastSeen.Equal(lastSeen) {
		t.Fatalf("stamps after stampless re-add = %v, want first=%v last=%v", s, firstSeen, lastSeen)
	}

	// Re-add with a new address and a newer LastSeen for the old one:
	// the new address is stamped now, the old one keeps its FirstSeen
	// and takes the newer LastSeen.
	before := time.Now()
	refreshed := dev
	refreshed.Addrs = []netip.AddrPort{a1, a2}
	refreshed.AddrStamps = map[netip.AddrPort]core.AddrStamp{
		a1: {FirstSeen: firstSeen, LastSeen: time.Now()},
	}
	add(refreshed)
	got = rosterDevice(t, mgr, peerID)
	if !got.AddrStamps[a1].FirstSeen.Equal(firstSeen) {
		t.Fatalf("a1 FirstSeen = %v, want %v (older wins)", got.AddrStamps[a1].FirstSeen, firstSeen)
	}
	if got.AddrStamps[a1].LastSeen.Before(lastSeen) {
		t.Fatalf("a1 LastSeen = %v, want >= %v (newer wins)", got.AddrStamps[a1].LastSeen, lastSeen)
	}
	if s := got.AddrStamps[a2]; s.FirstSeen.Before(before) || s.LastSeen.Before(before) {
		t.Fatalf("a2 stamp = %v, want stamped ~now (first sight)", s)
	}

	// Re-add without a2: its stamp is dropped with the address.
	dropped := dev
	dropped.Addrs = []netip.AddrPort{a1}
	dropped.AddrStamps = nil
	add(dropped)
	got = rosterDevice(t, mgr, peerID)
	if _, ok := got.AddrStamps[a2]; ok {
		t.Fatalf("a2 stamp survived its address being dropped: %v", got.AddrStamps)
	}
}

func rosterDevice(t *testing.T, s *FileStore, peer core.PeerID) core.Device {
	t.Helper()
	roster, err := s.Roster()
	if err != nil {
		t.Fatalf("Roster: %v", err)
	}
	for _, d := range roster {
		if d.PeerID == peer {
			return d
		}
	}
	t.Fatalf("peer %x not in roster", peer)
	return core.Device{}
}

// TestTouchAddrs (I5-E2, m4): a stamp-only refresh updates LastSeen
// without bumping the roster version (no membership change, no
// re-sign, no fan-out), and an unknown peer is refused.
func TestTouchAddrs(t *testing.T) {
	mgr := openTestStore(t)
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	peerID, _, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	addr := netip.MustParseAddrPort("10.0.0.4:4433")
	dev := core.Device{
		PeerID: peerID, Name: "laptop", Version: "0.1.0",
		Addrs: []netip.AddrPort{addr},
	}
	sig, err := SignDevice(root, dev)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	if err := mgr.AddDevice(dev, sig); err != nil {
		t.Fatalf("AddDevice: %v", err)
	}
	vBefore, err := mgr.RosterVersion()
	if err != nil {
		t.Fatalf("RosterVersion: %v", err)
	}
	now := time.Now().Add(time.Hour)
	if err := mgr.TouchAddrs(peerID, []netip.AddrPort{addr}, now); err != nil {
		t.Fatalf("TouchAddrs: %v", err)
	}
	got := rosterDevice(t, mgr, peerID)
	if !got.AddrStamps[addr].LastSeen.Equal(now) {
		t.Fatalf("LastSeen after touch = %v, want %v", got.AddrStamps[addr].LastSeen, now)
	}
	if vAfter, _ := mgr.RosterVersion(); vAfter != vBefore {
		t.Fatalf("roster version %d -> %d on a stamp-only touch, want unchanged", vBefore, vAfter)
	}
	other, _, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if err := mgr.TouchAddrs(other, []netip.AddrPort{addr}, now); err == nil {
		t.Fatal("TouchAddrs for an unknown peer must fail")
	}
	// Stamps survive a store reopen (roster.json round-trip, including
	// the netip.AddrPort map keys).
	s2, err := Open(mgr.dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got = rosterDevice(t, s2, peerID)
	if !got.AddrStamps[addr].LastSeen.Equal(now) {
		t.Fatalf("LastSeen after reopen = %v, want %v (stamps must persist)", got.AddrStamps[addr].LastSeen, now)
	}
}
