package identity

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// TestTouchAddrsSkipsUnlistedAddresses (review m-E2): an address
// that is not in the entry's Addrs list gets no stamp — stamping it
// would leave an orphan stamp that survives until the next full
// entry write. Listed addresses still refresh, and unknown peers
// still fail.
func TestTouchAddrsSkipsUnlistedAddresses(t *testing.T) {
	mgr := openTestStore(t)
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	peerID, _, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	listed := netip.MustParseAddrPort("10.0.0.4:4433")
	unlisted := netip.MustParseAddrPort("10.0.0.5:4433")
	dev := core.Device{
		PeerID: peerID, Name: "laptop", Version: "0.1.0",
		Addrs: []netip.AddrPort{listed},
	}
	sig, err := SignDevice(root, dev)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	if err := mgr.AddDevice(dev, sig); err != nil {
		t.Fatalf("AddDevice: %v", err)
	}
	now := time.Now().Add(time.Hour)
	if err := mgr.TouchAddrs(peerID, []netip.AddrPort{listed, unlisted}, now); err != nil {
		t.Fatalf("TouchAddrs: %v", err)
	}
	got := rosterDevice(t, mgr, peerID)
	if !got.AddrStamps[listed].LastSeen.Equal(now) {
		t.Fatalf("listed LastSeen = %v, want %v", got.AddrStamps[listed].LastSeen, now)
	}
	if _, ok := got.AddrStamps[unlisted]; ok {
		t.Fatal("unlisted address got a stamp, want none (orphan stamps must not be minted)")
	}
}

// TestFlipOnlineIfStale (review M-E1): the compare-and-swap behind
// the stale-offline sweep. It flips the flag only when the STORED
// LastSeen still implies the flip, verifies the caller's signature
// against the stored entry, and never rolls LastSeen backwards.
func TestFlipOnlineIfStale(t *testing.T) {
	mgr := openTestStore(t)
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	now := time.Now()
	stale := now.Add(-time.Hour)
	peerID, _, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	addr := netip.MustParseAddrPort("10.0.0.4:4433")
	dev := core.Device{
		PeerID: peerID, Name: "laptop", Version: "0.1.0",
		Addrs: []netip.AddrPort{addr}, LastSeen: stale, Online: true,
	}
	sig, err := SignDevice(root, dev)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	if err := mgr.AddDevice(dev, sig); err != nil {
		t.Fatalf("AddDevice: %v", err)
	}
	vBefore, _ := mgr.RosterVersion()

	// Stale + online: the flip lands, version bumps.
	flipped := dev
	flipped.Online = false
	sigFlip, err := SignDevice(root, flipped)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	ok, err := mgr.FlipOnlineIfStale(peerID, now, 10*time.Minute, sigFlip)
	if err != nil || !ok {
		t.Fatalf("FlipOnlineIfStale = (%v, %v), want (true, nil)", ok, err)
	}
	got := rosterDevice(t, mgr, peerID)
	if got.Online {
		t.Fatal("entry still online after the flip, want offline")
	}
	if vAfter, _ := mgr.RosterVersion(); vAfter != vBefore+1 {
		t.Fatalf("roster version = %d, want %d (one bump per flip)", vAfter, vBefore+1)
	}

	// Calling again is a no-op: already in the implied state.
	if ok, err := mgr.FlipOnlineIfStale(peerID, now, 10*time.Minute, sigFlip); err != nil || ok {
		t.Fatalf("second FlipOnlineIfStale = (%v, %v), want (false, nil)", ok, err)
	}

	// Revive: a heartbeat after the flip means the stored LastSeen
	// is fresh, so the next CAS flips the flag back online.
	if err := mgr.TouchDevice(peerID, now); err != nil {
		t.Fatalf("TouchDevice: %v", err)
	}
	revived := rosterDevice(t, mgr, peerID)
	revived.Online = true
	sigRevive, err := SignDevice(root, revived)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	ok, err = mgr.FlipOnlineIfStale(peerID, now, 10*time.Minute, sigRevive)
	if err != nil || !ok {
		t.Fatalf("FlipOnlineIfStale (revive) = (%v, %v), want (true, nil)", ok, err)
	}
	if got := rosterDevice(t, mgr, peerID); !got.Online {
		t.Fatal("revived member still offline, want online")
	}

	// The race (review M-E1): a second member, stale + online. The
	// caller reads the snapshot and signs the flip to offline; a
	// heartbeat lands before the CAS. The CAS must see the fresh
	// LastSeen, flip nothing, and leave LastSeen at now — never
	// roll it back to the snapshot.
	peer2, _, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	dev2 := core.Device{
		PeerID: peer2, Name: "phone", Version: "0.1.0",
		Addrs: []netip.AddrPort{addr}, LastSeen: stale, Online: true,
	}
	sig2, err := SignDevice(root, dev2)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	if err := mgr.AddDevice(dev2, sig2); err != nil {
		t.Fatalf("AddDevice: %v", err)
	}
	snapshot := rosterDevice(t, mgr, peer2)
	snapshot.Online = false
	sigStaleFlip, err := SignDevice(root, snapshot)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	if err := mgr.TouchDevice(peer2, now); err != nil {
		t.Fatalf("TouchDevice: %v", err)
	}
	ok, err = mgr.FlipOnlineIfStale(peer2, now, 10*time.Minute, sigStaleFlip)
	if err != nil || ok {
		t.Fatalf("FlipOnlineIfStale after heartbeat = (%v, %v), want (false, nil)", ok, err)
	}
	got = rosterDevice(t, mgr, peer2)
	if !got.Online {
		t.Fatal("live member flipped offline by a stale snapshot, want online")
	}
	if !got.LastSeen.Equal(now) {
		t.Fatalf("LastSeen = %v, want %v (a stale write must never roll it back)", got.LastSeen, now)
	}

	// Signature over different signed fields (a re-announce moved
	// the addresses): the flip is refused as stale.
	other := netip.MustParseAddrPort("10.0.0.6:4433")
	moved := rosterDevice(t, mgr, peer2)
	moved.Addrs = []netip.AddrPort{other}
	sigMoved, err := SignDevice(root, moved)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	if err := mgr.AddDevice(moved, sigMoved); err != nil {
		t.Fatalf("AddDevice (re-announce): %v", err)
	}
	// Backdate LastSeen so the flip is attempted again, then sign
	// over the OLD address list: stored and signed entries disagree.
	staleAgain := rosterDevice(t, mgr, peer2)
	staleAgain.LastSeen = stale
	sigStale, err := SignDevice(root, staleAgain)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	if err := mgr.AddDevice(staleAgain, sigStale); err != nil {
		t.Fatalf("AddDevice (backdate): %v", err)
	}
	wrongSig, err := SignDevice(root, core.Device{
		PeerID: peer2, Name: "phone", Version: "0.1.0",
		Addrs: []netip.AddrPort{addr}, LastSeen: stale, Online: false,
	})
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	if _, err := mgr.FlipOnlineIfStale(peer2, now, 10*time.Minute, wrongSig); !errors.Is(err, ErrStaleEntry) {
		t.Fatalf("FlipOnlineIfStale with a signature over moved addresses = %v, want ErrStaleEntry", err)
	}

	// Unknown peer fails.
	unknown, _, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := mgr.FlipOnlineIfStale(unknown, now, 10*time.Minute, sigFlip); !errors.Is(err, ErrNotInRoster) {
		t.Fatalf("FlipOnlineIfStale for an unknown peer = %v, want ErrNotInRoster", err)
	}
}

// TestPruneAddrsIfStale (review M-E1): the compare-and-swap behind
// the address pruning. It drops only addresses whose STORED stamps
// are still stale, refuses a signature over moved addresses, and is
// a no-op when nothing is stale.
func TestPruneAddrsIfStale(t *testing.T) {
	mgr := openTestStore(t)
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	now := time.Now()
	old := now.Add(-40 * 24 * time.Hour)
	addrA := netip.MustParseAddrPort("10.0.0.1:4435")
	addrB := netip.MustParseAddrPort("10.0.0.1:4436")
	peerID, _, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	stamp := func(when time.Time) core.AddrStamp { return core.AddrStamp{FirstSeen: when, LastSeen: when} }
	dev := core.Device{
		PeerID: peerID, Name: "laptop", Version: "0.1.0",
		Addrs: []netip.AddrPort{addrA, addrB},
		AddrStamps: map[netip.AddrPort]core.AddrStamp{
			addrA: stamp(old), addrB: stamp(old),
		},
		LastSeen: old, Online: true,
	}
	sig, err := SignDevice(root, dev)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	if err := mgr.AddDevice(dev, sig); err != nil {
		t.Fatalf("AddDevice: %v", err)
	}
	ttl := 30 * 24 * time.Hour

	// Both stale: the prune drops both, signed over the pruned entry.
	prunedDev := dev
	prunedDev.Addrs = nil
	prunedDev.AddrStamps = map[netip.AddrPort]core.AddrStamp{}
	sigPruned, err := SignDevice(root, prunedDev)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	n, err := mgr.PruneAddrsIfStale(peerID, now, ttl, sigPruned)
	if err != nil || n != 2 {
		t.Fatalf("PruneAddrsIfStale = (%d, %v), want (2, nil)", n, err)
	}
	if got := rosterDevice(t, mgr, peerID); len(got.Addrs) != 0 {
		t.Fatalf("addrs after prune = %v, want none", got.Addrs)
	}
	// Pruning again is a no-op.
	if n, err := mgr.PruneAddrsIfStale(peerID, now, ttl, sigPruned); err != nil || n != 0 {
		t.Fatalf("second PruneAddrsIfStale = (%d, %v), want (0, nil)", n, err)
	}

	// A stamp refreshed between the caller's read and the CAS: the
	// recomputed decision keeps the fresh address, and the signature
	// over the caller's (stale) kept list no longer covers the
	// entry that would be written — refused as stale.
	peer2, _, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	dev2 := core.Device{
		PeerID: peer2, Name: "phone", Version: "0.1.0",
		Addrs: []netip.AddrPort{addrA, addrB},
		AddrStamps: map[netip.AddrPort]core.AddrStamp{
			addrA: stamp(old), addrB: stamp(old),
		},
		LastSeen: old, Online: true,
	}
	sig2, err := SignDevice(root, dev2)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	if err := mgr.AddDevice(dev2, sig2); err != nil {
		t.Fatalf("AddDevice: %v", err)
	}
	prunedDev2 := dev2
	prunedDev2.Addrs = nil
	prunedDev2.AddrStamps = map[netip.AddrPort]core.AddrStamp{}
	sigPruned2, err := SignDevice(root, prunedDev2)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	if err := mgr.TouchAddrs(peer2, []netip.AddrPort{addrA}, now); err != nil {
		t.Fatalf("TouchAddrs: %v", err)
	}
	if _, err := mgr.PruneAddrsIfStale(peer2, now, ttl, sigPruned2); !errors.Is(err, ErrStaleEntry) {
		t.Fatalf("PruneAddrsIfStale after a stamp refresh = %v, want ErrStaleEntry", err)
	}
	// Re-sign over the fresh decision (keep A, drop B) and retry: it lands.
	keptDev2 := dev2
	keptDev2.Addrs = []netip.AddrPort{addrA}
	keptDev2.AddrStamps = map[netip.AddrPort]core.AddrStamp{addrA: stamp(now)}
	sigKept2, err := SignDevice(root, keptDev2)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	n, err = mgr.PruneAddrsIfStale(peer2, now, ttl, sigKept2)
	if err != nil || n != 1 {
		t.Fatalf("PruneAddrsIfStale retry = (%d, %v), want (1, nil)", n, err)
	}
	if got := rosterDevice(t, mgr, peer2); len(got.Addrs) != 1 || got.Addrs[0] != addrA {
		t.Fatalf("addrs after retry = %v, want only the refreshed one", got.Addrs)
	}
}
