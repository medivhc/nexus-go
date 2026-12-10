package relay

import (
	"crypto/ed25519"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
)

// The production store implements the CAS extensions (compile-time
// guard: if FileStore ever drops one, the sweeps silently fall back
// to the racy read-then-AddDevice path — the build must fail first).
var (
	_ StaleOnlineFlipper = (*identity.FileStore)(nil)
	_ StaleAddrPruner    = (*identity.FileStore)(nil)
)

// TestMarkStaleOfflineRaceWithHeartbeat (review M-E1): a heartbeat
// racing the sweep must never get a live member marked offline, and
// LastSeen must never roll back. The test runs the touch and the
// sweep concurrently, then sweeps once more sequentially: in every
// schedule the member ends online with a fresh LastSeen — the second
// sweep revives a member the first sweep legitimately flipped
// before the heartbeat landed, while a clobbered LastSeen (the old
// bug) would leave it offline and stale forever.
func TestMarkStaleOfflineRaceWithHeartbeat(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var self core.PeerID
	copy(self[:], pub)
	root := identity.RootKey{Public: ed25519.PublicKey(pub), Private: priv}
	store := newMemStore(self, priv, root)
	now := time.Now()
	stale := now.Add(-time.Hour)
	var peer core.PeerID
	peer[0] = 1
	addr := netip.MustParseAddrPort("10.0.0.1:4433")

	reset := func() {
		t.Helper()
		d := core.Device{
			PeerID: peer, Name: "live", Version: "0.1.0",
			Addrs: []netip.AddrPort{addr}, LastSeen: stale, Online: true,
		}
		sig, err := SignRosterEntry(root, d)
		if err != nil {
			t.Fatalf("SignRosterEntry: %v", err)
		}
		if err := store.AddDevice(d, sig); err != nil {
			t.Fatalf("AddDevice: %v", err)
		}
	}
	entry := func() core.Device {
		t.Helper()
		roster, err := store.Roster()
		if err != nil {
			t.Fatalf("Roster: %v", err)
		}
		for _, d := range roster {
			if d.PeerID == peer {
				return d
			}
		}
		t.Fatalf("member missing from roster")
		return core.Device{}
	}

	const iterations = 200
	for i := 0; i < iterations; i++ {
		reset()
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_ = store.TouchDevice(peer, now)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, _ = MarkStaleOffline(store, self, now)
		}()
		close(start)
		wg.Wait()
		// Second sweep, sequential: revives a member the first
		// sweep flipped before the heartbeat landed; a no-op when
		// the heartbeat won the race.
		if _, err := MarkStaleOffline(store, self, now); err != nil {
			t.Fatalf("iteration %d: second sweep: %v", i, err)
		}
		got := entry()
		if !got.Online {
			t.Fatalf("iteration %d: member offline after heartbeat + sweep, want online", i)
		}
		if !got.LastSeen.Equal(now) {
			t.Fatalf("iteration %d: LastSeen = %v, want %v (a stale write must never roll it back)", i, got.LastSeen, now)
		}
	}
}

// staleSnapshotStore wraps a memStore but serves Roster() from a
// frozen snapshot taken before the test moved the entry: the sweep
// decides from stale data while the store underneath is fresh — the
// exact interleaving the CAS must survive, without any timing
// dependence. The CAS methods delegate to the inner store.
type staleSnapshotStore struct {
	*memStore
	snapshot []core.Device
}

func (s *staleSnapshotStore) Roster() ([]core.Device, error) {
	return append([]core.Device(nil), s.snapshot...), nil
}

// TestMarkStaleOfflineSkipsChangedEntry (review M-E1): when the
// stored entry moved after the sweep's read, the flip is skipped
// this tick (no error, no flip) — whether the move was a heartbeat
// (fresh LastSeen) or a re-announce (moved addresses, signature no
// longer covers the entry).
func TestMarkStaleOfflineSkipsChangedEntry(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var self core.PeerID
	copy(self[:], pub)
	root := identity.RootKey{Public: ed25519.PublicKey(pub), Private: priv}
	now := time.Now()
	stale := now.Add(-time.Hour)
	addr := netip.MustParseAddrPort("10.0.0.1:4433")
	other := netip.MustParseAddrPort("10.0.0.2:4433")

	setup := func(peer core.PeerID) (*memStore, []core.Device) {
		t.Helper()
		store := newMemStore(self, priv, root)
		d := core.Device{
			PeerID: peer, Name: "m", Version: "0.1.0",
			Addrs: []netip.AddrPort{addr}, LastSeen: stale, Online: true,
		}
		sig, err := SignRosterEntry(root, d)
		if err != nil {
			t.Fatalf("SignRosterEntry: %v", err)
		}
		if err := store.AddDevice(d, sig); err != nil {
			t.Fatalf("AddDevice: %v", err)
		}
		snapshot, err := store.Roster()
		if err != nil {
			t.Fatalf("Roster: %v", err)
		}
		return store, snapshot
	}
	entryOf := func(store *memStore, peer core.PeerID) core.Device {
		t.Helper()
		roster, err := store.Roster()
		if err != nil {
			t.Fatalf("Roster: %v", err)
		}
		for _, d := range roster {
			if d.PeerID == peer {
				return d
			}
		}
		t.Fatalf("member missing from roster")
		return core.Device{}
	}

	// Case 1: a heartbeat refreshed LastSeen after the snapshot.
	var peer1 core.PeerID
	peer1[0] = 1
	store1, snap1 := setup(peer1)
	if err := store1.TouchDevice(peer1, now); err != nil {
		t.Fatalf("TouchDevice: %v", err)
	}
	wrapped1 := &staleSnapshotStore{memStore: store1, snapshot: snap1}
	changed, err := MarkStaleOffline(wrapped1, self, now)
	if err != nil || changed != 0 {
		t.Fatalf("sweep after heartbeat = (%d, %v), want (0, nil)", changed, err)
	}
	got := entryOf(store1, peer1)
	if !got.Online || !got.LastSeen.Equal(now) {
		t.Fatalf("member after skipped flip = online=%v LastSeen=%v, want online=true LastSeen=%v", got.Online, got.LastSeen, now)
	}

	// Case 2: a re-announce moved the addresses after the snapshot.
	var peer2 core.PeerID
	peer2[0] = 2
	store2, snap2 := setup(peer2)
	moved := entryOf(store2, peer2)
	moved.Addrs = []netip.AddrPort{other}
	sigMoved, err := SignRosterEntry(root, moved)
	if err != nil {
		t.Fatalf("SignRosterEntry: %v", err)
	}
	if err := store2.AddDevice(moved, sigMoved); err != nil {
		t.Fatalf("AddDevice (re-announce): %v", err)
	}
	wrapped2 := &staleSnapshotStore{memStore: store2, snapshot: snap2}
	changed, err = MarkStaleOffline(wrapped2, self, now)
	if err != nil || changed != 0 {
		t.Fatalf("sweep after re-announce = (%d, %v), want (0, nil)", changed, err)
	}
	got = entryOf(store2, peer2)
	if !got.Online || len(got.Addrs) != 1 || got.Addrs[0] != other {
		t.Fatalf("member after skipped flip = online=%v addrs=%v, want online=true addrs=[%v]", got.Online, got.Addrs, other)
	}
}

// TestPruneStaleAddrsSkipsChangedEntry (review M-E1): when a stamp
// was refreshed after the sweep's read, the prune is skipped this
// tick (no error, nothing dropped) — the refreshed address must
// survive even though the snapshot says it is stale.
func TestPruneStaleAddrsSkipsChangedEntry(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var self core.PeerID
	copy(self[:], pub)
	root := identity.RootKey{Public: ed25519.PublicKey(pub), Private: priv}
	store := newMemStore(self, priv, root)
	now := time.Now()
	old := now.Add(-40 * 24 * time.Hour)
	a := netip.MustParseAddrPort("10.0.0.1:4435")
	b := netip.MustParseAddrPort("10.0.0.1:4436")
	stamp := func(when time.Time) core.AddrStamp { return core.AddrStamp{FirstSeen: when, LastSeen: when} }
	var peer core.PeerID
	peer[0] = 1
	d := core.Device{
		PeerID: peer, Name: "m", Version: "0.1.0",
		Addrs: []netip.AddrPort{a, b},
		AddrStamps: map[netip.AddrPort]core.AddrStamp{
			a: stamp(old), b: stamp(old),
		},
		LastSeen: old, Online: true,
	}
	sig, err := SignRosterEntry(root, d)
	if err != nil {
		t.Fatalf("SignRosterEntry: %v", err)
	}
	if err := store.AddDevice(d, sig); err != nil {
		t.Fatalf("AddDevice: %v", err)
	}
	snapshot, err := store.Roster()
	if err != nil {
		t.Fatalf("Roster: %v", err)
	}
	// A refreshes after the snapshot (re-announced with a fresh
	// stamp; the memStore has no TouchAddrs, so the refresh comes
	// through a full entry write, like a real announce).
	refreshed := d
	refreshed.AddrStamps = map[netip.AddrPort]core.AddrStamp{
		a: stamp(now), b: stamp(old),
	}
	sigRefreshed, err := SignRosterEntry(root, refreshed)
	if err != nil {
		t.Fatalf("SignRosterEntry: %v", err)
	}
	if err := store.AddDevice(refreshed, sigRefreshed); err != nil {
		t.Fatalf("AddDevice (refresh): %v", err)
	}
	wrapped := &staleSnapshotStore{memStore: store, snapshot: snapshot}
	pruned, err := PruneStaleAddrs(wrapped, self, now)
	if err != nil || pruned != 0 {
		t.Fatalf("prune after stamp refresh = (%d, %v), want (0, nil)", pruned, err)
	}
	roster, err := store.Roster()
	if err != nil {
		t.Fatalf("Roster: %v", err)
	}
	for _, e := range roster {
		if e.PeerID != peer {
			continue
		}
		if len(e.Addrs) != 2 {
			t.Fatalf("addrs after skipped prune = %v, want both (the refreshed one must survive)", e.Addrs)
		}
		if !e.AddrStamps[a].LastSeen.Equal(now) {
			t.Fatalf("stamp of refreshed address = %v, want %v", e.AddrStamps[a].LastSeen, now)
		}
	}
}
