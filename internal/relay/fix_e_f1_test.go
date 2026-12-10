package relay

import (
	"context"
	"crypto/ed25519"
	"net/netip"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
)

// TestMarkStaleOffline (I5-E, F1): the manager flips the Online flag
// of entries silent past OfflineAfter (10 minutes) and revives entries
// heard from again — transition-only, version-bumped, self never
// touched, non-managers no-op. The mirror of TestPruneStaleAddrs
// (I5-E2, m4), which prunes ADDRESSES after 30 days; this sweep flips
// the Online FLAG after 10 minutes of silence (liveness).
func TestMarkStaleOffline(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var self core.PeerID
	copy(self[:], pub)
	root := identity.RootKey{Public: ed25519.PublicKey(pub), Private: priv}
	store := newMemStore(self, priv, root)
	now := time.Now()
	fresh := now.Add(-time.Minute)                // heard from a minute ago: alive
	stale := now.Add(-OfflineAfter - time.Minute) // silent past the threshold: dead

	add := func(peer core.PeerID, name string, lastSeen time.Time, online bool) {
		t.Helper()
		d := core.Device{
			PeerID: peer, Name: core.NodeID(name), Version: "0.1.0",
			Addrs:    []netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:4433")},
			LastSeen: lastSeen, Online: online,
		}
		sig, err := SignRosterEntry(root, d)
		if err != nil {
			t.Fatalf("SignRosterEntry: %v", err)
		}
		if err := store.AddDevice(d, sig); err != nil {
			t.Fatalf("AddDevice: %v", err)
		}
	}
	peer := func(b byte) core.PeerID { var p core.PeerID; p[0] = b; return p }

	// Self (manager): stale LastSeen — never touched (online while the daemon runs).
	add(self, "mgr", stale, true)
	// Live member: fresh, online — stays.
	add(peer(1), "live", fresh, true)
	// Dead member: stale, online — flips offline.
	add(peer(2), "dead", stale, true)
	// Dead member, already offline — stays (no extra churn).
	add(peer(3), "dead-offline", stale, false)
	// Revived member: fresh, offline — flips back online.
	add(peer(4), "revived", fresh, false)
	// Never heard from (zero LastSeen), online — flips offline.
	add(peer(5), "never-seen", time.Time{}, true)

	vBefore := store.version
	changed, err := MarkStaleOffline(store, self, now)
	if err != nil {
		t.Fatalf("MarkStaleOffline: %v", err)
	}
	if changed != 3 {
		t.Fatalf("changed = %d, want 3 (dead + revived + never-seen)", changed)
	}
	if store.version <= vBefore {
		t.Fatalf("roster version %d, want a bump (an offline flip is a membership change)", store.version)
	}
	roster, err := store.Roster()
	if err != nil {
		t.Fatalf("Roster: %v", err)
	}
	byPeer := map[core.PeerID]core.Device{}
	for _, d := range roster {
		byPeer[d.PeerID] = d
	}
	if !byPeer[self].Online {
		t.Fatal("self flipped offline, want untouched (manager is online while it sweeps)")
	}
	if !byPeer[peer(1)].Online {
		t.Fatal("live member flipped offline, want online (heard from a minute ago)")
	}
	if byPeer[peer(2)].Online {
		t.Fatal("dead member still online, want offline (silent past OfflineAfter)")
	}
	if byPeer[peer(3)].Online {
		t.Fatal("dead-offline member flipped online, want offline (still silent)")
	}
	if !byPeer[peer(4)].Online {
		t.Fatal("revived member still offline, want online (heard from a minute ago)")
	}
	if byPeer[peer(5)].Online {
		t.Fatal("never-seen member still online, want offline (zero LastSeen)")
	}
	// Sweeping again immediately is a no-op: nothing left to flip.
	if changed, err := MarkStaleOffline(store, self, now); err != nil || changed != 0 {
		t.Fatalf("second sweep = (%d, %v), want (0, nil)", changed, err)
	}
	if store.version != vBefore+3 {
		t.Fatalf("roster version = %d, want exactly %d (one bump per flipped entry, no second-sweep churn)", store.version, vBefore+3)
	}
}

// TestMarkStaleOfflineNonManager: without the root private key the
// sweep is a no-op, not an error — members never rewrite the roster.
func TestMarkStaleOfflineNonManager(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var self core.PeerID
	copy(self[:], pub)
	// Root with no private half: a member's store.
	store := newMemStore(self, priv, identity.RootKey{Public: ed25519.PublicKey(pub)})
	now := time.Now()
	var dead core.PeerID
	dead[0] = 9
	d := core.Device{
		PeerID: dead, Name: "dead", Version: "0.1.0",
		Addrs:    []netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:4433")},
		LastSeen: now.Add(-2 * time.Hour), Online: true,
	}
	// Sign with the full root key; the store verifies against the
	// public half, which is all a member holds.
	sig, err := SignRosterEntry(identity.RootKey{Public: ed25519.PublicKey(pub), Private: priv}, d)
	if err != nil {
		t.Fatalf("SignRosterEntry: %v", err)
	}
	if err := store.AddDevice(d, sig); err != nil {
		t.Fatalf("AddDevice: %v", err)
	}
	if changed, err := MarkStaleOffline(store, self, now); err != nil || changed != 0 {
		t.Fatalf("non-manager sweep = (%d, %v), want (0, nil)", changed, err)
	}
	roster, _ := store.Roster()
	for _, e := range roster {
		if e.PeerID == dead && !e.Online {
			t.Fatal("non-manager sweep flipped an entry, want no-op")
		}
	}
}

// TestAnnounceNoOpRefreshesLastSeen (I5-E, F1): an unchanged
// re-announcement still proves the device is alive — the manager's
// entry LastSeen must advance even though the roster version does
// not move. Without this, a live member that never changes its
// addresses would look dead to the sweep within one threshold.
func TestAnnounceNoOpRefreshesLastSeen(t *testing.T) {
	n := setupSyncNet(t)
	ctx := context.Background()
	// Freeze A's entry LastSeen two hours ago on the manager.
	old := time.Now().Add(-2 * time.Hour)
	entry := managerEntry(t, n.mgrStore, n.memberATr.self)
	entry.LastSeen = old
	sig, err := SignRosterEntry(n.root, entry)
	if err != nil {
		t.Fatalf("SignRosterEntry: %v", err)
	}
	if err := n.mgrStore.AddDevice(entry, sig); err != nil {
		t.Fatalf("AddDevice: %v", err)
	}
	before := n.managerVersion(t)
	// Announcing the addresses the roster already holds: no write, no version bump.
	if _, err := AnnounceAddrs(ctx, n.memberATr, nil, n.mgrTr.self, []netip.AddrPort{n.mgrAddr}, []netip.AddrPort{n.memberAAddr}, n.memberATr.self, n.memberATr.priv); err != nil {
		t.Fatalf("AnnounceAddrs: %v", err)
	}
	if got := n.managerVersion(t); got != before {
		t.Fatalf("manager version = %d, want unchanged %d", got, before)
	}
	got := managerEntry(t, n.mgrStore, n.memberATr.self)
	if got.LastSeen.Before(old.Add(time.Hour)) {
		t.Fatalf("LastSeen after no-change announce = %v, want refreshed to ~now (was %v)", got.LastSeen, old)
	}
}

// TestSyncQueryRefreshesLastSeen (I5-E, F1): the cheapest periodic
// contact — a version query — is the heartbeat the sweep reads. A
// member that queries the manager must have its entry LastSeen
// advanced on the manager, even though no roster pull happens.
func TestSyncQueryRefreshesLastSeen(t *testing.T) {
	n := setupSyncNet(t)
	ctx := context.Background()
	old := time.Now().Add(-2 * time.Hour)
	entry := managerEntry(t, n.mgrStore, n.memberATr.self)
	entry.LastSeen = old
	sig, err := SignRosterEntry(n.root, entry)
	if err != nil {
		t.Fatalf("SignRosterEntry: %v", err)
	}
	if err := n.mgrStore.AddDevice(entry, sig); err != nil {
		t.Fatalf("AddDevice: %v", err)
	}
	if _, _, err := FetchManagerVersions(ctx, n.memberATr, nil, n.mgrTr.self, []netip.AddrPort{n.mgrAddr}); err != nil {
		t.Fatalf("FetchManagerVersions: %v", err)
	}
	got := managerEntry(t, n.mgrStore, n.memberATr.self)
	if got.LastSeen.Before(old.Add(time.Hour)) {
		t.Fatalf("LastSeen after version query = %v, want refreshed to ~now (was %v)", got.LastSeen, old)
	}
}
