package relay

import (
	"crypto/ed25519"
	"net/netip"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
)

// TestPruneStaleAddrs (I5-E2, m4): the manager drops addresses
// un-re-announced past StaleAddrTTL, and only for members that have
// not re-announced in TTL either. A member that re-announced
// recently keeps even old-stamped addresses (its announce refreshed
// them — the stamp just predates the refresh path); an unstamped
// address counts as last seen with its entry; the manager's own
// entry is never pruned; and a non-manager prunes nothing.
func TestPruneStaleAddrs(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var self core.PeerID
	copy(self[:], pub)
	root := identity.RootKey{Public: ed25519.PublicKey(pub), Private: priv}
	store := newMemStore(self, priv, root)
	now := time.Now()
	old := now.Add(-40 * 24 * time.Hour) // past the 30-day TTL

	add := func(peer core.PeerID, name string, lastSeen time.Time, addrs []netip.AddrPort, stamps map[netip.AddrPort]core.AddrStamp) {
		t.Helper()
		d := core.Device{
			PeerID: peer, Name: core.NodeID(name), Version: "0.1.0",
			Addrs: addrs, AddrStamps: stamps, LastSeen: lastSeen, Online: true,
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
	a := func(port int) netip.AddrPort { return netip.MustParseAddrPort("10.0.0.1:" + itoa(port)) }
	stamp := func(when time.Time) core.AddrStamp { return core.AddrStamp{FirstSeen: when, LastSeen: when} }

	// Self (manager): old stamps, old LastSeen — never pruned.
	add(self, "mgr", old, []netip.AddrPort{a(4433)}, map[netip.AddrPort]core.AddrStamp{a(4433): stamp(old)})
	// Live member: re-announced recently (LastSeen fresh), so its
	// old-stamped addresses are kept.
	add(peer(1), "live", now, []netip.AddrPort{a(4434)}, map[netip.AddrPort]core.AddrStamp{a(4434): stamp(old)})
	// Dead member: both addresses old-stamped, LastSeen old — both pruned.
	add(peer(2), "dead", old, []netip.AddrPort{a(4435), a(4436)},
		map[netip.AddrPort]core.AddrStamp{a(4435): stamp(old), a(4436): stamp(old)})
	// Dead member, pre-timestamp entry (no stamps): last seen with
	// the entry, i.e. old — pruned.
	add(peer(3), "dead-unstamped", old, []netip.AddrPort{a(4437), a(4438)}, nil)
	// Dead member, one address fresh-stamped (kept), one old (pruned).
	add(peer(4), "dead-partial", old, []netip.AddrPort{a(4439), a(4440)},
		map[netip.AddrPort]core.AddrStamp{a(4439): stamp(now), a(4440): stamp(old)})

	vBefore := store.version
	pruned, err := PruneStaleAddrs(store, self, now)
	if err != nil {
		t.Fatalf("PruneStaleAddrs: %v", err)
	}
	if pruned != 5 {
		t.Fatalf("pruned = %d, want 5 (2 dead + 2 dead-unstamped + 1 dead-partial)", pruned)
	}
	if store.version <= vBefore {
		t.Fatalf("roster version %d, want a bump (pruning is a membership change)", store.version)
	}
	roster, err := store.Roster()
	if err != nil {
		t.Fatalf("Roster: %v", err)
	}
	byPeer := map[core.PeerID]core.Device{}
	for _, d := range roster {
		byPeer[d.PeerID] = d
	}
	if got := len(byPeer[self].Addrs); got != 1 {
		t.Fatalf("self addrs = %d, want 1 (never pruned)", got)
	}
	if got := len(byPeer[peer(1)].Addrs); got != 1 {
		t.Fatalf("live addrs = %d, want 1 (recently re-announced)", got)
	}
	if got := len(byPeer[peer(2)].Addrs); got != 0 {
		t.Fatalf("dead addrs = %d, want 0", got)
	}
	if got := len(byPeer[peer(3)].Addrs); got != 0 {
		t.Fatalf("dead-unstamped addrs = %d, want 0", got)
	}
	if got := byPeer[peer(4)].Addrs; len(got) != 1 || got[0] != a(4439) {
		t.Fatalf("dead-partial addrs = %v, want only the fresh-stamped one", got)
	}
	// Pruning again immediately is a no-op: nothing left is stale.
	if pruned, err := PruneStaleAddrs(store, self, now); err != nil || pruned != 0 {
		t.Fatalf("second prune = (%d, %v), want (0, nil)", pruned, err)
	}
}

// TestPruneStaleAddrsNonManager: without the root private key the
// prune is a no-op, not an error — members never rewrite the roster.
func TestPruneStaleAddrsNonManager(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var self core.PeerID
	copy(self[:], pub)
	// Root with no private half: a member's store.
	store := newMemStore(self, priv, identity.RootKey{Public: ed25519.PublicKey(pub)})
	now := time.Now()
	old := now.Add(-40 * 24 * time.Hour)
	var dead core.PeerID
	dead[0] = 9
	d := core.Device{
		PeerID: dead, Name: "dead", Version: "0.1.0",
		Addrs:    []netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:4433")},
		LastSeen: old, Online: true,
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
	if pruned, err := PruneStaleAddrs(store, self, now); err != nil || pruned != 0 {
		t.Fatalf("non-manager prune = (%d, %v), want (0, nil)", pruned, err)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
