package relay

// Fault injection (I4-TASK §4, m6-multipath is the owning track).
// Each item has simulation evidence here; real-machine evidence
// (iptables DROP / stopping a daemon) is recorded in the track report,
// not in this file.
//
//   - single path disconnect: the Aggregate keeps serving after its
//     primary member is removed (transport package test).
//   - relay death: DialViaAny skips the dead relay and the roster
//     change removes it from the pool.
//   - roster change: Candidates track roster add/remove.
//   - clock jump: reachability adverts and probe-cache entries expire
//     when the injected clock jumps past their TTL.

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

func TestFaultRelayDeathSwitches(t *testing.T) {
	n := setupRelayNet(t)
	pool := n.pool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// relay1 is down (never listens), relay2 is up: DialViaAny must
	// skip the dead relay and establish via relay2.
	conn, won, err := pool.DialViaAny(ctx, n.devs["target"].PeerID)
	if err != nil {
		t.Fatalf("DialViaAny with relay1 dead: %v", err)
	}
	defer conn.Close()
	if won.Peer != n.devs["relay2"].PeerID {
		t.Fatalf("DialViaAny won via %x, want relay2 (relay1 is dead)", won.Peer)
	}
}

func TestFaultRosterChangeUpdatesPool(t *testing.T) {
	n := setupRelayNet(t)
	pool := n.pool(t)
	target := n.devs["target"].PeerID
	if got := len(pool.Candidates(target)); got != 2 {
		t.Fatalf("candidates before change = %d, want 2", got)
	}
	// Revoke relay1: the pool must stop offering it. (Revoke removes
	// the entry from the memStore roster and marks it revoked.)
	store := rosterStore(t, n.requester.self, n.requester.priv, n.root,
		n.devs["requester"], n.devs["relay1"], n.devs["relay2"], n.devs["target"])
	pool2 := NewPool(n.requester, store, n.requester.self)
	if err := store.Revoke(n.devs["relay1"].PeerID); err != nil {
		t.Fatalf("revoke relay1: %v", err)
	}
	cands := pool2.Candidates(target)
	if len(cands) != 1 || cands[0].Peer != n.devs["relay2"].PeerID {
		t.Fatalf("candidates after revoke = %v, want relay2 only", cands)
	}
	// Add a new relay: it appears in the pool.
	extra := newFakeTransport(t, n.hub)
	extraDev := core.Device{
		PeerID:   extra.self,
		Name:     "relay3",
		Addrs:    []netip.AddrPort{mustAddr("127.0.0.1:14454")},
		Caps:     map[string]string{"relay": "1"},
		Version:  Version,
		LastSeen: time.Now(),
		Online:   true,
	}
	sig, err := SignRosterEntry(n.root, extraDev)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddDevice(extraDev, sig); err != nil {
		t.Fatalf("add relay3: %v", err)
	}
	cands = pool2.Candidates(target)
	if len(cands) != 2 {
		t.Fatalf("candidates after add = %d, want 2 (relay2 + relay3)", len(cands))
	}
}

func TestFaultClockJumpExpiresState(t *testing.T) {
	// Reachability adverts expire on a jumped clock (R133 store).
	now := time.Now()
	reach := NewReachabilityStore()
	reach.Now = func() time.Time { return now }
	peer := mustPeerID(t)
	reach.Record(ReachabilityAdvert{Peer: peer, Addrs: []netip.AddrPort{mustAddr("10.0.0.9:4433")}, Via: "direct", At: now})
	if _, ok := reach.Get(peer); !ok {
		t.Fatal("advert missing before the jump")
	}
	now = now.Add(2 * time.Hour)
	if _, ok := reach.Get(peer); ok {
		t.Fatal("advert survived a 2h clock jump, want expiry")
	}
	// Probe-cache entries expire on a jumped clock (P1/P2 cache).
	n := setupRelayNet(t)
	pool := n.pool(t)
	cands := pool.Candidates(n.devs["target"].PeerID)
	var up RelayCandidate
	for _, c := range cands {
		if c.Peer == n.devs["relay2"].PeerID {
			up = c
		}
	}
	if _, err := pool.Probe(up); err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if _, ok := pool.ProbeCached(up); !ok {
		t.Fatal("probe cache missed immediately after probing")
	}
	pool.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if _, ok := pool.ProbeCached(up); ok {
		t.Fatal("probe cache survived a 2h clock jump, want staleness")
	}
	// Rendezvous entries expire on their TTL (same fault class).
	reg := NewRendezvousRegistry()
	reg.TTL = time.Minute
	reg.Register(peer, []netip.AddrPort{mustAddr("203.0.113.1:6000")})
	reg.mu.Lock()
	reg.expires[peer] = time.Now().Add(-time.Second) // simulate a jump past expiry
	reg.mu.Unlock()
	if _, ok := reg.Lookup(peer); ok {
		t.Fatal("rendezvous entry survived expiry, want absence")
	}
}
