package identity

import (
	"net/netip"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// TestTouchDevice (I5-E, F1): refreshing a roster entry's LastSeen
// is a stamp-only write — the stamp moves to now and the roster
// version does not move. LastSeen lives outside the root signature,
// so a liveness-only refresh must not churn the version for the
// whole network; the stale-offline sweep reads exactly this stamp.
func TestTouchDevice(t *testing.T) {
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
	old := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	dev := core.Device{
		PeerID: peerID, Name: "laptop", Version: "0.1.0",
		Addrs: []netip.AddrPort{addr}, LastSeen: old, Online: true,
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
	now := time.Now()
	if err := mgr.TouchDevice(peerID, now); err != nil {
		t.Fatalf("TouchDevice: %v", err)
	}
	if v, err := mgr.RosterVersion(); err != nil || v != vBefore {
		t.Fatalf("RosterVersion after touch = %d (err %v), want unchanged %d", v, err, vBefore)
	}
	entry := func() core.Device {
		t.Helper()
		roster, err := mgr.Roster()
		if err != nil {
			t.Fatalf("Roster: %v", err)
		}
		for _, d := range roster {
			if d.PeerID == peerID {
				return d
			}
		}
		t.Fatalf("peer %x not in roster", peerID)
		return core.Device{}
	}()
	if entry.LastSeen.Before(old) || entry.LastSeen.After(now.Add(time.Second)) {
		t.Fatalf("LastSeen after touch = %v, want ~%v (was %v)", entry.LastSeen, now, old)
	}
	// A touch with an older time never moves the stamp backwards.
	if err := mgr.TouchDevice(peerID, old); err != nil {
		t.Fatalf("TouchDevice (older): %v", err)
	}
	roster, err := mgr.Roster()
	if err != nil {
		t.Fatalf("Roster: %v", err)
	}
	for _, d := range roster {
		if d.PeerID == peerID && d.LastSeen.Before(now.Add(-time.Minute)) {
			t.Fatalf("LastSeen moved backwards to %v after an older touch", d.LastSeen)
		}
	}
	// Unknown peers fail — the caller must not mistake a no-op for a touch.
	var unknown core.PeerID
	unknown[0] = 9
	if err := mgr.TouchDevice(unknown, now); err == nil {
		t.Fatal("TouchDevice for an unknown peer succeeded, want an error")
	}
}
