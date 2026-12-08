package identity

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/medivhc/nexus-go/internal/core"
)

// joinFixture builds a manager store and a joined member store (real
// FileStores in temp dirs), returning the manager, its root key, the
// member, and the member's device record.
func joinFixture(t *testing.T) (*FileStore, RootKey, *FileStore, core.Device) {
	t.Helper()
	mgr := openTestStore(t)
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	member := openTestStore(t)
	memberID, _ := member.Self()
	dev := core.Device{PeerID: memberID, Name: "laptop", Version: "0.1.0"}
	sig, err := SignDevice(root, dev)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	if err := mgr.AddDevice(dev, sig); err != nil {
		t.Fatalf("AddDevice: %v", err)
	}
	roster, err := mgr.Roster()
	if err != nil {
		t.Fatalf("Roster: %v", err)
	}
	version, err := mgr.RosterVersion()
	if err != nil {
		t.Fatalf("RosterVersion: %v", err)
	}
	entry := RosterEntry{Self: dev, Root: root.Public, Roster: roster, Version: version}
	if err := member.ApplyJoinResult(entry); err != nil {
		t.Fatalf("ApplyJoinResult: %v", err)
	}
	return mgr, root, member, dev
}

// TestManagerRecordRoundTrip: Manager on a fresh store is ErrNoManager;
// SetManager persists the record and it survives reopening the store.
func TestManagerRecordRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := s.Manager(); !errors.Is(err, ErrNoManager) {
		t.Fatalf("Manager on fresh store = %v, want ErrNoManager", err)
	}
	peer := core.PeerID{1, 2, 3}
	addrs := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:14500")}
	if err := s.SetManager(peer, addrs); err != nil {
		t.Fatalf("SetManager: %v", err)
	}
	rec, err := s.Manager()
	if err != nil {
		t.Fatalf("Manager: %v", err)
	}
	if rec.Peer != peer || len(rec.Addrs) != 1 || rec.Addrs[0] != addrs[0] {
		t.Fatalf("Manager = %+v, want peer %x addrs %v", rec, peer, addrs)
	}
	// Reopen the same directory: the record is on disk, not in memory.
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	rec2, err := s2.Manager()
	if err != nil {
		t.Fatalf("Manager after reopen: %v", err)
	}
	if rec2.Peer != peer || len(rec2.Addrs) != 1 || rec2.Addrs[0] != addrs[0] {
		t.Fatalf("Manager after reopen = %+v, want peer %x addrs %v", rec2, peer, addrs)
	}
}

// TestApplySyncedRosterRefusesOlderVersion: a sync that would roll the
// roster back is refused and the local version is untouched.
func TestApplySyncedRosterRefusesOlderVersion(t *testing.T) {
	mgr, root, member, dev := joinFixture(t)
	_ = mgr
	version, err := member.RosterVersion()
	if err != nil {
		t.Fatalf("RosterVersion: %v", err)
	}
	if version != 2 {
		t.Fatalf("member version = %d, want 2 (manager + member)", version)
	}
	roster, _ := mgr.Roster()
	old := RosterEntry{Self: dev, Root: root.Public, Roster: roster, Version: version - 1}
	if err := member.ApplySyncedRoster(old, nil); err == nil {
		t.Fatal("ApplySyncedRoster with an older version succeeded, want refusal")
	} else if !strings.Contains(err.Error(), "older") {
		t.Fatalf("error = %v, want an 'older version' refusal", err)
	}
	after, _ := member.RosterVersion()
	if after != version {
		t.Fatalf("version after refused sync = %d, want %d", after, version)
	}
}

// TestApplySyncedRosterRefusesOtherRoot: a sync carrying another
// network's root public key is refused (no silent network switch).
func TestApplySyncedRosterRefusesOtherRoot(t *testing.T) {
	mgr, root, member, dev := joinFixture(t)
	_ = mgr
	other := openTestStore(t)
	root2, err := other.InitAsManager()
	if err != nil {
		t.Fatalf("second InitAsManager: %v", err)
	}
	roster, _ := mgr.Roster()
	entry := RosterEntry{Self: dev, Root: root2.Public, Roster: roster, Version: 3}
	if err := member.ApplySyncedRoster(entry, nil); err == nil {
		t.Fatal("ApplySyncedRoster with another root succeeded, want refusal")
	} else if !strings.Contains(err.Error(), "different network") {
		t.Fatalf("error = %v, want a 'different network' refusal", err)
	}
	// The original root is still in place.
	pub, err := member.RootPublic()
	if err != nil {
		t.Fatalf("RootPublic: %v", err)
	}
	if string(pub) != string(root.Public) {
		t.Fatal("root public key changed after a refused sync")
	}
}

// TestApplySyncedRosterMergesRevoked: revocation is permanent — a sync
// keeps locally recorded revocations and adds the manager's, it never
// drops either side.
func TestApplySyncedRosterMergesRevoked(t *testing.T) {
	mgr, root, member, dev := joinFixture(t)
	// Locally revoke X (a peer the member recorded itself).
	xStore := openTestStore(t)
	xID, _ := xStore.Self()
	if err := member.Revoke(xID); err != nil {
		t.Fatalf("local Revoke: %v", err)
	}
	// The manager revokes Y, bumping its version to 3.
	yStore := openTestStore(t)
	yID, _ := yStore.Self()
	if err := mgr.Revoke(yID); err != nil {
		t.Fatalf("manager Revoke: %v", err)
	}
	roster, _ := mgr.Roster()
	version, _ := mgr.RosterVersion()
	if version != 3 {
		t.Fatalf("manager version = %d, want 3", version)
	}
	mgrRevoked, err := mgr.Revoked()
	if err != nil {
		t.Fatalf("manager Revoked: %v", err)
	}
	entry := RosterEntry{Self: dev, Root: root.Public, Roster: roster, Version: version}
	if err := member.ApplySyncedRoster(entry, mgrRevoked); err != nil {
		t.Fatalf("ApplySyncedRoster: %v", err)
	}
	if v, _ := member.RosterVersion(); v != 3 {
		t.Fatalf("member version = %d, want 3", v)
	}
	if !member.IsRevoked(xID) {
		t.Fatal("locally revoked X was dropped by the sync")
	}
	if !member.IsRevoked(yID) {
		t.Fatal("manager-revoked Y did not land on the member")
	}
	revoked, err := member.Revoked()
	if err != nil {
		t.Fatalf("Revoked: %v", err)
	}
	if len(revoked) != 2 {
		t.Fatalf("revoked list has %d entries, want 2 (X and Y)", len(revoked))
	}
}
