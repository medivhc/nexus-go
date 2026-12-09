package identity

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/medivhc/nexus-go/internal/core"
)

func openTestStore(t *testing.T) *FileStore {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return s
}

func TestStoreSelfIsStableAndPrivate(t *testing.T) {
	dir := t.TempDir()
	s1, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	id1, key1 := s1.Self()
	if len(key1) == 0 {
		t.Fatal("Self returned an empty private key")
	}
	// Reopen: same identity must come back.
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	id2, _ := s2.Self()
	if id1 != id2 {
		t.Fatalf("identity changed across reopen: %x vs %x", id1, id2)
	}
	// identity.key must be 0600.
	st, err := os.Stat(filepath.Join(dir, "identity.key"))
	if err != nil {
		t.Fatalf("stat identity.key: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("identity.key mode = %o, want 0600", st.Mode().Perm())
	}
}

func TestStoreRootOnlyOnManager(t *testing.T) {
	s := openTestStore(t)
	if _, err := s.Root(); !errors.Is(err, ErrNoRoot) {
		t.Fatalf("Root before init = %v, want ErrNoRoot", err)
	}
	if _, err := s.RootPublic(); !errors.Is(err, ErrNoRoot) {
		t.Fatalf("RootPublic before init = %v, want ErrNoRoot", err)
	}
	root, err := s.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	got, err := s.Root()
	if err != nil {
		t.Fatalf("Root after init: %v", err)
	}
	if string(got.Public) != string(root.Public) {
		t.Fatal("Root public key changed after init")
	}
	// Second InitAsManager is idempotent.
	root2, err := s.InitAsManager()
	if err != nil {
		t.Fatalf("second InitAsManager: %v", err)
	}
	if string(root2.Public) != string(root.Public) {
		t.Fatal("second InitAsManager returned a different root")
	}
	// root.json must be 0600 (it holds the private seed).
	st, err := os.Stat(filepath.Join(s.dir, "root.json"))
	if err != nil {
		t.Fatalf("stat root.json: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("root.json mode = %o, want 0600", st.Mode().Perm())
	}
}

func TestAddDeviceVerifiesRootSignature(t *testing.T) {
	mgr := openTestStore(t)
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	peerID, _, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	dev := core.Device{PeerID: peerID, Name: "laptop", Version: "0.1.0"}

	// A bad signature is refused.
	if err := mgr.AddDevice(dev, []byte("not a signature")); !errors.Is(err, ErrBadRosterSignature) {
		t.Fatalf("AddDevice with bad sig = %v, want ErrBadRosterSignature", err)
	}
	// A signature from the wrong key is refused.
	_, otherPriv, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	badSig := ed25519.Sign(otherPriv, DeviceSigningBytes(dev))
	if err := mgr.AddDevice(dev, badSig); !errors.Is(err, ErrBadRosterSignature) {
		t.Fatalf("AddDevice with foreign sig = %v, want ErrBadRosterSignature", err)
	}
	// The real root signature is accepted.
	sig, err := SignDevice(root, dev)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	if err := mgr.AddDevice(dev, sig); err != nil {
		t.Fatalf("AddDevice with good sig: %v", err)
	}
	roster, err := mgr.Roster()
	if err != nil {
		t.Fatalf("Roster: %v", err)
	}
	found := false
	for _, d := range roster {
		if d.PeerID == peerID && d.Name == "laptop" {
			found = true
		}
	}
	if !found {
		t.Fatalf("device missing from roster: %+v", roster)
	}
	// Tampering with the entry after signing invalidates it.
	tampered := dev
	tampered.Name = "attacker"
	if err := mgr.AddDevice(tampered, sig); !errors.Is(err, ErrBadRosterSignature) {
		t.Fatalf("AddDevice with tampered entry = %v, want ErrBadRosterSignature", err)
	}
}

// TestDeviceSigningBytesCoversAddrsAndCaps (I4, N8): a root signature
// over a roster entry covers its candidate addresses and capabilities,
// not just PeerID/name/version. Swapping either after signing must
// invalidate the signature, so a signed entry cannot be re-aimed at a
// different address or re-capped as a relay without a fresh root
// signature. The same entry signed twice must produce identical bytes
// (caps are a map: the canonical form sorts keys).
func TestDeviceSigningBytesCoversAddrsAndCaps(t *testing.T) {
	mgr := openTestStore(t)
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	peerID, _, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	dev := core.Device{
		PeerID:  peerID,
		Name:    "laptop",
		Version: "0.1.0",
		Addrs:   []netip.AddrPort{netip.MustParseAddrPort("10.0.0.4:4433")},
		Caps:    core.CapabilitySet{"relay": "1", "multipath": "app-agg-1"},
	}
	sig, err := SignDevice(root, dev)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	// Deterministic: the same entry signs to the same bytes (caps map
	// order must not leak into the canonical form).
	if got, want := DeviceSigningBytes(dev), DeviceSigningBytes(dev); !bytes.Equal(got, want) {
		t.Fatal("DeviceSigningBytes is not deterministic for the same entry")
	}
	// Re-aiming the entry at another address invalidates the signature.
	reaimed := dev
	reaimed.Addrs = []netip.AddrPort{netip.MustParseAddrPort("10.0.0.99:4433")}
	if err := mgr.AddDevice(reaimed, sig); !errors.Is(err, ErrBadRosterSignature) {
		t.Fatalf("AddDevice with re-aimed entry = %v, want ErrBadRosterSignature", err)
	}
	// Re-capping the entry (relay off, or a new capability) does too.
	recapped := dev
	recapped.Caps = core.CapabilitySet{"relay": "0", "multipath": "app-agg-1"}
	if err := mgr.AddDevice(recapped, sig); !errors.Is(err, ErrBadRosterSignature) {
		t.Fatalf("AddDevice with re-capped entry = %v, want ErrBadRosterSignature", err)
	}
	added := dev
	added.Caps = core.CapabilitySet{"relay": "1", "multipath": "app-agg-1", "files": "1"}
	if err := mgr.AddDevice(added, sig); !errors.Is(err, ErrBadRosterSignature) {
		t.Fatalf("AddDevice with extra capability = %v, want ErrBadRosterSignature", err)
	}
	// The unmodified entry still verifies.
	if err := mgr.AddDevice(dev, sig); err != nil {
		t.Fatalf("AddDevice with good sig: %v", err)
	}
}

func TestRevokeRemovesAndBlocksRejoin(t *testing.T) {
	mgr := openTestStore(t)
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	peerID, _, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	dev := core.Device{PeerID: peerID, Name: "phone", Version: "0.1.0"}
	sig, err := SignDevice(root, dev)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	if err := mgr.AddDevice(dev, sig); err != nil {
		t.Fatalf("AddDevice: %v", err)
	}
	if mgr.IsRevoked(peerID) {
		t.Fatal("IsRevoked true before revocation")
	}
	if err := mgr.Revoke(peerID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if !mgr.IsRevoked(peerID) {
		t.Fatal("IsRevoked false after Revoke")
	}
	roster, err := mgr.Roster()
	if err != nil {
		t.Fatalf("Roster: %v", err)
	}
	for _, d := range roster {
		if d.PeerID == peerID {
			t.Fatal("revoked device still in roster")
		}
	}
	// Even a fresh valid signature cannot re-add a revoked peer.
	sig2, err := SignDevice(root, dev)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	if err := mgr.AddDevice(dev, sig2); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("re-adding revoked device = %v, want ErrDeviceRevoked", err)
	}
	// Revocation survives a reopen (it is on disk, not in memory).
	mgr2, err := Open(mgr.dir)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	if !mgr2.IsRevoked(peerID) {
		t.Fatal("revocation lost across reopen")
	}
}

func TestRosterVersionIncrements(t *testing.T) {
	mgr := openTestStore(t)
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	v0, err := mgr.RosterVersion()
	if err != nil {
		t.Fatalf("RosterVersion: %v", err)
	}
	peerID, _, _ := GenerateKey()
	dev := core.Device{PeerID: peerID, Name: "a", Version: "0.1.0"}
	sig, _ := SignDevice(root, dev)
	if err := mgr.AddDevice(dev, sig); err != nil {
		t.Fatalf("AddDevice: %v", err)
	}
	v1, _ := mgr.RosterVersion()
	if v1 != v0+1 {
		t.Fatalf("roster version %d -> %d, want +1", v0, v1)
	}
	if err := mgr.Revoke(peerID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	v2, _ := mgr.RosterVersion()
	if v2 != v1+1 {
		t.Fatalf("roster version %d -> %d, want +1", v1, v2)
	}
}

func TestRotateRootInvalidatesOldRecoveryShares(t *testing.T) {
	mgr := openTestStore(t)
	if _, err := mgr.InitAsManager(); err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	oldShares, err := mgr.SplitRecoveryShares()
	if err != nil {
		t.Fatalf("SplitRecoveryShares: %v", err)
	}
	res, err := mgr.RotateRoot()
	if err != nil {
		t.Fatalf("RotateRoot: %v", err)
	}
	if !res.RecoveryRecopyRequired {
		t.Fatal("RotateRoot did not flag that the recovery code must be re-copied")
	}
	gen, err := mgr.RootGeneration()
	if err != nil {
		t.Fatalf("RootGeneration: %v", err)
	}
	if gen != res.Generation {
		t.Fatalf("generation %d, want %d", gen, res.Generation)
	}
	// Old shares must now fail, loudly, as stale.
	if err := mgr.RecoverRoot(oldShares[:2]); !errors.Is(err, ErrStaleRecoveryCode) {
		t.Fatalf("RecoverRoot with pre-rotation shares = %v, want ErrStaleRecoveryCode", err)
	}
	if err := mgr.VerifyRecoveryShares(oldShares[:2]); !errors.Is(err, ErrStaleRecoveryCode) {
		t.Fatalf("VerifyRecoveryShares with pre-rotation shares = %v, want ErrStaleRecoveryCode", err)
	}
	// New shares recover the new root.
	newShares, err := mgr.SplitRecoveryShares()
	if err != nil {
		t.Fatalf("SplitRecoveryShares after rotation: %v", err)
	}
	if err := mgr.VerifyRecoveryShares(newShares[:2]); err != nil {
		t.Fatalf("VerifyRecoveryShares with current shares: %v", err)
	}
}

func TestRotateRootNeedsManager(t *testing.T) {
	// A plain member store (no root at all) cannot rotate.
	s := openTestStore(t)
	if _, err := s.RotateRoot(); !errors.Is(err, ErrNoRoot) {
		t.Fatalf("RotateRoot without root = %v, want ErrNoRoot", err)
	}
}

func TestInitAsManagerRepairsMissingSelf(t *testing.T) {
	s := openTestStore(t)
	root, err := s.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	// Simulate the crash between the root write and the roster write:
	// root saved, roster with no self entry.
	if err := s.saveRosterLocked(&rosterFile{Version: 1}); err != nil {
		t.Fatalf("rewrite roster without self: %v", err)
	}
	// A second init repairs the roster instead of failing, and keeps
	// the same root.
	root2, err := s.InitAsManager()
	if err != nil {
		t.Fatalf("second InitAsManager (repair): %v", err)
	}
	if string(root2.Public) != string(root.Public) {
		t.Fatal("repair changed the root key")
	}
	roster, err := s.Roster()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range roster {
		if d.PeerID == s.selfID {
			found = true
		}
	}
	if !found {
		t.Fatal("roster still has no self entry after repair")
	}
	// A third init on the now-healthy store is still idempotent and
	// does not record self twice.
	if _, err := s.InitAsManager(); err != nil {
		t.Fatalf("third InitAsManager: %v", err)
	}
	roster, err = s.Roster()
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, d := range roster {
		if d.PeerID == s.selfID {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("self appears %d times in the roster, want 1", count)
	}
}
