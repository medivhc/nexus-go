package doctor

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeTestFiles builds a state dir with identity/root/roster files.
func writeTestFiles(t *testing.T, dir string, selfPriv ed25519.PrivateKey, rootPub ed25519.PublicKey, rootPriv ed25519.PrivateKey, roster []byte) {
	t.Helper()
	if selfPriv != nil {
		if err := os.WriteFile(filepath.Join(dir, "identity.key"), []byte(selfPriv), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if rootPub != nil {
		if err := os.WriteFile(filepath.Join(dir, "root.pub"), []byte(rootPub), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if rootPriv != nil {
		if err := os.WriteFile(filepath.Join(dir, "root.key"), []byte(rootPriv), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if roster != nil {
		if err := os.WriteFile(filepath.Join(dir, "roster.json"), roster, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFileStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	selfID, selfPriv := testIdentity(t)
	_, rootPriv, _ := ed25519.GenerateKey(nil)
	rootPub := rootPriv.Public().(ed25519.PublicKey)

	peerID, _, _ := ed25519.GenerateKey(nil)
	rosterJSON, _ := json.Marshal([]rosterEntry{{
		PeerID:   hex.EncodeToString(peerID),
		Name:     "xc",
		Addrs:    []string{"10.0.0.2:4433"},
		Version:  "0.1.0",
		LastSeen: "2026-12-09T00:00:00Z",
		Online:   true,
	}})
	writeTestFiles(t, dir, selfPriv, rootPub, rootPriv, rosterJSON)

	fs := NewFileStore(dir)
	gotID, gotPriv := fs.Self()
	if gotID != selfID || !gotPriv.Equal(selfPriv) {
		t.Fatalf("Self() = %x, want %x", gotID[:4], selfID[:4])
	}
	root, err := fs.Root()
	if err != nil {
		t.Fatal(err)
	}
	if !root.Public.Equal(rootPub) || !root.Private.Equal(rootPriv) {
		t.Fatal("Root() mismatch")
	}
	devices, err := fs.Roster()
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 1 || devices[0].Name != "xc" || !devices[0].Online {
		t.Fatalf("Roster() = %+v", devices)
	}
	if devices[0].LastSeen != time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC) {
		t.Fatalf("LastSeen = %v", devices[0].LastSeen)
	}
	if devices[0].Addrs[0].String() != "10.0.0.2:4433" {
		t.Fatalf("Addrs = %v", devices[0].Addrs)
	}
}

func TestFileStoreSeedKey(t *testing.T) {
	dir := t.TempDir()
	_, priv, _ := ed25519.GenerateKey(nil)
	seed := priv.Seed()
	writeTestFiles(t, dir, ed25519.PrivateKey(seed), nil, nil, nil)

	fs := NewFileStore(dir)
	_, gotPriv := fs.Self()
	if !gotPriv.Equal(priv) {
		t.Fatal("32-byte seed was not expanded to the same private key")
	}
}

func TestFileStoreMissingFiles(t *testing.T) {
	dir := t.TempDir()
	fs := NewFileStore(dir)

	if _, priv := fs.Self(); priv != nil {
		t.Fatal("Self() with no identity.key should return nil key")
	}
	if _, err := fs.Root(); err == nil {
		t.Fatal("Root() with no root.pub should error")
	}
	devices, err := fs.Roster()
	if err != nil || len(devices) != 0 {
		t.Fatalf("Roster() with no roster.json = %v, %v; want empty, nil", devices, err)
	}
}

func TestFileStoreNonManagingDevice(t *testing.T) {
	dir := t.TempDir()
	_, selfPriv := testIdentity(t)
	_, rootPriv, _ := ed25519.GenerateKey(nil)
	rootPub := rootPriv.Public().(ed25519.PublicKey)
	writeTestFiles(t, dir, selfPriv, rootPub, nil, nil)

	fs := NewFileStore(dir)
	root, err := fs.Root()
	if err != nil {
		t.Fatal(err)
	}
	if !root.Public.Equal(rootPub) {
		t.Fatal("Root().Public mismatch")
	}
	if len(root.Private) != 0 {
		t.Fatal("Root().Private should be empty without root.key")
	}
}

func TestFileStoreMalformedRoster(t *testing.T) {
	dir := t.TempDir()
	writeTestFiles(t, dir, nil, nil, nil, []byte(`[{bad json`))
	fs := NewFileStore(dir)
	if _, err := fs.Roster(); err == nil {
		t.Fatal("malformed roster.json should error")
	}
}

func TestFileStoreBadPeerID(t *testing.T) {
	dir := t.TempDir()
	rosterJSON, _ := json.Marshal([]rosterEntry{{PeerID: "zz", Name: "bad"}})
	writeTestFiles(t, dir, nil, nil, nil, rosterJSON)
	fs := NewFileStore(dir)
	if _, err := fs.Roster(); err == nil {
		t.Fatal("roster entry with bad peer_id should error")
	}
}

// TestFileStoreFeedsRunner runs the whole Runner against a realistic
// on-disk state dir: the end-to-end shape the CLI uses.
func TestFileStoreFeedsRunner(t *testing.T) {
	dir := t.TempDir()
	_, selfPriv := testIdentity(t)
	_, rootPriv, _ := ed25519.GenerateKey(nil)
	rootPub := rootPriv.Public().(ed25519.PublicKey)
	rosterJSON, _ := json.Marshal([]rosterEntry{{
		PeerID:   hex.EncodeToString([]byte("0123456789abcdef0123456789abcdef")),
		Name:     "xc",
		Addrs:    []string{"10.0.0.2:4433"},
		LastSeen: "2026-12-09T00:00:00Z",
		Online:   false, // offline: peer-dial warns, does not dial
	}})
	writeTestFiles(t, dir, selfPriv, rootPub, nil, rosterJSON)

	r, err := NewRunner(Options{HomeDir: dir, Store: NewFileStore(dir), Transport: &fakeTransport{},
		Now: func() time.Time { return time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	report, _ := runAll(t, r)
	byName := map[string]Check{}
	for _, c := range report.Checks {
		byName[c.Name] = c
	}
	if byName["state-dir"].Status != StatusPass {
		t.Fatalf("state-dir = %+v", byName["state-dir"])
	}
	if byName["identity"].Status != StatusPass {
		t.Fatalf("identity = %+v", byName["identity"])
	}
	if byName["roster"].Status != StatusPass {
		t.Fatalf("roster = %+v", byName["roster"])
	}
	if byName["root-key"].Status != StatusPass {
		t.Fatalf("root-key = %+v", byName["root-key"])
	}
	// No daemon.json in this dir: listener warns.
	if byName["listener"].Status != StatusWarn {
		t.Fatalf("listener = %+v, want warn", byName["listener"])
	}
	// Only peer is offline: peer-dial warns.
	if byName["peer-dial"].Status != StatusWarn {
		t.Fatalf("peer-dial = %+v, want warn", byName["peer-dial"])
	}
	if byName["clock"].Status != StatusPass {
		t.Fatalf("clock = %+v", byName["clock"])
	}
	// Warnings only: no failure.
	if report.HasFailure() {
		t.Fatalf("report has failures: %+v", report)
	}
}
