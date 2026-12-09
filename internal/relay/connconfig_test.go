package relay

import (
	"os"
	"path/filepath"
	"testing"
)

// TestConnConfigFileRoundTrip: the persisted signed config survives a
// save/load cycle (R126 closed loop: the daemon loads this file at
// startup and the syncer rewrites it on receipt).
func TestConnConfigFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	// Missing file is not an error: no config issued yet.
	got, err := LoadSignedConnConfig(dir)
	if err != nil || got != nil {
		t.Fatalf("load missing = (%v, %v), want (nil, nil)", got, err)
	}
	root := newRootKey(t)
	signed := &SignedConnectionConfig{Config: ConnectionConfig{Version: 3, TransitAllowed: false, MaxHops: 1}}
	sig, err := SignConnectionConfig(root, signed.Config)
	if err != nil {
		t.Fatal(err)
	}
	signed.Signature = sig
	if err := SaveSignedConnConfig(dir, *signed); err != nil {
		t.Fatalf("save: %v", err)
	}
	// The file is 0600 (it carries a root signature over policy).
	if fi, err := os.Stat(filepath.Join(dir, ConnConfigFileName)); err != nil {
		t.Fatal(err)
	} else if fi.Mode().Perm() != 0600 {
		t.Fatalf("file mode = %o, want 0600", fi.Mode().Perm())
	}
	got, err = LoadSignedConnConfig(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got == nil {
		t.Fatal("load returned nil after save")
	}
	if got.Config.Version != 3 || got.Config.TransitAllowed || got.Config.MaxHops != 1 {
		t.Fatalf("loaded config = %+v, want version 3, transit=false, max-hops 1", got.Config)
	}
	if err := got.Verify(root.Public); err != nil {
		t.Fatalf("loaded config does not verify: %v", err)
	}
}

// TestConnConfigFileCorrupt: a present-but-unreadable file is an error,
// not a silent default.
func TestConnConfigFileCorrupt(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ConnConfigFileName), []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSignedConnConfig(dir); err == nil {
		t.Fatal("corrupt connconfig.json loaded without an error")
	}
}
