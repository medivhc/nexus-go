package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/medivhc/nexus-go/internal/identity"
)

// TestInitRepairsMissingSelfRosterEntry (N7): a store whose root was
// saved but whose roster has no self entry (crash between the two
// writes in InitAsManager) is repaired by a second `nexus init`
// instead of being refused as "already initialized" — and the repaired
// device ends up in the roster under its real name.
func TestInitRepairsMissingSelfRosterEntry(t *testing.T) {
	home := writeDoctorHome(t, true)
	if err := os.WriteFile(filepath.Join(home, "roster.json"), []byte(`{"version":1,"devices":[],"revoked":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() {
		if err := cmdInit([]string{"xc-pc-linux"}); err != nil {
			t.Fatalf("second cmdInit (repair) failed: %v", err)
		}
	})
	if !strings.Contains(out, "network initialized") {
		t.Fatalf("repair init output missing confirmation:\n%s", out)
	}
	store, err := identity.DefaultStore()
	if err != nil {
		t.Fatal(err)
	}
	selfID, _ := store.Self()
	roster, err := store.Roster()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range roster {
		if d.PeerID == selfID {
			found = true
			if d.Name != "xc-pc-linux" {
				t.Fatalf("repaired self entry name = %q, want %q", d.Name, "xc-pc-linux")
			}
		}
	}
	if !found {
		t.Fatal("roster still has no self entry after repair init")
	}
}

// TestInitTwiceRefused: a second init on a healthy store is still
// refused — the repair path above opens only for the half-initialised
// state (root present, self missing from the roster).
//
// The refusal must also name the manual escape hatch (m5): the
// fixture here is exactly the crash state InitAsManager leaves behind
// (root saved, placeholder self entry, cmdInit's AddDevice fix-up
// never ran), and the pre-check refuses a second init on it — so the
// error has to tell the operator to remove the state directory to
// start over, or the store is unrecoverable by hand.
func TestInitTwiceRefused(t *testing.T) {
	home := writeDoctorHome(t, true)
	err := cmdInit([]string{"xc-pc-linux"})
	if err == nil {
		t.Fatal("expected second init on a healthy store to be refused")
	}
	if !strings.Contains(err.Error(), "already initialized") {
		t.Fatalf("error = %v, want an already-initialized message", err)
	}
	if !strings.Contains(err.Error(), "remove "+home+" to start over") {
		t.Fatalf("error = %v, want the manual escape hatch (remove %s to start over)", err, home)
	}
}
