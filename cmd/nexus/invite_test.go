package main

import (
	"encoding/hex"
	"regexp"
	"strings"
	"testing"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
)

func TestInviteHelp(t *testing.T) {
	out := captureStdout(t, func() {
		if err := cmdInvite([]string{"--help"}); err != nil {
			t.Fatalf("cmdInvite --help returned error: %v", err)
		}
	})
	if !strings.Contains(out, "nexus invite") || !strings.Contains(out, "nexus join <code>") {
		t.Fatalf("invite --help output missing usage text:\n%s", out)
	}
}

func TestInviteIssuesCode(t *testing.T) {
	writeDoctorHome(t, true)
	out := captureStdout(t, func() {
		if err := cmdInvite(nil); err != nil {
			t.Fatalf("cmdInvite: %v", err)
		}
	})
	if !strings.Contains(out, "valid for 10 minutes") {
		t.Fatalf("invite output missing validity:\n%s", out)
	}
	m := regexp.MustCompile(`[A-Z2-9]{6}-[A-Z2-9]{6}`).FindString(out)
	if m == "" {
		t.Fatalf("invite output has no join code:\n%s", out)
	}
	store, err := identity.DefaultStore()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyJoinCode(m); err != nil {
		t.Fatalf("issued code does not verify: %v", err)
	}
	root, err := store.Root()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, hex.EncodeToString(root.Public)) {
		t.Fatalf("invite output missing full root fingerprint:\n%s", out)
	}
	// A second invite issues a different code.
	out2 := captureStdout(t, func() {
		if err := cmdInvite(nil); err != nil {
			t.Fatalf("second cmdInvite: %v", err)
		}
	})
	m2 := regexp.MustCompile(`[A-Z2-9]{6}-[A-Z2-9]{6}`).FindString(out2)
	if m2 == "" || m2 == m {
		t.Fatalf("second invite code = %q, want a fresh code (first %q)", m2, m)
	}
}

func TestInviteNotInitialized(t *testing.T) {
	t.Setenv("NEXUS_HOME", t.TempDir())
	err := cmdInvite(nil)
	if err == nil {
		t.Fatal("expected error on an uninitialized device")
	}
	if !strings.Contains(err.Error(), "not initialized") {
		t.Fatalf("error = %v, want a not-initialized message", err)
	}
}

func TestInviteNonManager(t *testing.T) {
	writeMemberHome(t)
	err := cmdInvite(nil)
	if err == nil {
		t.Fatal("expected error on a non-managing device")
	}
	if !strings.Contains(err.Error(), "managing device") {
		t.Fatalf("error = %v, want a managing-device message", err)
	}
}

// writeMemberHome builds a member (non-managing) store the same way a
// device that joined with a code ends up: root public key and roster
// present, root private key absent. It points NEXUS_HOME at it.
func writeMemberHome(t *testing.T) string {
	t.Helper()
	mgr, err := identity.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	member, err := identity.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	memberID, _ := member.Self()
	dev := core.Device{PeerID: memberID, Name: "laptop", Version: "0.1.0"}
	sig, err := identity.SignDevice(root, dev)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.AddDevice(dev, sig); err != nil {
		t.Fatal(err)
	}
	roster, err := mgr.Roster()
	if err != nil {
		t.Fatal(err)
	}
	version, err := mgr.RosterVersion()
	if err != nil {
		t.Fatal(err)
	}
	entry := identity.RosterEntry{Self: dev, Root: root.Public, Roster: roster, Version: version}
	if err := member.ApplyJoinResult(entry); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEXUS_HOME", home)
	return home
}
