package main

import (
	"crypto/rand"
	"strings"
	"testing"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
)

// addRosterDevice signs a device into the manager's roster (R126 CLI
// tests): the relay the issue command resolves by name.
func addRosterDevice(t *testing.T, store *identity.FileStore, root identity.RootKey, name string) core.PeerID {
	t.Helper()
	var peer core.PeerID
	if _, err := rand.Read(peer[:]); err != nil {
		t.Fatal(err)
	}
	dev := core.Device{PeerID: peer, Name: core.NodeID(name), Caps: map[string]string{"relay": "1"}}
	sig, err := relay.SignRosterEntry(root, dev)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddDevice(dev, sig); err != nil {
		t.Fatal(err)
	}
	return peer
}

// TestConnConfigIssueAndShow: issue by relay name, show it back,
// re-issue bumps the version and keeps omitted fields, unknown
// names are refused.
func TestConnConfigIssueAndShow(t *testing.T) {
	home := writeDoctorHome(t, true)
	store, err := identity.DefaultStore()
	if err != nil {
		t.Fatal(err)
	}
	root, err := store.Root()
	if err != nil {
		t.Fatal(err)
	}
	relayPeer := addRosterDevice(t, store, root, "racknerd")

	out := captureStdout(t, func() {
		if err := cmdConnConfig([]string{"issue", "--relays", "racknerd"}); err != nil {
			t.Fatalf("issue: %v", err)
		}
	})
	if !strings.Contains(out, "connection config v1 issued") {
		t.Fatalf("issue output = %q, want a v1-issued line", out)
	}
	if !strings.Contains(out, "racknerd") {
		t.Fatalf("issue output = %q, want the relay name", out)
	}
	signed, err := relay.LoadSignedConnConfig(home)
	if err != nil {
		t.Fatal(err)
	}
	if signed == nil {
		t.Fatal("no connconfig.json after issue")
	}
	if signed.Config.Version != 1 || len(signed.Config.Relays) != 1 || signed.Config.Relays[0] != relayPeer {
		t.Fatalf("saved config = %+v, want v1 with relay %x", signed.Config, relayPeer)
	}
	if err := signed.Verify(root.Public); err != nil {
		t.Fatalf("saved config does not verify: %v", err)
	}

	out = captureStdout(t, func() {
		if err := cmdConnConfig([]string{"show"}); err != nil {
			t.Fatalf("show: %v", err)
		}
	})
	if !strings.Contains(out, "connection config v1") || !strings.Contains(out, "racknerd") {
		t.Fatalf("show output = %q, want v1 + racknerd", out)
	}

	// Re-issue with --transit false: version bumps, the allowlist
	// is kept (omitted flag), transit flips.
	out = captureStdout(t, func() {
		if err := cmdConnConfig([]string{"issue", "--transit", "false"}); err != nil {
			t.Fatalf("re-issue: %v", err)
		}
	})
	if !strings.Contains(out, "connection config v2 issued") {
		t.Fatalf("re-issue output = %q, want a v2-issued line", out)
	}
	signed, err = relay.LoadSignedConnConfig(home)
	if err != nil {
		t.Fatal(err)
	}
	if signed.Config.Version != 2 || len(signed.Config.Relays) != 1 || signed.Config.Relays[0] != relayPeer {
		t.Fatalf("re-issued config = %+v, want v2 keeping the relay", signed.Config)
	}
	if signed.Config.TransitAllowed {
		t.Fatal("re-issued config still allows transit, want false")
	}

	// Unknown relay names are refused, and the file is untouched.
	if err := cmdConnConfig([]string{"issue", "--relays", "no-such-device"}); err == nil {
		t.Fatal("issue with an unknown relay name succeeded, want an error")
	} else if !strings.Contains(err.Error(), "no device in the roster is named") {
		t.Fatalf("error = %v, want a roster-name complaint", err)
	}
	signed, err = relay.LoadSignedConnConfig(home)
	if err != nil {
		t.Fatal(err)
	}
	if signed.Config.Version != 2 {
		t.Fatalf("failed issue changed the file: version = %d, want 2", signed.Config.Version)
	}
}

// TestConnConfigIssueNonManager: a member cannot issue (no root key).
func TestConnConfigIssueNonManager(t *testing.T) {
	writeMemberHome(t)
	if err := cmdConnConfig([]string{"issue", "--relays", "racknerd"}); err == nil {
		t.Fatal("member issued a connection config, want an error")
	} else if !strings.Contains(err.Error(), "managing device") {
		t.Fatalf("error = %v, want a managing-device message", err)
	}
}

// TestConnConfigShowNoConfig: show on a fresh manager reports the
// default policy instead of an error.
func TestConnConfigShowNoConfig(t *testing.T) {
	writeDoctorHome(t, true)
	out := captureStdout(t, func() {
		if err := cmdConnConfig([]string{"show"}); err != nil {
			t.Fatalf("show: %v", err)
		}
	})
	if !strings.Contains(out, "no connection config stored") {
		t.Fatalf("show output = %q, want the no-config line", out)
	}
}
