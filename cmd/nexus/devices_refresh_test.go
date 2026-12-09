package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
)

// TestSkipContainerInterface: exclusion is by interface ATTRIBUTE
// (sysfs bridge/master), never by name (I4 legacy 25: the old
// name match missed any bridge docker did not name docker0/br-*/veth*,
// and skipped real interfaces that happened to share a prefix).
// A fake sysfs tree drives the cases: a bridge dir, a master symlink,
// and plain interfaces with neither.
func TestSkipContainerInterface(t *testing.T) {
	root := t.TempDir()
	mk := func(name string, attrs ...string) {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, a := range attrs {
			if a == "master" {
				// A symlink, as sysfs presents it.
				if err := os.Symlink(filepath.Join(root, "docker0"), filepath.Join(dir, "master")); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Mkdir(filepath.Join(dir, a), 0o755); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	mk("docker0", "bridge")
	mk("br-abc123", "bridge")
	mk("br0", "bridge")      // a plain bridge: skipped by attribute, though the old name match kept it
	mk("mybridge", "bridge") // any name: the attribute decides
	mk("vethXYZ", "master")  // enslaved veth
	mk("veth0", "master")
	mk("eth0")
	mk("veth99")  // named like a veth but NOT enslaved: a real interface, kept
	mk("br-fake") // named like a bridge but no bridge attribute: kept
	mk("en0")
	old := sysfsNetRoot
	sysfsNetRoot = root
	t.Cleanup(func() { sysfsNetRoot = old })
	cases := map[string]bool{
		"docker0":   true,
		"br-abc123": true,
		"br0":       true,
		"mybridge":  true,
		"vethXYZ":   true,
		"veth0":     true,
		"eth0":      false,
		"veth99":    false,
		"br-fake":   false,
		"en0":       false,
	}
	for name, want := range cases {
		if got := skipContainerInterface(net.Interface{Name: name}); got != want {
			t.Errorf("skipContainerInterface(%q) = %v, want %v", name, got, want)
		}
	}
}

// TestDevicesRefreshNoManager: `nexus devices --refresh` with no
// manager recorded on a non-managing device (identity only, never
// joined) lists the local roster and then fails with a clear "no
// manager" error — it must not pretend the listing is fresh.
// (On the manager itself refresh is a no-op success instead: see
// TestDevicesRefreshOnManager — the manager has no manager to pull
// from, legacy 21.)
func TestDevicesRefreshNoManager(t *testing.T) {
	home := t.TempDir()
	t.Setenv("NEXUS_HOME", home)
	if _, err := identity.Open(home); err != nil {
		t.Fatal(err)
	}
	var err error
	out := captureStdout(t, func() {
		err = cmdDevices([]string{"--refresh"})
	})
	if err == nil {
		t.Fatal("cmdDevices --refresh with no manager recorded succeeded, want an error")
	}
	if !strings.Contains(err.Error(), "no manager") {
		t.Fatalf("error = %v, want a 'no manager' message", err)
	}
	if !strings.Contains(out, "roster version") {
		t.Fatalf("output %q does not list the local roster first", out)
	}
}

// TestDevicesRefreshOnManager (legacy 21): on the managing device
// --refresh is a no-op success — the local roster is authoritative,
// there is no manager to pull from — and the freshness line says so
// instead of failing with "no manager recorded".
func TestDevicesRefreshOnManager(t *testing.T) {
	writeDoctorHome(t, true) // manager store, no manager record
	var err error
	out := captureStdout(t, func() {
		err = cmdDevices([]string{"--refresh"})
	})
	if err != nil {
		t.Fatalf("cmdDevices --refresh on the manager failed: %v", err)
	}
	if !strings.Contains(out, "authoritative") {
		t.Fatalf("output %q, want the authoritative freshness note", out)
	}
	if strings.Contains(out, "no manager") {
		t.Fatalf("output %q, want no 'no manager' false alarm", out)
	}
}

// TestSyncStatusRoundTrip: writeSyncStatus/readSyncStatus persist the
// daemon's sync status, a missing file means "never synced", and a
// corrupt file errors instead of looking fresh.
func TestSyncStatusRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st, err := readSyncStatus(dir)
	if err != nil {
		t.Fatalf("readSyncStatus on a fresh dir: %v", err)
	}
	if st != (relay.SyncStatus{}) {
		t.Fatalf("fresh dir status = %+v, want the zero status", st)
	}
	want := relay.SyncStatus{Version: 7, LastSyncUnix: time.Now().Unix(), ManagerHex: "0123456789abcdef"}
	if err := writeSyncStatus(dir, want); err != nil {
		t.Fatalf("writeSyncStatus: %v", err)
	}
	got, err := readSyncStatus(dir)
	if err != nil {
		t.Fatalf("readSyncStatus: %v", err)
	}
	if got != want {
		t.Fatalf("round trip = %+v, want %+v", got, want)
	}
	// Corrupt the file: the caller must hear about it.
	if err := os.WriteFile(filepath.Join(dir, syncStatusFile), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readSyncStatus(dir); err == nil {
		t.Fatal("readSyncStatus on a corrupt file succeeded, want an error")
	}
}

// TestFreshnessLine: the `nexus devices` freshness line distinguishes
// a just-pulled roster from the local cache, and says when the last
// sync ran or failed. A zero timestamp never renders as an age
// (legacy 21: "last sync 499100h ago" / "57 years ago" on the manager).
func TestFreshnessLine(t *testing.T) {
	if got := freshnessLine(relay.SyncStatus{}, true, false); got != "freshness: just pulled from the manager" {
		t.Errorf("just-refreshed line = %q", got)
	}
	if got := freshnessLine(relay.SyncStatus{}, false, false); !strings.Contains(got, "never synced") {
		t.Errorf("never-synced line = %q, want a 'never synced' note", got)
	}
	// Zero timestamp + a recorded failure: still "never synced",
	// never an age computed from the Unix epoch.
	zeroFailed := relay.SyncStatus{LastError: "roster-sync: no manager recorded"}
	if got := freshnessLine(zeroFailed, false, false); !strings.Contains(got, "never synced") || !strings.Contains(got, "no manager recorded") {
		t.Errorf("zero-timestamp failed line = %q, want 'never synced' + the error, no age", got)
	}
	if got := freshnessLine(zeroFailed, false, false); strings.Contains(got, "499100h") || strings.Contains(got, " ago") {
		t.Errorf("zero-timestamp line renders an age: %q", got)
	}
	failed := relay.SyncStatus{Version: 3, LastSyncUnix: time.Now().Add(-10 * time.Minute).Unix(), LastError: "dial: refused"}
	if got := freshnessLine(failed, false, false); !strings.Contains(got, "failed: dial: refused") {
		t.Errorf("failed-sync line = %q, want the error surfaced", got)
	}
	ok := relay.SyncStatus{Version: 4, LastSyncUnix: time.Now().Add(-90 * time.Second).Unix()}
	if got := freshnessLine(ok, false, false); !strings.Contains(got, "version 4") || !strings.Contains(got, "local cache") {
		t.Errorf("cached line = %q, want version + local-cache note", got)
	}
	// The manager's own roster is authoritative: no sync, no age.
	if got := freshnessLine(zeroFailed, false, true); !strings.Contains(got, "authoritative") || strings.Contains(got, "ago") {
		t.Errorf("manager line = %q, want the authoritative note, no age", got)
	}
}

// TestDevicesListsWithoutRefresh: the plain listing works off the
// local store. The fixture store is a manager store, so the freshness
// line is the authoritative note (legacy 21), not "never synced".
func TestDevicesListsWithoutRefresh(t *testing.T) {
	home := writeDoctorHome(t, true)
	_ = home
	var err error
	out := captureStdout(t, func() {
		err = cmdDevices(nil)
	})
	if err != nil {
		t.Fatalf("cmdDevices: %v", err)
	}
	if !strings.Contains(out, "roster version 1") {
		t.Fatalf("output %q, want the roster version line", out)
	}
	if !strings.Contains(out, "authoritative") {
		t.Fatalf("output %q, want the authoritative freshness line on the manager", out)
	}
	// No manager record on a manager's own store: no manager line.
	if strings.Contains(out, "manager:") {
		t.Fatalf("output %q, want no manager line without a record", out)
	}
}
