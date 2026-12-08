package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/relay"
)

// TestSkipDockerBridgeInterface: docker bridge names are skipped, real
// interfaces are kept (I1: racknerd advertised its own docker addresses
// and peers hit CRYPTO_ERROR wrong peer dialing them).
func TestSkipDockerBridgeInterface(t *testing.T) {
	cases := map[string]bool{
		"docker0":  true,
		"br-abc":   true,
		"br-1234":  true,
		"vethXYZ":  true,
		"veth0":    true,
		"eth0":     false,
		"en0":      false,
		"tun0":     false,
		"br0":      false, // a plain bridge, not a docker br-<id>
		"wlan0":    false,
		"docker1":  false,
		"veth":     true, // prefix match: any veth pair
		"ethernet": false,
	}
	for name, want := range cases {
		if got := skipDockerBridgeInterface(name); got != want {
			t.Errorf("skipDockerBridgeInterface(%q) = %v, want %v", name, got, want)
		}
	}
}

// TestDevicesRefreshNoManager: `nexus devices --refresh` with no
// manager recorded (an I1-era store, or a manager's own store) lists
// the local roster and then fails with a clear "no manager" error —
// it must not pretend the listing is fresh.
func TestDevicesRefreshNoManager(t *testing.T) {
	writeDoctorHome(t, true) // manager store, no manager record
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
// sync ran or failed.
func TestFreshnessLine(t *testing.T) {
	if got := freshnessLine(relay.SyncStatus{}, true); got != "freshness: just pulled from the manager" {
		t.Errorf("just-refreshed line = %q", got)
	}
	if got := freshnessLine(relay.SyncStatus{}, false); !strings.Contains(got, "never synced") {
		t.Errorf("never-synced line = %q, want a 'never synced' note", got)
	}
	failed := relay.SyncStatus{Version: 3, LastSyncUnix: time.Now().Add(-10 * time.Minute).Unix(), LastError: "dial: refused"}
	if got := freshnessLine(failed, false); !strings.Contains(got, "failed: dial: refused") {
		t.Errorf("failed-sync line = %q, want the error surfaced", got)
	}
	ok := relay.SyncStatus{Version: 4, LastSyncUnix: time.Now().Add(-90 * time.Second).Unix()}
	if got := freshnessLine(ok, false); !strings.Contains(got, "version 4") || !strings.Contains(got, "local cache") {
		t.Errorf("cached line = %q, want version + local-cache note", got)
	}
}

// TestDevicesListsWithoutRefresh: the plain listing works off the local
// store and shows the never-synced freshness line.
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
	if !strings.Contains(out, "never synced") {
		t.Fatalf("output %q, want the never-synced freshness line", out)
	}
	// No manager record on a manager's own store: no manager line.
	if strings.Contains(out, "manager:") {
		t.Fatalf("output %q, want no manager line without a record", out)
	}
}
