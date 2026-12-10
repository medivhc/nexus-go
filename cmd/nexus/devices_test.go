package main

import (
	"strings"
	"testing"

	"github.com/medivhc/nexus-go/internal/core"
)

// TestDevicesDisplayHelpers (R148, I5-C3): the devices table shows
// only the capabilities a device actually supports, renders the
// machine id short (or "-" when unknown), and notes the devices
// that share one machine — never grouping on an empty id.
func TestEnabledCaps(t *testing.T) {
	caps := core.CapabilitySet{
		"terminal":  "1",
		"service":   "1",
		"exit":      "0", // explicitly unsupported: not listed
		"files":     "0", // explicitly unsupported: not listed
		"multipath": "app-agg-1",
		"datagram":  "1",
	}
	got := enabledCaps(caps)
	want := []string{"datagram", "multipath", "service", "terminal"}
	if len(got) != len(want) {
		t.Fatalf("enabledCaps = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("enabledCaps = %v, want %v", got, want)
		}
	}
	if got := enabledCaps(nil); len(got) != 0 {
		t.Fatalf("enabledCaps(nil) = %v, want empty", got)
	}
	// An old peer that advertises no caps lists none — absence is a
	// downgrade, never silent support.
	if got := enabledCaps(core.CapabilitySet{}); len(got) != 0 {
		t.Fatalf("enabledCaps(empty) = %v, want empty", got)
	}
}

func TestShortMachineID(t *testing.T) {
	if got := shortMachineID(""); got != "-" {
		t.Fatalf("shortMachineID(\"\") = %q, want \"-\"", got)
	}
	if got := shortMachineID("abcdef0123456789"); got != "abcdef01" {
		t.Fatalf("shortMachineID = %q, want abcdef01", got)
	}
	if got := shortMachineID("abc"); got != "abc" {
		t.Fatalf("shortMachineID(short) = %q, want abc", got)
	}
}

func TestSameMachineGroups(t *testing.T) {
	devices := []core.Device{
		{PeerID: core.PeerID{1}, Name: "laptop-a", MachineID: "machine-1"},
		{PeerID: core.PeerID{2}, Name: "laptop-b", MachineID: "machine-1"},
		{PeerID: core.PeerID{3}, Name: "phone", MachineID: "machine-2"},
		{PeerID: core.PeerID{4}, Name: "old-node"}, // no machine id: never grouped
		{PeerID: core.PeerID{5}, Name: "ghost"},    // no machine id: never grouped
	}
	out := captureStdout(t, func() { printSameMachineGroups(devices) })
	if !strings.Contains(out, "same machine: laptop-a, laptop-b share machine machine-") {
		t.Fatalf("same-machine output = %q, want the laptop-a/laptop-b group", out)
	}
	if strings.Contains(out, "phone") || strings.Contains(out, "old-node") || strings.Contains(out, "ghost") {
		t.Fatalf("same-machine output groups a singleton or an unknown id: %q", out)
	}
}
