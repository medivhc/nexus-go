package platform

import (
	"os"
	"strings"
	"testing"
)

func TestMachineIDStable(t *testing.T) {
	// /etc/machine-id is a stable host identifier: two reads must
	// agree, and the value must be non-empty. This runs on Linux
	// only in practice (other platforms exercise their own source);
	// a host without any machine-id source fails here, honestly.
	a, err := MachineID()
	if err != nil {
		t.Fatalf("MachineID: %v", err)
	}
	if a == "" {
		t.Fatalf("MachineID is empty")
	}
	b, err := MachineID()
	if err != nil {
		t.Fatalf("MachineID (second read): %v", err)
	}
	if a != b {
		t.Fatalf("MachineID unstable: %q vs %q", a, b)
	}
}

func TestParseIOPlatformUUID(t *testing.T) {
	out := "  +-o IOPlatformExpertDevice  <class IOPlatformExpertDevice, id 0x100000123, registered, matched, active, busy 0 (0 ms), retain 10>\n" +
		"    \"IOPlatformUUID\" = \"A1B2C3D4-1111-2222-3333-444455556666\"\n" +
		"    \"IOPlatformSerialNumber\" = \"C02XXXXX\"\n"
	got, err := parseIOPlatformUUID(out)
	if err != nil {
		t.Fatalf("parseIOPlatformUUID: %v", err)
	}
	if got != "A1B2C3D4-1111-2222-3333-444455556666" {
		t.Fatalf("parseIOPlatformUUID = %q", got)
	}
	if _, err := parseIOPlatformUUID("no uuid here\n"); err == nil {
		t.Fatalf("parseIOPlatformUUID without a UUID must fail")
	}
}

func TestLinuxMachineIDReadsFile(t *testing.T) {
	// The sandbox host has /etc/machine-id; the value must be the
	// trimmed file content, not something derived at runtime.
	raw, err := os.ReadFile("/etc/machine-id")
	if err != nil {
		t.Skipf("no /etc/machine-id: %v", err)
	}
	got, err := linuxMachineID()
	if err != nil {
		t.Fatalf("linuxMachineID: %v", err)
	}
	if got != strings.TrimSpace(string(raw)) {
		t.Fatalf("linuxMachineID = %q, want file content %q", got, strings.TrimSpace(string(raw)))
	}
}
