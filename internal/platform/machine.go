package platform

import (
	"errors"
	"os"
	"runtime"
	"strings"
)

// MachineID returns a stable identifier for this physical/virtual
// machine (R148: same-machine attribution — two roster entries with
// the same machine ID are nodes on the same machine).
//
//   - Linux: /etc/machine-id (fallback /var/lib/dbus/machine-id)
//   - Windows: HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid
//   - macOS: IOPlatformUUID via ioreg
//
// The value is a host identifier, not a credential: it is only ever
// shared with roster members of the user's own network (roster entry
// + QUIC handshake), never with the public internet. When the
// platform cannot provide one, MachineID returns an error and the
// caller records an empty machine ID ("unknown machine").
func MachineID() (string, error) {
	switch runtime.GOOS {
	case "linux":
		return linuxMachineID()
	case "windows":
		return windowsMachineID()
	case "darwin":
		return darwinMachineID()
	default:
		return "", errors.New("platform: no machine id source on " + runtime.GOOS)
	}
}

// linuxMachineID reads the systemd machine-id (32 lowercase hex
// chars). /etc/machine-id is the canonical path; the D-Bus copy is
// the fallback for systems that only have that one.
func linuxMachineID() (string, error) {
	for _, path := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		id := strings.TrimSpace(string(raw))
		if id == "" {
			continue
		}
		return id, nil
	}
	return "", errors.New("platform: no machine-id file found (/etc/machine-id, /var/lib/dbus/machine-id)")
}

// parseIOPlatformUUID extracts the IOPlatformUUID value from
// `ioreg -rd1 -c IOPlatformExpertDevice` output, e.g.:
//
//	"IOPlatformUUID" = "XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX"
func parseIOPlatformUUID(out string) (string, error) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, `"IOPlatformUUID"`) {
			continue
		}
		eq := strings.Index(line, "=")
		if eq < 0 {
			continue
		}
		val := strings.TrimSpace(line[eq+1:])
		val = strings.Trim(val, `"`)
		if val == "" {
			continue
		}
		return val, nil
	}
	return "", errors.New("platform: IOPlatformUUID not found in ioreg output")
}
