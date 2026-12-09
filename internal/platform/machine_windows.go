//go:build windows

package platform

import (
	"fmt"

	"golang.org/x/sys/windows/registry"
)

// windowsMachineID reads the MachineGuid value (R148). It is stable
// across reboots and reinstalls of nexus; it changes only when
// Windows itself is reinstalled.
func windowsMachineID() (string, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE)
	if err != nil {
		return "", fmt.Errorf("platform: open MachineGuid key: %w", err)
	}
	defer key.Close()
	guid, _, err := key.GetStringValue("MachineGuid")
	if err != nil {
		return "", fmt.Errorf("platform: read MachineGuid: %w", err)
	}
	if guid == "" {
		return "", fmt.Errorf("platform: MachineGuid is empty")
	}
	return guid, nil
}
