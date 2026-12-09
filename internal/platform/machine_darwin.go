//go:build darwin

package platform

import (
	"fmt"
	"os/exec"
)

// darwinMachineID reads the IOPlatformUUID (R148): the stable
// hardware UUID, unchanged across OS reinstalls on the same Mac.
func darwinMachineID() (string, error) {
	out, err := exec.Command("ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		return "", fmt.Errorf("platform: ioreg: %w", err)
	}
	return parseIOPlatformUUID(string(out))
}
