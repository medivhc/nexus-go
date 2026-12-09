//go:build !windows

package platform

import "errors"

func windowsMachineID() (string, error) {
	return "", errors.New("platform: MachineGuid is Windows-only")
}
