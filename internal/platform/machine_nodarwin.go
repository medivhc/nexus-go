//go:build !darwin

package platform

import "errors"

func darwinMachineID() (string, error) {
	return "", errors.New("platform: IOPlatformUUID is macOS-only")
}
