//go:build !windows

package platform

import (
	"fmt"
	"os"
	"path/filepath"
)

// DaemonHomeDir returns the daemon state directory: ~/.nexus.
//
// The same location is used on Linux and macOS (and, via
// paths_windows.go, on Windows): the identity key and roster live
// here, and keeping one stable path means a user's identity survives
// moving the state directory between machines and OSes. The per-OS
// split files exist so a future move to OS-native dirs (e.g.
// ~/Library/Application Support on macOS) can diverge per platform
// without touching callers. The $NEXUS_HOME override is checked by
// the callers (identity.DefaultDir, doctor.ResolveHomeDir), not here.
func DaemonHomeDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("platform: cannot locate home directory: %w", err)
	}
	return filepath.Join(home, ".nexus"), nil
}
