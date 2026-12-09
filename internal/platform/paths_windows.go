//go:build windows

package platform

import (
	"fmt"
	"os"
	"path/filepath"
)

// DaemonHomeDir returns the daemon state directory: %USERPROFILE%\.nexus.
//
// Same location as on Linux/macOS (see paths_unix.go): one stable
// path keeps the identity key and roster portable across OSes. The
// per-OS split files exist so a future move to an OS-native dir (e.g.
// %APPDATA%\nexus) can diverge per platform without touching callers.
// The $NEXUS_HOME override is checked by the callers
// (identity.DefaultDir, doctor.ResolveHomeDir), not here.
func DaemonHomeDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("platform: cannot locate home directory: %w", err)
	}
	return filepath.Join(home, ".nexus"), nil
}
