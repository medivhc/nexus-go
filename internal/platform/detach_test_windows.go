//go:build windows

package platform

import (
	"os/exec"
	"testing"
)

// checkDetach asserts the Windows half of TestDetachForDaemon:
// DetachForDaemon is a no-op and must not set any attribute.
func checkDetach(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	if cmd.SysProcAttr != nil {
		t.Fatalf("windows: DetachForDaemon set SysProcAttr, want nil (no-op)")
	}
}
