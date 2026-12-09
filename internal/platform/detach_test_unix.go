//go:build !windows

package platform

import (
	"os/exec"
	"testing"
)

// checkDetach asserts the Unix half of TestDetachForDaemon: the child
// is marked a session leader (setsid). The field does not exist on
// Windows, so this lives in a build-tagged file (see
// detach_test_windows.go for the other half).
func checkDetach(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.Setsid {
		t.Fatalf("unix: DetachForDaemon did not set Setsid (SysProcAttr=%v)", cmd.SysProcAttr)
	}
}
