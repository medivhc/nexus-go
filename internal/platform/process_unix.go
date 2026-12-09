//go:build !windows

package platform

import (
	"os/exec"
	"syscall"
)

// DetachForDaemon marks cmd to start detached from the caller's
// terminal session: on Unix the child becomes a session leader
// (setsid), so it survives the parent exiting and is not killed with
// the parent's terminal group. This is the process wiring point for
// daemon lifecycle (start/stop/upgrade); `nexus ui` uses it to start
// a detached daemon.
func DetachForDaemon(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
