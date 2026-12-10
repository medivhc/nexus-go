//go:build !windows

package platform

import (
	"fmt"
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

// PidAlive reports whether pid names a live process (R67: the
// upgrade watcher must not mistake a stale daemon.json from a
// crashed daemon for a healthy one). Signal 0 checks existence
// without delivering a signal; a zombie (already dead, not yet
// reaped) still answers, which is the safe direction here — the
// watcher waits a bounded time either way.
func PidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	return syscall.Kill(pid, 0) == nil
}

// TerminatePID asks pid to exit gracefully (SIGTERM on Unix). The
// caller waits for the exit itself (upgrade.WaitPIDExit); a process
// that ignores the signal is the caller's problem, not this
// function's — it never escalates to SIGKILL on its own.
func TerminatePID(pid int) error {
	if pid <= 0 {
		return fmt.Errorf("platform: bad pid %d", pid)
	}
	return syscall.Kill(pid, syscall.SIGTERM)
}
