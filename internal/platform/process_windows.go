//go:build windows

package platform

import (
	"fmt"
	"os/exec"

	"golang.org/x/sys/windows"
)

// DetachForDaemon has no detach primitive to apply on Windows: there
// is no setsid, and a child started by a normally-exiting parent is
// not signalled with it, so the daemon outlives `nexus ui` without
// any attribute. Kept as the explicit no-op wiring point so callers
// do not grow their own per-platform branches.
func DetachForDaemon(cmd *exec.Cmd) {}

// PidAlive reports whether pid names a live process (R67: the
// upgrade watcher must not mistake a stale daemon.json from a
// crashed daemon for a healthy one).
func PidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	// STILL_ACTIVE (259) is the Win32 exit code of a process that
	// has not exited; x/sys/windows does not export it.
	return code == 259
}

// TerminatePID asks pid to exit. Windows has no SIGTERM: this is
// TerminateProcess, the same force a service stop would apply to a
// process that does not answer the SCM. The daemon's graceful path
// on Windows is the service stop, not this function.
func TerminatePID(pid int) error {
	if pid <= 0 {
		return fmt.Errorf("platform: bad pid %d", pid)
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("platform: open process %d: %w", pid, err)
	}
	defer windows.CloseHandle(h)
	if err := windows.TerminateProcess(h, 1); err != nil {
		return fmt.Errorf("platform: terminate process %d: %w", pid, err)
	}
	return nil
}
