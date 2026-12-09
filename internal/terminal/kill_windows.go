//go:build windows

package terminal

import (
	"os"
	"os/exec"
)

// setProcessGroup is a no-op on Windows: process groups are a Unix
// concept, and Exec timeouts there kill the single process.
func setProcessGroup(cmd *exec.Cmd) {}

// killProcessGroup kills the single process on Windows (no group kill).
func killProcessGroup(pid int) error {
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Kill()
}

// hangupProcessGroup has no Windows equivalent: there is no SIGHUP
// and no process group, so the graceful close is just the master
// close (see ptySession.Hangup). A Windows process may survive it;
// Kill is the reliable path there.
func hangupProcessGroup(pid int) error { return nil }
