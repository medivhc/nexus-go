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
