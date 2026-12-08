//go:build !windows

package terminal

import (
	"os/exec"
	"syscall"
)

// setProcessGroup makes the child a process-group leader, so a timeout
// kill can take the whole group (the shell and everything it spawned)
// with one signal instead of leaving orphaned children behind.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// killProcessGroup sends SIGKILL to the whole process group.
func killProcessGroup(pid int) error {
	return syscall.Kill(-pid, syscall.SIGKILL)
}
