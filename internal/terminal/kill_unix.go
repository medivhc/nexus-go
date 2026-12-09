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

// hangupProcessGroup sends SIGHUP to the whole process group: the
// graceful half of CloseSession. It is the explicit form of the tty
// hangup a pty master close is supposed to deliver — the whole group
// rather than just the foreground group, so a background job in a
// closing session hangs up too (a nohup'd job ignores it either
// way). A group whose leader already exited reports ESRCH; that is
// not an error here — the session is already ending.
func hangupProcessGroup(pid int) error {
	if err := syscall.Kill(-pid, syscall.SIGHUP); err != nil && err != syscall.ESRCH {
		return err
	}
	return nil
}
