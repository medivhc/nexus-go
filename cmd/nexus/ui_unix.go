//go:build !windows

package main

import "syscall"

// daemonSysProcAttr detaches the ui-started daemon into its own
// session (setsid), so it survives `nexus ui` exiting and is not
// killed with the ui process's terminal group.
func daemonSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true}
}
