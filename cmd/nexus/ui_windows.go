//go:build windows

package main

import "syscall"

// daemonSysProcAttr has no detach primitive to apply on Windows:
// the daemon is started as a normal child process and outlives
// `nexus ui` because ui exits normally without signalling it.
func daemonSysProcAttr() *syscall.SysProcAttr {
	return nil
}
