//go:build !windows

package main

import "errors"

// runDaemonService is unreachable off Windows: IsServiceProcess
// is always false there, so cmdDaemon never calls it. The stub
// exists so the symbol resolves on every platform.
func runDaemonService(opts daemonOpts) error {
	return errors.New("nexus: Windows service mode is not available on this platform")
}
