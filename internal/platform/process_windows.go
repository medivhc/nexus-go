//go:build windows

package platform

import "os/exec"

// DetachForDaemon has no detach primitive to apply on Windows: there
// is no setsid, and a child started by a normally-exiting parent is
// not signalled with it, so the daemon outlives `nexus ui` without
// any attribute. Kept as the explicit no-op wiring point so callers
// do not grow their own per-platform branches.
func DetachForDaemon(cmd *exec.Cmd) {}
