//go:build !windows

package routing

import (
	"errors"
	"syscall"
)

// isBindRetryable reports whether a bind failure is worth retrying
// with a fresh ephemeral port: the chosen port number is taken in
// another address space (TCP vs UDP) or by another socket. Any
// other error returns immediately.
func isBindRetryable(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE)
}
