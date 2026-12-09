//go:build windows

package routing

import (
	"errors"
	"syscall"
)

// Go's syscall package names WSAEACCES but not WSAEADDRINUSE, so
// the latter is spelled out by number (Winsock WSAEADDRINUSE = 10048;
// WSAEACCES = 10013 is syscall.WSAEACCES).
const wsaeaddrinuse = syscall.Errno(10048)

// isBindRetryable reports whether a bind failure is worth retrying
// with a fresh ephemeral port (see bind_retryable.go).
//
// Windows root cause (I5 wave C, minor 4, 3rd recurrence): the
// non-Windows predicate checked syscall.EADDRINUSE, but on Windows
// that constant is an invented value (APPLICATION_ERROR + iota in
// zerrors_windows.go), not the Winsock error the kernel actually
// returns. A failed TCP bind surfaces as the raw Winsock errno —
// WSAEADDRINUSE (10048) when the port is held, WSAEACCES (10013)
// when it falls in an excluded port range (Hyper-V/WSL reserve
// large ranges on SH-YF; the three recorded failures — ports 63381,
// 55031, 59243, all "forbidden by its access permissions" — are
// WSAEACCES, not EADDRINUSE). So on Windows the old predicate never
// matched at all: the I4 retry fixed Linux and was dead code on the
// one platform that kept failing. Match the real Winsock errnos
// here; the invented EACCES value is deliberately NOT matched.
func isBindRetryable(err error) bool {
	return errors.Is(err, wsaeaddrinuse) || errors.Is(err, syscall.WSAEACCES)
}
