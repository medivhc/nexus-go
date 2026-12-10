//go:build windows

package routing

import (
	"fmt"
	"syscall"
	"testing"
)

// TestIsBindRetryableWindows pins the Windows predicate against the
// raw Winsock errnos the kernel actually returns. WSAEACCES (10013,
// excluded port range — the minor 4 shape) and WSAEADDRINUSE (10048,
// held port) retry; the invented syscall.EACCES value — which the
// pre-C4 predicate checked and which no kernel error ever equals —
// does not.
func TestIsBindRetryableWindows(t *testing.T) {
	for _, err := range []error{syscall.WSAEACCES, wsaeaddrinuse} {
		if !isBindRetryable(err) {
			t.Fatalf("%v must be retryable", err)
		}
		wrapped := fmt.Errorf("routing: internal DNS listen tcp: %w", err)
		if !isBindRetryable(wrapped) {
			t.Fatalf("wrapped %v must be retryable", err)
		}
	}
	if isBindRetryable(syscall.EACCES) {
		t.Fatalf("invented syscall.EACCES must NOT be retryable (no kernel error equals it)")
	}
	if isBindRetryable(syscall.EADDRINUSE) {
		t.Fatalf("invented syscall.EADDRINUSE must NOT be retryable (the kernel returns WSAEADDRINUSE, 10048)")
	}
}
