//go:build !windows

package routing

import (
	"errors"
	"fmt"
	"syscall"
	"testing"
)

// TestIsBindRetryable pins the retry predicate: a taken port
// retries, a wrapped taken port retries, anything else does not.
func TestIsBindRetryable(t *testing.T) {
	if !isBindRetryable(syscall.EADDRINUSE) {
		t.Fatalf("EADDRINUSE must be retryable")
	}
	wrapped := fmt.Errorf("routing: internal DNS listen tcp: %w", syscall.EADDRINUSE)
	if !isBindRetryable(wrapped) {
		t.Fatalf("wrapped EADDRINUSE must be retryable")
	}
	for _, err := range []error{syscall.ECONNREFUSED, syscall.EACCES, errors.New("boom")} {
		if isBindRetryable(err) {
			t.Fatalf("%v must NOT be retryable", err)
		}
	}
}
