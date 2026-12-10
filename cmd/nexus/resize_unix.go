//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"golang.org/x/term"
)

// watchResize forwards local terminal resizes to the attached session.
//
// Unix: the kernel delivers SIGWINCH on every resize; the handler
// re-reads the size and sends it. The returned func stops delivery;
// call it (deferred) when the attach ends.
//
// Windows has no SIGWINCH — see resize_windows.go, which polls.
func watchResize(stdinFD int, id string, send func(*nexusv1.SendInputRequest) error) func() {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGWINCH)
	go func() {
		for range sigCh {
			if c, r, err := term.GetSize(stdinFD); err == nil {
				_ = send(&nexusv1.SendInputRequest{SessionId: id, Cols: int32(c), Rows: int32(r)})
			}
		}
	}()
	return func() { signal.Stop(sigCh) }
}
