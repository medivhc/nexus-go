//go:build windows

package main

import (
	"time"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"golang.org/x/term"
)

// watchResize forwards local terminal resizes to the attached session.
//
// Windows has no SIGWINCH, and the console input event for buffer-size
// changes (WINDOW_BUFFER_SIZE_EVENT) cannot be used here: the stdin
// pump in attachLoop owns console input, and a second reader would
// steal keystrokes. So this polls term.GetSize every 500ms and sends
// only on change. The cost is one cheap console query per tick and a
// worst-case ~500ms lag on the remote size; the initial size is sent
// by attachLoop before this starts, so a resize is never lost, only
// briefly delayed. The returned func stops the poller; call it
// (deferred) when the attach ends.
func watchResize(stdinFD int, id string, send func(*nexusv1.SendInputRequest) error) func() {
	stop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		cols, rows := 0, 0
		if c, r, err := term.GetSize(stdinFD); err == nil {
			cols, rows = c, r
		}
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if c, r, err := term.GetSize(stdinFD); err == nil && (c != cols || r != rows) {
					cols, rows = c, r
					_ = send(&nexusv1.SendInputRequest{SessionId: id, Cols: int32(c), Rows: int32(r)})
				}
			}
		}
	}()
	return func() { close(stop) }
}
