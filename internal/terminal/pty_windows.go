//go:build windows

package terminal

import (
	"os/exec"

	"github.com/creack/pty"
)

// startPtySession runs cmd in a pty (Windows): stdout and stderr stay
// merged on the pty, tagged "stdout" — the split (pty_unix.go) needs a
// separate stderr pipe plus Setsid/Setctty, which has no Windows
// equivalent in this shape. ConPTY split is future work; the merge is
// stated here, not hidden.
func startPtySession(cmd *exec.Cmd, cols, rows int) (SessionHandle, error) {
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	master, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
	if err != nil {
		return nil, err
	}
	h := &ptySession{cmd: cmd, master: master, out: make(chan chunk, 16), done: make(chan struct{}), stop: make(chan struct{})}
	go h.pump()
	return h, nil
}
