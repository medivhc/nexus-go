//go:build !windows

package terminal

import (
	"os"
	"os/exec"
	"syscall"

	"github.com/creack/pty"
)

// startPtySession runs cmd in a pty with stdout and stderr SPLIT (I4
// M4 polish): stdout stays on the pty (the interactive terminal: prompt,
// job control, window size), while stderr goes to a separate pipe.
// Output chunks are tagged "stdout" or "stderr" accordingly, so a
// re-attaching client (or a log) can tell them apart — the old
// StartWithSize shape merged both into one stream tagged "stdout".
//
// The split has one honest cost, stated here and in doc.go: a program
// that checks isatty(stderr) — an interactive shell's prompt is the
// classic case (bash prints PS1 to stderr) — now sees a pipe, not a
// tty. The prompt still arrives (tagged "stderr") and attach clients
// print both lanes to the same terminal, so nothing looks different;
// only the tag, and isatty(stderr), change.
//
// The child is a session leader with the pty slave as its controlling
// terminal (Setsid + Setctty, Ctty 0 = stdin = the slave), mirroring
// what creack/pty's StartWithSize does — only the stderr fd differs.
func startPtySession(cmd *exec.Cmd, cols, rows int) (SessionHandle, error) {
	master, slave, err := pty.Open()
	if err != nil {
		return nil, err
	}
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	if err := pty.Setsize(master, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)}); err != nil {
		_ = master.Close()
		_ = slave.Close()
		return nil, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		_ = master.Close()
		_ = slave.Close()
		return nil, err
	}
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = errW
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		_ = master.Close()
		_ = slave.Close()
		_ = errR.Close()
		_ = errW.Close()
		return nil, err
	}
	// The parent's copies close: the slave is the child's alone, and
	// the pipe's write end belongs to the child — EOF on errR arrives
	// only when the child (and any stderr-holding grandchild) is gone.
	_ = slave.Close()
	_ = errW.Close()
	h := &ptySession{cmd: cmd, master: master, errR: errR, out: make(chan chunk, 16), done: make(chan struct{}), stop: make(chan struct{})}
	go h.pump()
	return h, nil
}
