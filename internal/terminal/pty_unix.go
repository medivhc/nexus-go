//go:build !windows

package terminal

import (
	"os/exec"
	"syscall"

	"github.com/creack/pty"
)

// startPtySession runs cmd in a pty with stdout and stderr MERGED on
// the pty slave: stdin, stdout, and stderr all use the slave, exactly
// like the Windows path (pty_windows.go) and like creack/pty's
// StartWithSize. Output chunks are all tagged "stdout".
//
// This is a revert of the I4 split (stderr on a separate pipe, tagged
// "stderr"), done in I5-E route B round 2 because the split broke
// the terminal's primary purpose — an interactive shell. Bash decides
// interactivity from isatty(stdin) AND isatty(stderr): with stderr
// on a pipe, bash runs non-interactive — no prompt, no job control,
// no readline — and Ctrl+C kills the shell instead of interrupting
// the foreground job (reproduced live 2026-12-10: `$-` = `hBs`, no
// `i`; with stderr back on the pty, `$-` = `himBHs`, prompt present,
// Ctrl+C only interrupts). The I4 doc assumed "the prompt still
// arrives (tagged stderr)" — false: a non-interactive bash prints no
// prompt at all, so there was nothing to arrive.
//
// The split's payoff — separate stdout/stderr lane tags in the
// scrollback — was consumed by no renderer: the CLI prints both
// lanes to stdout and the web page ignores the stream tag. Exec
// (structured, R09/R19) keeps its real three-lane split over pipes;
// only pty sessions merge.
//
// The child is a session leader with the pty slave as its controlling
// terminal (Setsid + Setctty, Ctty 0 = stdin = the slave), mirroring
// what creack/pty's StartWithSize does.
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
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		_ = master.Close()
		_ = slave.Close()
		return nil, err
	}
	// The parent's copy of the slave closes: it belongs to the child
	// alone now.
	_ = slave.Close()
	h := &ptySession{cmd: cmd, master: master, out: make(chan chunk, 16), done: make(chan struct{}), stop: make(chan struct{})}
	go h.pump()
	return h, nil
}
