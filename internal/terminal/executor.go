package terminal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/creack/pty"
)

// localExecutor runs commands on this machine: pty sessions for
// OpenSession/Attach, piped runs for Exec. It is the only place in
// this package that touches the OS process table (DESIGN §2: drivers
// live at the edges, core stays pure — terminal is a module, not core).

type localExecutor struct{}

// NewLocalExecutor returns the production Executor.
func NewLocalExecutor() Executor { return &localExecutor{} }

// defaultShell is the shell a session runs when the open request names
// no command: $SHELL when set, else sh.
func defaultShell() (string, []string) {
	sh := os.Getenv("SHELL")
	if sh == "" {
		sh = "sh"
	}
	return sh, nil
}

// StartSession runs command in a pty. An empty command starts the
// default shell interactively; a non-empty command runs through
// "$SHELL -c <command>". The pty merges stdout and stderr (see doc.go:
// the merge is the terminal's own doing, and output is tagged stdout).
func (e *localExecutor) StartSession(ctx context.Context, command string, cols, rows int) (SessionHandle, error) {
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	var cmd *exec.Cmd
	if command == "" {
		sh, _ := defaultShell()
		cmd = exec.CommandContext(ctx, sh)
	} else {
		sh, _ := defaultShell()
		cmd = exec.CommandContext(ctx, sh, "-c", command)
	}
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	master, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
	if err != nil {
		return nil, fmt.Errorf("terminal: start pty session: %w", err)
	}
	h := &ptySession{cmd: cmd, master: master, out: make(chan chunk, 16), done: make(chan struct{})}
	go h.pump()
	return h, nil
}

type ptySession struct {
	cmd    *exec.Cmd
	master *os.File
	out    chan chunk
	done   chan struct{}

	mu      sync.Mutex
	waitErr error
	killed  bool
	// masterClosed guards the master against concurrent Close and
	// Setsize: creack/pty's Setsize calls f.Fd() directly, which
	// races with os.File.Close's internal destroy (race detector
	// catch). Reads/Writes go through the poller and are safe, but
	// Close and Setsize must be serialized here.
	masterClosed bool
}

// closeMaster closes the pty master once, under mu, so it can never
// race with Resize's Setsize.
func (h *ptySession) closeMaster() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.masterClosed {
		return
	}
	h.masterClosed = true
	_ = h.master.Close()
}

// pump reads pty output until the process exits, then reaps it and
// closes Out and Done. The executor leaves Seq zero: the Manager stamps
// the absolute scrollback offset when it appends the chunk.
func (h *ptySession) pump() {
	defer close(h.out)
	defer close(h.done)
	buf := make([]byte, OutputChunkBytes)
	for {
		n, err := h.master.Read(buf)
		if n > 0 {
			data := append([]byte(nil), buf[:n]...)
			h.out <- chunk{Stream: "stdout", Data: data}
		}
		if err != nil {
			break
		}
	}
	h.mu.Lock()
	h.waitErr = h.cmd.Wait()
	h.mu.Unlock()
	h.closeMaster()
}

func (h *ptySession) Out() <-chan chunk { return h.out }

func (h *ptySession) WriteInput(p []byte) (int, error) { return h.master.Write(p) }

func (h *ptySession) Resize(cols, rows int) error {
	if cols <= 0 || rows <= 0 {
		return fmt.Errorf("terminal: resize needs positive cols/rows, got %dx%d", cols, rows)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.masterClosed {
		return fmt.Errorf("terminal: pty is closed")
	}
	return pty.Setsize(h.master, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
}

func (h *ptySession) Kill() error {
	h.mu.Lock()
	h.killed = true
	h.mu.Unlock()
	if h.cmd.Process == nil {
		return nil
	}
	// Closing the master unblocks the pump reader; SIGKILL ends the
	// process itself. The pty also delivers SIGHUP to the foreground
	// process group on master close, so children of the session die
	// with it instead of lingering.
	h.closeMaster()
	return h.cmd.Process.Kill()
}

func (h *ptySession) Wait() error {
	<-h.done
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.waitErr
}

func (h *ptySession) Done() <-chan struct{} { return h.done }

// boundedBuffer captures one Exec stream up to MaxExecOutputBytes; past
// the cap it keeps the first bytes and reports Truncated. Keeping the
// head (not the tail) is deliberate: the start of a command's output is
// usually where the reason for a failure lives.
type boundedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len() >= MaxExecOutputBytes {
		b.truncated = true
		return len(p), nil
	}
	room := MaxExecOutputBytes - b.buf.Len()
	if len(p) > room {
		b.truncated = true
		p = p[:room]
	}
	return b.buf.Write(p)
}

func (b *boundedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

func (b *boundedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

// RunExec runs argv with pipes: stdout, stderr, and the exit code stay
// three separate lanes (R09). On timeout the whole process group is
// killed, so a `sh -c "sleep 100"` does not leave the sleep behind.
func (e *localExecutor) RunExec(ctx context.Context, argv []string, env map[string]string, timeout time.Duration) (ExecResult, error) {
	if len(argv) == 0 {
		return ExecResult{}, fmt.Errorf("terminal: exec needs a command")
	}
	timeout = ClampExecTimeout(timeout)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	setProcessGroup(cmd)
	cmd.Env = os.Environ()
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	// The lanes are written directly, not via StdoutPipe/StderrPipe:
	// cmd.Wait closes pipe read ends as soon as the process exits,
	// racing the caller's copy goroutines and randomly dropping a
	// lane (reproduced 2026-12-09: ~1 in 300 fast execs returned an
	// empty lane with the right exit code; TestRunExecNoLaneLoss
	// covers it). With Stdout/Stderr set to writers, os/exec runs
	// the copying goroutines itself and Wait awaits them, so the
	// lanes are complete by the time Wait returns.
	var outBuf, errBuf boundedBuffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	// A grandchild holding a lane open must not stall the answer
	// past a short grace period: after WaitDelay, Wait closes the
	// pipes and returns ErrWaitDelay, and the result uses whatever
	// was captured.
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		return ExecResult{}, fmt.Errorf("terminal: exec start %q: %w", argv[0], err)
	}
	// CommandContext kills the process itself on timeout; the group
	// kill below covers children it does not know about. The watchdog
	// exits when done closes; done is closed the moment Wait returns
	// (below), and RunExec then waits briefly for the watchdog to
	// observe it — so a ctx fire racing Wait's return cannot kill a
	// pid the OS has already recycled for another process. The
	// guarantee is not absolute: a watchdog already inside
	// killProcessGroup when done closes still issues that one kill
	// (its target is the process group, and the group is reaped with
	// the process, so the window is the kill syscall itself, not an
	// unbounded race after reaping).
	done := make(chan struct{})
	watchdogDone := make(chan struct{})
	go func() {
		defer close(watchdogDone)
		select {
		case <-ctx.Done():
			if cmd.Process != nil {
				_ = killProcessGroup(cmd.Process.Pid)
			}
		case <-done:
		}
	}()
	waitErr := cmd.Wait()
	close(done)
	// Rendezvous: give the watchdog a short moment to see done
	// before this function returns and the caller reuses anything.
	select {
	case <-watchdogDone:
	case <-time.After(100 * time.Millisecond):
	}

	timedOut := ctx.Err() == context.DeadlineExceeded

	res := ExecResult{
		Stdout:    outBuf.Bytes(),
		Stderr:    errBuf.Bytes(),
		Timeout:   timedOut,
		Truncated: outBuf.Truncated() || errBuf.Truncated(),
		ExitCode:  -1,
	}
	if waitErr == nil {
		res.ExitCode = 0
	} else if exitErr, ok := waitErr.(*exec.ExitError); ok {
		res.ExitCode = exitErr.ExitCode()
	} else if errors.Is(waitErr, exec.ErrWaitDelay) && cmd.ProcessState != nil {
		// Grace expired with a lane still held open: the exit code
		// is known, the captured lanes are what we have.
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	// A timeout kill reports exit code -1 with Timeout set, so the
	// caller can tell "killed for time" from "exited 1".
	if timedOut {
		res.ExitCode = -1
	}
	return res, nil
}
