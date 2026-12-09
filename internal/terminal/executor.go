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
// "$SHELL -c <command>". On Unix stdout stays on the pty and stderr
// is split onto a pipe (see pty_unix.go): output chunks are tagged
// "stdout" or "stderr". On Windows both stay merged on the pty
// (pty_windows.go).
func (e *localExecutor) StartSession(ctx context.Context, command string, cols, rows int) (SessionHandle, error) {
	var cmd *exec.Cmd
	if command == "" {
		sh, _ := defaultShell()
		cmd = exec.CommandContext(ctx, sh)
	} else {
		sh, _ := defaultShell()
		cmd = exec.CommandContext(ctx, sh, "-c", command)
	}
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	return startPtySession(cmd, cols, rows)
}

type ptySession struct {
	cmd    *exec.Cmd
	master *os.File
	// errR, when non-nil (Unix split path), is the read end of the
	// child's stderr pipe. Nil on the Windows merged path.
	errR *os.File
	out  chan chunk
	done chan struct{}
	// stop unblocks readers that are mid-send when the session ends.
	// It is closed exactly once, by pump, after the process is
	// reaped; readers select on it when offering a chunk.
	stop chan struct{}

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
//
// Two readers feed one channel: the pty master ("stdout") and, on the
// Unix split path, the stderr pipe ("stderr"). The master reader is
// the lifetime signal — it ends when the process exits (or the master
// is closed by Kill). The stderr reader may outlive the process (a
// grandchild holding stderr open), so pump does NOT wait for it
// unboundedly: after reaping, it gets a short drain grace, then stop
// closes (unblocking any mid-send) and the pipe is closed (unblocking
// any mid-read). Trailing stderr from a lingering grandchild after
// the grace is lost; the session's own stderr is already in the
// kernel pipe buffer and drains inside the grace.
func (h *ptySession) pump() {
	defer close(h.out)
	defer close(h.done)
	masterDone := make(chan struct{})
	go func() {
		defer close(masterDone)
		h.readLoop(h.master, "stdout")
	}()
	errDone := make(chan struct{})
	if h.errR != nil {
		go func() {
			defer close(errDone)
			h.readLoop(h.errR, "stderr")
		}()
	} else {
		close(errDone)
	}
	<-masterDone
	h.mu.Lock()
	h.waitErr = h.cmd.Wait()
	h.mu.Unlock()
	h.closeMaster()
	select {
	case <-errDone:
	case <-time.After(200 * time.Millisecond):
	}
	close(h.stop)
	if h.errR != nil {
		_ = h.errR.Close()
	}
	<-errDone
}

// readLoop copies one stream into h.out until EOF/error, tagging each
// chunk. A send that cannot proceed because the session is ending
// (stop closed) returns instead of blocking forever on a channel
// nobody drains anymore.
func (h *ptySession) readLoop(f *os.File, stream string) {
	buf := make([]byte, OutputChunkBytes)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			data := append([]byte(nil), buf[:n]...)
			select {
			case h.out <- chunk{Stream: stream, Data: data}:
			case <-h.stop:
				return
			}
		}
		if err != nil {
			return
		}
	}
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
	// Kill the whole process group, not just the session leader:
	// the leader's children share its group (Setsid in
	// startPtySession), and the pty SIGHUP on master close does not
	// reliably reach them — live (2026-12-09) a revoked peer's
	// `sleep 300` survived TerminatePeer while its leader died.
	// Same shape as the exec watchdog's group kill. On Windows
	// killProcessGroup degrades to the single-process kill.
	_ = killProcessGroup(h.cmd.Process.Pid)
	// Closing the master unblocks the pump reader; SIGKILL ends the
	// process itself (already covered by the group kill above, kept
	// as the backstop if the group kill missed). A process the group
	// kill already reaped reports "already finished": that is the
	// outcome Kill wants, not an error.
	h.closeMaster()
	if err := h.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	return nil
}

// Hangup is the graceful half of CloseSession: SIGHUP to the
// session's process group, plus closing the pty master.
//
// The SIGHUP is sent EXPLICITLY, not left to the master close: Go's
// os.File.Close defers the real close while the pump's readLoop is
// blocked in Read on the master (verified 2026-12-09: Close returns
// nil, the fd stays open, the reader stays blocked — the close only
// lands when the Read returns). So a master close alone never
// delivers the tty hangup while the session is running; the explicit
// signal is what ends the process, and the deferred close then
// completes when the Read returns on the process's death. A process
// that ignores SIGHUP (nohup, or a trap) keeps running — the caller
// retries with Kill. Unlike Kill, Hangup never marks the session
// dead itself: the pump does that when the process exits.
//
// On Windows there is no SIGHUP, so the graceful close is just the
// master close (ConPTY does not deliver a hangup signal); a Windows
// process may survive it, and Kill is the reliable path there.
func (h *ptySession) Hangup() error {
	if h.cmd.Process == nil {
		return nil
	}
	// The leader is its own process group (Setsid in
	// startPtySession); SIGHUP to -pid reaches the whole group.
	_ = hangupProcessGroup(h.cmd.Process.Pid)
	h.closeMaster()
	return nil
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
	return e.RunExecStream(ctx, argv, env, timeout, nil)
}

// RunExecStream is RunExec with live output (I4 M4 polish: Exec output
// used to arrive only after the command finished). The lanes are real
// OS pipes, not StdoutPipe/StderrPipe: os/exec passes an *os.File
// straight to the child, so cmd.Wait does not race the copy goroutines
// (the race that forced the old boundedBuffer-writer shape: Wait
// closes pipe read ends as soon as the process exits, randomly
// dropping a lane — reproduced 2026-12-09, ~1 in 300 fast execs).
// Instead the copy goroutines drain the pipes and the caller waits for
// them after Wait, with a grace period for a grandchild that inherited
// a lane: after the grace, the read ends are closed and the result
// uses whatever was captured (the same 2s grace the old WaitDelay
// gave). onChunk, when non-nil, is called per chunk as it arrives and
// must not block (see the Executor interface).
func (e *localExecutor) RunExecStream(ctx context.Context, argv []string, env map[string]string, timeout time.Duration, onChunk func(stream string, data []byte)) (ExecResult, error) {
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
	outR, outW, err := os.Pipe()
	if err != nil {
		return ExecResult{}, fmt.Errorf("terminal: exec stdout pipe: %w", err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		_ = outR.Close()
		_ = outW.Close()
		return ExecResult{}, fmt.Errorf("terminal: exec stderr pipe: %w", err)
	}
	cmd.Stdout = outW
	cmd.Stderr = errW
	if err := cmd.Start(); err != nil {
		_ = outR.Close()
		_ = outW.Close()
		_ = errR.Close()
		_ = errW.Close()
		return ExecResult{}, fmt.Errorf("terminal: exec start %q: %w", argv[0], err)
	}
	// The parent's copies of the write ends must close: EOF on the
	// read ends arrives only when every writer is gone — the child
	// on exit, and us, now.
	_ = outW.Close()
	_ = errW.Close()

	var outBuf, errBuf boundedBuffer
	// copy drains one lane into its buffer (and the live callback)
	// until EOF or until stop closes the read end. done closes when
	// the goroutine exits, so the caller can wait for the drain.
	copy := func(r *os.File, buf *boundedBuffer, stream string, done chan struct{}) {
		defer close(done)
		chunk := make([]byte, OutputChunkBytes)
		for {
			n, rerr := r.Read(chunk)
			if n > 0 {
				data := append([]byte(nil), chunk[:n]...)
				_, _ = buf.Write(data)
				if onChunk != nil {
					onChunk(stream, data)
				}
			}
			if rerr != nil {
				return
			}
		}
	}
	outDone := make(chan struct{})
	errDone := make(chan struct{})
	go copy(outR, &outBuf, "stdout", outDone)
	go copy(errR, &errBuf, "stderr", errDone)

	// CommandContext kills the process itself on timeout; the group
	// kill below covers children it does not know about. The watchdog
	// exits when done closes; done is closed the moment Wait returns
	// (below), and RunExecStream then waits briefly for the watchdog
	// to observe it — so a ctx fire racing Wait's return cannot kill
	// a pid the OS has already recycled for another process. The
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

	// Drain grace: the pipes hold whatever the child wrote before
	// exiting; the copiers finish on EOF. A grandchild holding a
	// lane open must not stall the answer past the grace: after it,
	// the read ends close, the copiers exit, and the result uses
	// whatever was captured. (Same 2s grace the old WaitDelay gave.)
	drainTimer := time.NewTimer(2 * time.Second)
	defer drainTimer.Stop()
	drainedOut, drainedErr := false, false
	for !(drainedOut && drainedErr) {
		select {
		case <-outDone:
			drainedOut = true
		case <-errDone:
			drainedErr = true
		case <-drainTimer.C:
			drainedOut, drainedErr = true, true
		}
	}
	// Unblock any copier still stuck on a lane a grandchild holds.
	_ = outR.Close()
	_ = errR.Close()
	<-outDone
	<-errDone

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
	}
	// A timeout kill reports exit code -1 with Timeout set, so the
	// caller can tell "killed for time" from "exited 1".
	if timedOut {
		res.ExitCode = -1
	}
	return res, nil
}
