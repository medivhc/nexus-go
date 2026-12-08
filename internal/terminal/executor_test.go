package terminal

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestExecEcho: stdout/stderr/exit code stay three separate lanes.
func TestExecEcho(t *testing.T) {
	ex := NewLocalExecutor()
	res, err := ex.RunExec(context.Background(),
		[]string{"sh", "-c", "echo out; echo err >&2; exit 3"}, nil, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "out\n" {
		t.Fatalf("stdout = %q, want %q", res.Stdout, "out\n")
	}
	if string(res.Stderr) != "err\n" {
		t.Fatalf("stderr = %q, want %q", res.Stderr, "err\n")
	}
	if res.ExitCode != 3 {
		t.Fatalf("exit code = %d, want 3", res.ExitCode)
	}
	if res.Timeout || res.Truncated {
		t.Fatalf("unexpected flags: timeout=%v truncated=%v", res.Timeout, res.Truncated)
	}
}

// TestExecEnv: env vars are added on top of the daemon environment.
func TestExecEnv(t *testing.T) {
	ex := NewLocalExecutor()
	res, err := ex.RunExec(context.Background(),
		[]string{"sh", "-c", "echo $NEXUS_TEST_MARKER"}, map[string]string{"NEXUS_TEST_MARKER": "mark-42"}, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(res.Stdout)) != "mark-42" {
		t.Fatalf("stdout = %q, want mark-42", res.Stdout)
	}
}

// TestExecTimeout: a command that outlives its budget is killed as a
// group (no orphaned sleep) and reports Timeout with exit code -1.
func TestExecTimeout(t *testing.T) {
	ex := NewLocalExecutor()
	start := time.Now()
	res, err := ex.RunExec(context.Background(),
		[]string{"sh", "-c", "sleep 30"}, nil, 500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("exec took %v; the timeout kill did not fire", time.Since(start))
	}
	if !res.Timeout {
		t.Fatal("expected Timeout=true")
	}
	if res.ExitCode != -1 {
		t.Fatalf("exit code = %d, want -1 on timeout", res.ExitCode)
	}
}

// TestExecTruncation: output past MaxExecOutputBytes is truncated and
// the result says so (R10: the boundary is marked, not hidden).
func TestExecTruncation(t *testing.T) {
	ex := NewLocalExecutor()
	res, err := ex.RunExec(context.Background(),
		[]string{"sh", "-c", "head -c 2000000 /dev/zero | tr '\\0' 'a'"}, nil, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated {
		t.Fatal("expected Truncated=true for 2 MiB of output")
	}
	if len(res.Stdout) != MaxExecOutputBytes {
		t.Fatalf("stdout kept %d bytes, want the %d cap", len(res.Stdout), MaxExecOutputBytes)
	}
}

// TestExecNotFound is an error, not a fake exit code.
func TestExecNotFound(t *testing.T) {
	ex := NewLocalExecutor()
	if _, err := ex.RunExec(context.Background(),
		[]string{"nexus-no-such-program-xyz"}, nil, 10*time.Second); err == nil {
		t.Fatal("expected an error for a missing program")
	}
}

// TestPtySession: a pty session shows a prompt-less shell's output and
// accepts input. (A pty merges stderr into stdout by the terminal's
// own nature — the test only asserts the merged stream arrives.)
func TestPtySession(t *testing.T) {
	ex := NewLocalExecutor()
	h, err := ex.StartSession(context.Background(), "echo pty-hello", 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Kill() }()
	deadline := time.Now().Add(5 * time.Second)
	var sb strings.Builder
loop:
	for time.Now().Before(deadline) {
		select {
		case c, ok := <-h.Out():
			if !ok {
				break loop
			}
			sb.Write(c.Data)
			if strings.Contains(sb.String(), "pty-hello") {
				break loop
			}
		case <-time.After(100 * time.Millisecond):
		}
	}
	if !strings.Contains(sb.String(), "pty-hello") {
		t.Fatalf("pty output %q never contained pty-hello", sb.String())
	}
	// The echo command exits on its own; Wait reports it.
	waitFor(t, 5*time.Second, func() bool {
		select {
		case <-h.Done():
			return true
		default:
			return false
		}
	})
}

// TestPtySessionResize: Resize works while the session is alive, and
// Kill ends it. (Resizing after the process has already exited is a
// clean "pty is closed" error, not a race — the echo test above
// exercises the exit path instead.)
func TestPtySessionResize(t *testing.T) {
	ex := NewLocalExecutor()
	h, err := ex.StartSession(context.Background(), "sleep 30", 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Kill() }()
	if err := h.Resize(120, 40); err != nil {
		t.Fatalf("resize on a live session: %v", err)
	}
	if err := h.Kill(); err != nil {
		t.Fatalf("kill: %v", err)
	}
	waitFor(t, 5*time.Second, func() bool {
		select {
		case <-h.Done():
			return true
		default:
			return false
		}
	})
}
