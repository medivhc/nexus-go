package terminal

import (
	"context"
	"strings"
	"sync"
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

// TestExecStreamLive (I4 M4 polish): the first chunk of a slow
// command arrives while the command is still running — output is
// live, not delivered in one block after the command finishes.
func TestExecStreamLive(t *testing.T) {
	ex := NewLocalExecutor()
	firstCh := make(chan time.Time, 1)
	var mu sync.Mutex
	var got []string
	start := time.Now()
	res, err := ex.RunExecStream(context.Background(),
		[]string{"sh", "-c", "echo first; sleep 3; echo second"}, nil, 30*time.Second,
		func(stream string, data []byte) {
			mu.Lock()
			got = append(got, stream+":"+string(data))
			mu.Unlock()
			select {
			case firstCh <- time.Now():
			default:
			}
		})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit code = %d, want 0", res.ExitCode)
	}
	firstAt := <-firstCh
	if firstAt.Sub(start) > 2*time.Second {
		t.Fatalf("first chunk arrived at %v, after the 3s command should have been live from the start", firstAt.Sub(start))
	}
	if time.Since(start) < 3*time.Second {
		t.Fatalf("exec returned after %v, want the full 3s command duration", time.Since(start))
	}
	mu.Lock()
	defer mu.Unlock()
	joined := strings.Join(got, "|")
	if !strings.Contains(joined, "first") || !strings.Contains(joined, "second") {
		t.Fatalf("streamed chunks = %q, want first and second", joined)
	}
}

// TestPtySessionSplit (I4 M4 polish): a pty session's stdout and
// stderr arrive as separate tagged streams — "echo out" on stdout,
// "echo err >&2" on stderr — instead of both merged into stdout.
func TestPtySessionSplit(t *testing.T) {
	ex := NewLocalExecutor()
	h, err := ex.StartSession(context.Background(), "echo split-out; echo split-err >&2", 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	deadline := time.Now().Add(10 * time.Second)
	for !(seen["stdout"] && seen["stderr"]) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for split streams, saw %v", seen)
		}
		select {
		case c, ok := <-h.Out():
			if !ok {
				t.Fatalf("output closed before both streams arrived, saw %v", seen)
			}
			if strings.Contains(string(c.Data), "split-out") {
				if c.Stream != "stdout" {
					t.Fatalf("split-out arrived on %q, want stdout", c.Stream)
				}
				seen["stdout"] = true
			}
			if strings.Contains(string(c.Data), "split-err") {
				if c.Stream != "stderr" {
					t.Fatalf("split-err arrived on %q, want stderr", c.Stream)
				}
				seen["stderr"] = true
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for split streams, saw %v", seen)
		}
	}
	if err := h.Wait(); err != nil {
		t.Fatalf("session wait: %v", err)
	}
}

// TestPtySession: a pty session shows a prompt-less shell's output and
// accepts input. (On Unix stderr is split — see TestPtySessionSplit;
// this test only asserts the stdout stream arrives.)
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
