package terminal

import (
	"context"
	"os/exec"
	"runtime"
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

// TestPtySessionMerged (I5-E route B round 2, reverting the I4
// split): a pty session's stdout and stderr arrive merged on the
// pty, both tagged "stdout" — "echo out" and "echo err >&2" land
// on the same stream. The I4 split (stderr on a pipe, tagged
// "stderr") made bash non-interactive: no prompt, no job control,
// Ctrl+C killed the session (see TestPtySessionInteractive).
func TestPtySessionMerged(t *testing.T) {
	ex := NewLocalExecutor()
	h, err := ex.StartSession(context.Background(), "echo split-out; echo split-err >&2", 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	deadline := time.Now().Add(10 * time.Second)
	for !(seen["split-out"] && seen["split-err"]) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for merged output, saw %v", seen)
		}
		select {
		case c, ok := <-h.Out():
			if !ok {
				t.Fatalf("output closed before both markers arrived, saw %v", seen)
			}
			if strings.Contains(string(c.Data), "split-out") {
				if c.Stream != "stdout" {
					t.Fatalf("split-out arrived on %q, want stdout (merged)", c.Stream)
				}
				seen["split-out"] = true
			}
			if strings.Contains(string(c.Data), "split-err") {
				if c.Stream != "stdout" {
					t.Fatalf("split-err arrived on %q, want stdout (merged)", c.Stream)
				}
				seen["split-err"] = true
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for merged output, saw %v", seen)
		}
	}
	if err := h.Wait(); err != nil {
		t.Fatalf("session wait: %v", err)
	}
}

// TestPtySessionInteractive (I5-E route B round 2): a pty session's
// shell is interactive. With the I4 stderr split, bash ran
// non-interactive (`$-` without `i`): no prompt, no readline, and
// Ctrl+C killed the session instead of interrupting the foreground
// job. With stderr back on the pty, bash is interactive: `$-`
// contains `i`, Ctrl+C interrupts `sleep` without killing the
// shell, and Tab completes.
func TestPtySessionInteractive(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("interactive bash is a Unix pty behaviour")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	ex := NewLocalExecutor()
	h, err := ex.StartSession(context.Background(), "bash", 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Kill() }()

	var mu sync.Mutex
	var sb strings.Builder
	go func() {
		for c := range h.Out() {
			mu.Lock()
			sb.Write(c.Data)
			mu.Unlock()
		}
	}()
	output := func() string {
		mu.Lock()
		defer mu.Unlock()
		return sb.String()
	}
	// waitFor waits for needle in the output produced after mark
	// (the byte offset when the step started), so an earlier step's
	// identical text cannot satisfy a later step.
	waitFor := func(t *testing.T, mark int, needle string, timeout time.Duration) {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			if out := output(); len(out) > mark && strings.Contains(out[mark:], needle) {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %q in output after offset %d; full output:\n%s", needle, mark, output())
	}

	// 1. Interactive: `$-` contains `i`.
	mark := len(output())
	if _, err := h.WriteInput([]byte("echo FLAGS=$-\n")); err != nil {
		t.Fatalf("write input: %v", err)
	}
	// The echoed input line ("echo FLAGS=$-") also contains the
	// substring "FLAGS=", so wait until the parsed token is a real
	// flag set, not the echoed "$-".
	flags := ""
	{
		deadline := time.Now().Add(10 * time.Second)
		for {
			out := output()
			if i := strings.LastIndex(out, "FLAGS="); i >= 0 {
				rest := out[i+len("FLAGS="):]
				if j := strings.IndexAny(rest, " \r\n"); j >= 0 {
					flags = rest[:j]
				} else {
					flags = rest
				}
				if flags != "" && flags != "$-" {
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for shell flags; full output:\n%s", out)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	if !strings.Contains(flags, "i") {
		t.Fatalf("shell flags = %q, want interactive (contains i); full output:\n%s", flags, output())
	}

	// 2. Ctrl+C interrupts the foreground job, not the shell.
	mark = len(output())
	if _, err := h.WriteInput([]byte("sleep 30\n")); err != nil {
		t.Fatalf("write input: %v", err)
	}
	time.Sleep(time.Second) // let sleep start
	if _, err := h.WriteInput([]byte("\x03")); err != nil {
		t.Fatalf("write input: %v", err)
	}
	if _, err := h.WriteInput([]byte("echo AFTER-CTRL-C\n")); err != nil {
		t.Fatalf("write input: %v", err)
	}
	waitFor(t, mark, "AFTER-CTRL-C", 10*time.Second)
	select {
	case <-h.Done():
		t.Fatalf("session died after Ctrl+C; output:\n%s", output())
	default:
	}

	// 3. Tab completes. The completion target must be a name no
	// system binary provides: in the CI runner image another
	// command matches "ec*" (probe 2026-12-10: with a fake
	// "eclipse" in PATH, "ec\t" only rings the bell), so
	// completing "ec" is ambiguous there. A shell function with
	// a unique name is unambiguous in any PATH.
	if _, err := h.WriteInput([]byte("nxrtb3probe() { :; }; echo NXRTB3-DEF-OK\n")); err != nil {
		t.Fatalf("write input: %v", err)
	}
	// The echoed input line contains the marker text, so wait
	// until it has appeared twice — once as the echo, once as
	// the command's own output. (Line endings in the pty stream
	// are bare \r, and bracketed-paste sequences intervene, so
	// no line-start anchor is stable here.)
	{
		deadline := time.Now().Add(10 * time.Second)
		for {
			if strings.Count(output()[mark:], "NXRTB3-DEF-OK") >= 2 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for NXRTB3-DEF-OK output; full output:\n%s", output())
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	mark = len(output())
	if _, err := h.WriteInput([]byte("nxrtb3prob\t")); err != nil {
		t.Fatalf("write input: %v", err)
	}
	waitFor(t, mark, "nxrtb3probe ", 10*time.Second)

	if _, err := h.WriteInput([]byte("\n")); err != nil {
		t.Fatalf("write input: %v", err)
	}
}

// TestPtySession: a pty session shows a shell's output and accepts
// input. (Stdout and stderr are merged on the pty — see
// TestPtySessionMerged; this test only asserts the output arrives.)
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
