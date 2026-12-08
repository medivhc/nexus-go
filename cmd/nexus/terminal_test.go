package main

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/terminal"
)

// TestAttachHelp states the restart semantics (reborn, not resumed).
func TestAttachHelp(t *testing.T) {
	for _, cmd := range []struct {
		fn   func([]string) error
		args []string
	}{
		{cmdTerminal, []string{"--help"}},
		{cmdAttach, []string{"--help"}},
	} {
		out := captureStdout(t, func() {
			if err := cmd.fn(cmd.args); err != nil {
				t.Fatalf("help: %v", err)
			}
		})
		if !strings.Contains(out, "reborn") || !strings.Contains(out, "not resumed") {
			t.Fatalf("help text %q does not state the restart semantics", out)
		}
	}
}

// TestAttachPipe: with piped stdin (EOF at once), `nexus attach`
// prints the session's scrollback and exits instead of hanging.
func TestAttachPipe(t *testing.T) {
	mgr := testTerminalServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	id, err := mgr.Open(ctx, "alpha", "echo hello-attach")
	if err != nil {
		t.Fatal(err)
	}
	// Wait for the echo to land in scrollback so the replay is
	// deterministic.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		recs := mgr.List()
		if len(recs) == 1 && scrollbackHas(recs[0], "hello-attach") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Piped stdin that is EOF immediately: attach ends at once.
	oldStdin := stdinPipe(t)
	defer func() { restoreStdin(oldStdin) }()
	out := captureStdout(t, func() {
		if err := cmdAttach([]string{id}); err != nil {
			t.Fatalf("attach: %v", err)
		}
	})
	if !strings.Contains(out, "hello-attach") {
		t.Fatalf("attach output %q never contained hello-attach", out)
	}
}

// TestTerminalOpenAttach: `nexus terminal` opens a session and
// attaches; with EOF stdin it prints the output and exits.
func TestTerminalOpenAttach(t *testing.T) {
	testTerminalServer(t)
	oldStdin := stdinPipe(t)
	defer func() { restoreStdin(oldStdin) }()
	out := captureStdout(t, func() {
		if err := cmdTerminal([]string{"alpha", "--command", "echo hello-terminal"}); err != nil {
			t.Fatalf("terminal: %v", err)
		}
	})
	if !strings.Contains(out, "hello-terminal") {
		t.Fatalf("terminal output %q never contained hello-terminal", out)
	}
}

// stdinPipe replaces os.Stdin with a pipe whose write end is closed,
// so reads return EOF at once. It returns the old stdin for restore.
func stdinPipe(t *testing.T) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	old := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { _ = r.Close() })
	return old
}

func restoreStdin(old *os.File) { os.Stdin = old }

func scrollbackHas(rec terminal.SessionRecord, needle string) bool {
	for _, c := range rec.Scrollback {
		if strings.Contains(string(c.Data), needle) {
			return true
		}
	}
	return false
}

// TestAttachDeadSessionExits (A2): attaching to a session whose
// process already exited prints its scrollback and exits — with
// piped (non-TTY) stdin it must not hang waiting for a new exit
// event.
func TestAttachDeadSessionExits(t *testing.T) {
	mgr := testTerminalServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	id, err := mgr.Open(ctx, "alpha", "echo hello-dead")
	if err != nil {
		t.Fatal(err)
	}
	// Wait for the process to exit so the session is dead before
	// we attach (the A2 bug: after a daemon restart a dead session
	// was restored as live and attach hung; the Manager-level
	// regression test covers the restart path directly).
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		recs := mgr.List()
		if len(recs) == 1 && recs[0].State == core.SessionDead {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	recs := mgr.List()
	if len(recs) != 1 || recs[0].State != core.SessionDead {
		t.Fatalf("session state = %+v, want one dead session", recs)
	}
	oldStdin := stdinPipe(t)
	defer func() { restoreStdin(oldStdin) }()
	done := make(chan struct{})
	var out string
	var attachErr error
	go func() {
		defer close(done)
		out = captureStdout(t, func() {
			attachErr = cmdAttach([]string{id})
		})
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("attach to a dead session did not exit within 5s")
	}
	if attachErr != nil {
		t.Fatalf("attach: %v", attachErr)
	}
	if !strings.Contains(out, "hello-dead") {
		t.Fatalf("attach output %q never contained hello-dead", out)
	}
}
