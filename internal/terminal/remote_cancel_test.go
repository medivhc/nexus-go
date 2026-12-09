package terminal

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// TestRemoteExecCancelKillsCommand (I4 M9, remote-cancel fix): an agent
// task cancelled mid-step must stop the remote command too — not just
// the local wait. Before the fix the client blocked in readFrame until
// the exec timeout (the task ctx was never consulted) and the server
// never learned the caller left (a silent command produces no write
// error), so a `sleep` on the remote daemon ran to completion after
// Cancel had already timed out. The client now closes the stream on
// ctx cancel; the server watches for the close and kills the exec's
// process group.
func TestRemoteExecCancelKillsCommand(t *testing.T) {
	selfA, selfB := testPeer(1), testPeer(2)
	devA := core.Device{PeerID: selfA, Name: "alpha"}
	devB := core.Device{PeerID: selfB, Name: "beta"}
	rosterA := newFakeRoster(devA, devB)
	rosterB := newFakeRoster(devA, devB)

	inner := NewLocalExecutor()
	rec := &recordingExecutor{inner: inner}
	server := NewManager(t.TempDir(), "beta", selfB, rosterB, rec, nil)
	if err := server.Load(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })

	hub := &linkHub{server: server, peer: selfA}
	client := testManager(t, t.TempDir(), "alpha", selfA, rosterA, &fakeExecutor{}, hub.dialer())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		_, err := client.ExecStream(ctx, ExecRequest{
			Device:  "beta",
			Argv:    []string{"sh", "-c", "sleep 58"},
			Timeout: 60 * time.Second,
		}, nil)
		errCh <- err
	}()

	// Wait for the command to actually start on the server before
	// cancelling, so the test exercises a running exec, not a race
	// with the dial.
	waitFor(t, 10*time.Second, func() bool {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		return rec.started
	})
	cancel()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("client exec returned %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("client exec did not return within 10s of cancel")
	}

	// The server must have cancelled the exec's context and the
	// executor must have returned (its watchdog kills the group).
	waitFor(t, 10*time.Second, func() bool {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		return rec.cancelled && rec.returned
	})

	// Belt and braces: no sleep process may survive on this machine.
	if runtime.GOOS == "linux" {
		out, _ := exec.Command("pgrep", "-f", "sleep 58").Output()
		if len(out) > 0 {
			t.Fatalf("remote sleep survived cancel: pgrep found %q", out)
		}
	}
}

// TestRemoteExecStreamReturnsOnContextCancel (client half of the fix,
// isolated): with a server that never replies, cancelling the ctx
// must end the call promptly instead of waiting for the exec timeout.
func TestRemoteExecStreamReturnsOnContextCancel(t *testing.T) {
	selfA, selfB := testPeer(1), testPeer(2)
	devB := core.Device{PeerID: selfB, Name: "beta"}
	roster := newFakeRoster(
		core.Device{PeerID: selfA, Name: "alpha"},
		devB,
	)
	// A dialer whose stream never answers: the server end reads the
	// kind byte and drains the exec frame, then stays silent.
	c, s := net.Pipe()
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	go func() {
		var kind [1]byte
		_, _ = s.Read(kind[:])
		_, _ = io.Copy(io.Discard, s) // drain, never reply
	}()
	dialer := &Dialer{
		Direct: func(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (Conn, error) {
			return &memConn{
				open: func(k byte) (Stream, error) { return &memStream{c}, nil },
			}, nil
		},
	}
	client := testManager(t, t.TempDir(), "alpha", selfA, roster, &fakeExecutor{}, dialer)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		_, err := client.ExecStream(ctx, ExecRequest{
			Device:  "beta",
			Argv:    []string{"sleep", "60"},
			Timeout: 30 * time.Second,
		}, nil)
		errCh <- err
	}()
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("exec returned %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("exec did not return within 5s of cancel")
	}
}

// recordingExecutor delegates to a real Executor and records the
// exec lifecycle: started, ctx cancelled, returned.
type recordingExecutor struct {
	inner Executor

	mu        sync.Mutex
	started   bool
	cancelled bool
	returned  bool
}

func (e *recordingExecutor) StartSession(ctx context.Context, command string, cols, rows int) (SessionHandle, error) {
	return e.inner.StartSession(ctx, command, cols, rows)
}

func (e *recordingExecutor) RunExec(ctx context.Context, argv []string, env map[string]string, timeout time.Duration) (ExecResult, error) {
	return e.inner.RunExec(ctx, argv, env, timeout)
}

func (e *recordingExecutor) RunExecStream(ctx context.Context, argv []string, env map[string]string, timeout time.Duration, onChunk func(stream string, data []byte)) (ExecResult, error) {
	e.mu.Lock()
	e.started = true
	e.mu.Unlock()
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			e.mu.Lock()
			e.cancelled = true
			e.mu.Unlock()
		case <-done:
		}
	}()
	res, err := e.inner.RunExecStream(ctx, argv, env, timeout, onChunk)
	close(done)
	e.mu.Lock()
	e.returned = true
	e.mu.Unlock()
	return res, err
}
