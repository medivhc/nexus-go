package terminal

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// Migration tests (§8.1 fix): in-flight streams survive silent loss.
// The production failure was INPUT-DROP — one-way silent loss, where
// the writer sees no error and the reader sees nothing. These tests
// reproduce it in-process with blackholeConn (see fake_test.go): the
// client's reads block until its rolling liveness deadline, no byte
// is ever delivered, and the path can be re-dialed around.

// shrinkTimings shortens the §8.1 timings on both managers of a pair
// (production values: heartbeat 1s, liveness 3s, frame 30s). It sets
// per-Manager fields, never the package vars: a leftover goroutine
// from another test (an exec finisher, a pump still draining) may
// still be reading those, and -race flags the unordered write
// (caught 2026-12-09). The managers are per-test, so no restore is
// needed.
func shrinkTimings(client, server *Manager, frameTimeout time.Duration) {
	for _, m := range []*Manager{client, server} {
		m.hbInterval = 50 * time.Millisecond
		m.livenessTimeoutOverride = 150 * time.Millisecond
		m.frameTimeoutOverride = frameTimeout
	}
}

// migrationPair is a client/server Manager pair over a linkHub with
// shrunk liveness timings. The server's executor is exB.
func migrationPair(t *testing.T, frameTimeout time.Duration) (*Manager, *Manager, *linkHub, *fakeExecutor) {
	t.Helper()
	selfA, selfB := testPeer(1), testPeer(2)
	devA := core.Device{PeerID: selfA, Name: "alpha"}
	devB := core.Device{PeerID: selfB, Name: "beta"}
	rosterA := newFakeRoster(devA, devB)
	rosterB := newFakeRoster(devA, devB)

	exB := &fakeExecutor{}
	server := NewManager(t.TempDir(), "beta", selfB, rosterB, exB, nil)
	if err := server.Load(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })

	hub := &linkHub{server: server, peer: selfA}
	client := testManager(t, t.TempDir(), "alpha", selfA, rosterA, &fakeExecutor{}, hub.dialer())
	shrinkTimings(client, server, frameTimeout)
	return client, server, hub, exB
}

// TestAttachHeartbeat: an idle attach stream carries "hb" frames, so
// the client's rolling read deadline has something to observe. The
// test reads raw frames (the pump swallows heartbeats), and fails if
// no heartbeat arrives within 2s of the last frame received.
func TestAttachHeartbeat(t *testing.T) {
	client, _, _, _ := migrationPair(t, 2*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, err := client.Open(ctx, "beta", "tail -f /dev/null")
	if err != nil {
		t.Fatal(err)
	}
	devB := core.Device{PeerID: testPeer(2), Name: "beta"}
	conn, stream, err := client.openTerminalStream(ctx, devB)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stream.Close(); _ = conn.Close() }()
	setFrameDeadline(stream, client.frameTimeout())
	if err := writeFrame(stream, &wireFrame{Type: "attach", ID: id, From: 0}); err != nil {
		t.Fatal(err)
	}
	clearFrameDeadline(stream)
	sawResumed := false
	for {
		// Per-frame read deadline (I5-A2, review N3): a single
		// absolute 2s deadline conflates "resumed arrived late"
		// with "no heartbeat", so under -race load a late resumed
		// could eat the heartbeat budget and fail a healthy
		// stream. Each frame gets its own 2s budget; a silent
		// stream still fails within 2s of the last frame received.
		// (Widening the absolute budget to 5s would only mask the
		// conflation and slow the failure case.)
		_ = stream.SetReadDeadline(time.Now().Add(2 * time.Second))
		f, err := readFrame(stream)
		if err != nil {
			t.Fatalf("reading attach frames: %v", err)
		}
		switch f.Type {
		case "resumed":
			sawResumed = true
		case "hb":
			if !sawResumed {
				t.Fatal("heartbeat arrived before resumed")
			}
			return
		}
	}
}

// TestAttachSurvivesBlackhole: the §8.1 terminal leg in miniature.
// After the first tick the path goes silently dead (INPUT-DROP); the
// server keeps producing into scrollback; the client must detect the
// silence, re-dial, resume from its offset, and deliver ticks 2–4
// exactly once, then keep receiving live output.
func TestAttachSurvivesBlackhole(t *testing.T) {
	client, _, hub, exB := migrationPair(t, 2*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, err := client.Open(ctx, "beta", "tail -f /dev/null")
	if err != nil {
		t.Fatal(err)
	}
	sub, err := client.Attach(ctx, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	handle := exB.lastHandle()
	if handle == nil {
		t.Fatal("server created no session process")
	}
	handle.emit("stdout", "one\n")
	if got := readChunks(t, sub, 1, 5*time.Second); got != "one\n" {
		t.Fatalf("before blackhole: got %q, want %q", got, "one\n")
	}

	// Silent loss: no error anywhere, no byte delivered.
	hub.blackholeCurrent(true)
	handle.emit("stdout", "two\n")
	handle.emit("stdout", "three\n")

	if got := readChunks(t, sub, 2, 10*time.Second); got != "two\nthree\n" {
		t.Fatalf("after blackhole+resume: got %q, want %q", got, "two\nthree\n")
	}
	handle.emit("stdout", "four\n")
	if got := readChunks(t, sub, 1, 5*time.Second); got != "four\n" {
		t.Fatalf("live after resume: got %q, want %q", got, "four\n")
	}
}

// TestServeExecSurvivesLongOutput (Bug A): the old serveExec held one
// 30s absolute write deadline across the whole exec, so any exec
// writing output after 30s died on a healthy path. With FrameTimeout
// shrunk to 300ms, an exec emitting its only output at 600ms must
// still deliver — under the old code the write would fail at the
// expired entry deadline and the exec would be cancelled.
func TestServeExecSurvivesLongOutput(t *testing.T) {
	client, _, _, exB := migrationPair(t, 300*time.Millisecond)
	exB.streamFunc = func(ctx context.Context, argv []string, env map[string]string, timeout time.Duration, onChunk func(stream string, data []byte)) (ExecResult, error) {
		time.Sleep(600 * time.Millisecond)
		onChunk("stdout", []byte("late-tick\n"))
		return ExecResult{Stdout: []byte("late-tick\n"), ExitCode: 0}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := client.Exec(ctx, ExecRequest{
		Device:  "beta",
		Argv:    []string{"sh", "-c", "sleep 1; echo late-tick"},
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("exec emitting past the old absolute deadline failed: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit code %d, want 0", res.ExitCode)
	}
	if string(res.Stdout) != "late-tick\n" {
		t.Fatalf("stdout %q, want %q", res.Stdout, "late-tick\n")
	}
}

// TestExecSurvivesBlackhole: the §8.1 run leg in miniature. The exec
// emits four ticks; the path goes silently dead after the client has
// seen two. The client must re-dial, resume from its offset, and
// deliver all four ticks exactly once with the right exit code —
// the command itself is never re-run.
func TestExecSurvivesBlackhole(t *testing.T) {
	client, _, hub, exB := migrationPair(t, 2*time.Second)
	var mu sync.Mutex
	var got strings.Builder
	runs := 0
	exB.streamFunc = func(ctx context.Context, argv []string, env map[string]string, timeout time.Duration, onChunk func(stream string, data []byte)) (ExecResult, error) {
		mu.Lock()
		runs++
		mu.Unlock()
		for _, tick := range []string{"tick-1\n", "tick-2\n", "tick-3\n", "tick-4\n"} {
			select {
			case <-ctx.Done():
				return ExecResult{}, ctx.Err()
			case <-time.After(150 * time.Millisecond):
			}
			onChunk("stdout", []byte(tick))
		}
		return ExecResult{ExitCode: 0}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	seen := 0
	res, err := client.ExecStream(ctx, ExecRequest{
		Device:  "beta",
		Argv:    []string{"sh", "-c", "for i in 1 2 3 4; do echo tick-$i; sleep 1; done"},
		Timeout: 10 * time.Second,
	}, func(stream string, data []byte) {
		mu.Lock()
		got.Write(data)
		seen++
		if seen == 2 {
			// The client has tick-1 and tick-2; kill the path
			// silently mid-exec. tick-3 and tick-4 are journaled
			// server-side and must be replayed on resume.
			hub.blackholeCurrent(true)
		}
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("exec over blackholed path failed: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit code %d, want 0", res.ExitCode)
	}
	mu.Lock()
	defer mu.Unlock()
	if got.String() != "tick-1\ntick-2\ntick-3\ntick-4\n" {
		t.Fatalf("live output %q, want %q (exactly once)", got.String(), "tick-1\ntick-2\ntick-3\ntick-4\n")
	}
	if runs != 1 {
		t.Fatalf("exec ran %d times, want 1 (resume must not re-run the command)", runs)
	}
}

// TestExecResumeGraceKillsAbandoned: a client that never resumes must
// not leave a process running forever. The exec stream is cut and
// re-dials are made to fail, so nobody can resume; the server must
// cancel the exec once the (shrunk) grace expires.
func TestExecResumeGraceKillsAbandoned(t *testing.T) {
	client, server, hub, exB := migrationPair(t, 2*time.Second)
	// Shrink the grace on the server only (a per-Manager field, not
	// the package var — see shrinkTimings).
	server.execGrace = 300 * time.Millisecond

	started := make(chan struct{})
	cancelled := make(chan struct{})
	var once sync.Once
	exB.streamFunc = func(ctx context.Context, argv []string, env map[string]string, timeout time.Duration, onChunk func(stream string, data []byte)) (ExecResult, error) {
		once.Do(func() { close(started) })
		<-ctx.Done()
		close(cancelled)
		return ExecResult{}, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		_, err := client.Exec(ctx, ExecRequest{
			Device:  "beta",
			Argv:    []string{"sleep", "600"},
			Timeout: 60 * time.Second,
		})
		errCh <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("exec did not start server-side")
	}
	// Cut the stream and keep the path down: no resume is possible.
	hub.setFailDial(true)
	hub.Cut()
	select {
	case <-cancelled:
		// The grace fired and the exec was cancelled.
	case <-time.After(5 * time.Second):
		t.Fatal("abandoned exec was not cancelled after the resume grace")
	}
	select {
	case err := <-errCh:
		// The client gives up via its own ctx (or the attempt cap);
		// either way it must not report success for a killed exec.
		if err == nil {
			t.Fatal("client exec returned success for an abandoned exec")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("client exec did not return")
	}
}

// TestExecCancelFrame: an explicit client cancel must kill the exec
// promptly. This exercises the "cancel" frame path (a bare stream
// close only arms the resume grace now, so the frame is what makes
// agent Cancel immediate).
func TestExecCancelFrame(t *testing.T) {
	client, _, _, exB := migrationPair(t, 2*time.Second)
	started := make(chan struct{})
	cancelled := make(chan struct{})
	var once sync.Once
	exB.streamFunc = func(ctx context.Context, argv []string, env map[string]string, timeout time.Duration, onChunk func(stream string, data []byte)) (ExecResult, error) {
		once.Do(func() { close(started) })
		<-ctx.Done()
		close(cancelled)
		return ExecResult{}, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		_, err := client.Exec(ctx, ExecRequest{
			Device:  "beta",
			Argv:    []string{"sleep", "600"},
			Timeout: 60 * time.Second,
		})
		errCh <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("exec did not start server-side")
	}
	cancel()
	select {
	case <-cancelled:
	case <-time.After(3 * time.Second):
		t.Fatal("server did not cancel the exec after the client cancel frame")
	}
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("client exec returned %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client exec did not return after cancel")
	}
}
