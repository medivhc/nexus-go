package terminal

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// blockingExecutor is an Executor whose StartSession blocks until
// release is closed, so a test can hold a rebirth in flight across
// a Close.
type blockingExecutor struct {
	once    sync.Once
	started chan struct{}
	release chan struct{}
	mu      sync.Mutex
	handles []*fakeHandle
}

func newBlockingExecutor() *blockingExecutor {
	return &blockingExecutor{started: make(chan struct{}), release: make(chan struct{})}
}

func (e *blockingExecutor) StartSession(ctx context.Context, command string, cols, rows int) (SessionHandle, error) {
	e.once.Do(func() { close(e.started) })
	<-e.release
	h := newFakeHandle()
	e.mu.Lock()
	e.handles = append(e.handles, h)
	e.mu.Unlock()
	return h, nil
}

func (e *blockingExecutor) RunExec(ctx context.Context, argv []string, env map[string]string, timeout time.Duration) (ExecResult, error) {
	return ExecResult{}, nil
}

func (e *blockingExecutor) RunExecStream(ctx context.Context, argv []string, env map[string]string, timeout time.Duration, onChunk func(stream string, data []byte)) (ExecResult, error) {
	return e.RunExec(ctx, argv, env, timeout)
}

func (e *blockingExecutor) lastHandle() *fakeHandle {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.handles) == 0 {
		return nil
	}
	return e.handles[len(e.handles)-1]
}

func writeOneLocalSession(t *testing.T, dir string) {
	t.Helper()
	recs := []SessionRecord{{
		ID: "sess-e2m6test", Device: "self", Command: "echo hi",
		State: core.SessionDetached, Cols: 80, Rows: 24,
		CreatedAt: time.Now(),
	}}
	if err := saveSessions(dir, recs); err != nil {
		t.Fatal(err)
	}
}

// TestCloseWaitsForInFlightRebirth (I5-E2, m6): Close waits for a
// rebirth that is still spawning instead of returning while it runs
// behind Close. The rebirth completes, its handle is collected by
// Close's kill loop, and the session's process is killed — nothing
// is left running after Close returns.
func TestCloseWaitsForInFlightRebirth(t *testing.T) {
	dir := t.TempDir()
	writeOneLocalSession(t, dir)
	exec := newBlockingExecutor()
	m := NewManager(dir, "self", testPeer(1), newFakeRoster(), exec, nil)
	m.rebirthWaitTimeout = 10 * time.Second
	if err := m.Load(); err != nil {
		t.Fatal(err)
	}
	// The rebirth is now blocked inside StartSession.
	select {
	case <-exec.started:
	case <-time.After(5 * time.Second):
		t.Fatal("rebirth never started")
	}
	// Release it 300ms in: Close must still be waiting then.
	go func() {
		time.Sleep(300 * time.Millisecond)
		close(exec.release)
	}()
	start := time.Now()
	if err := m.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if took := time.Since(start); took < 200*time.Millisecond {
		t.Fatalf("Close returned after %v, want it to wait for the in-flight rebirth (~300ms)", took)
	}
	h := exec.lastHandle()
	if h == nil {
		t.Fatal("rebirth never produced a handle")
	}
	h.mu.Lock()
	killed := h.killed
	h.mu.Unlock()
	if !killed {
		t.Fatal("rebirth handle was not killed by Close")
	}
	m.mu.Lock()
	n := m.rebirthCount
	m.mu.Unlock()
	if n != 0 {
		t.Fatalf("rebirthCount = %d after Close, want 0", n)
	}
}

// TestCloseDoesNotHangOnStuckRebirth (I5-E2, m6): the wait is
// bounded — a rebirth wedged in StartSession past the timeout does
// not stall shutdown. The late rebirth then kills its own handle
// instead of registering a pump Close will never wait for, and
// Close has already returned.
func TestCloseDoesNotHangOnStuckRebirth(t *testing.T) {
	dir := t.TempDir()
	writeOneLocalSession(t, dir)
	exec := newBlockingExecutor()
	m := NewManager(dir, "self", testPeer(1), newFakeRoster(), exec, nil)
	m.rebirthWaitTimeout = 100 * time.Millisecond
	if err := m.Load(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-exec.started:
	case <-time.After(5 * time.Second):
		t.Fatal("rebirth never started")
	}
	start := time.Now()
	if err := m.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("Close took %v with a stuck rebirth, want it bounded (~100ms)", took)
	}
	// Now let the stuck rebirth proceed: it must kill its own
	// handle and register no pump, not panic, not hang.
	close(exec.release)
	waitFor(t, 5*time.Second, func() bool {
		m.mu.Lock()
		n := m.rebirthCount
		m.mu.Unlock()
		return n == 0
	})
	h := exec.lastHandle()
	if h == nil {
		t.Fatal("late rebirth never produced a handle")
	}
	h.mu.Lock()
	killed := h.killed
	h.mu.Unlock()
	if !killed {
		t.Fatal("late rebirth did not kill its own handle after Close")
	}
	m.mu.Lock()
	pumps := m.pumpCount
	m.mu.Unlock()
	if pumps != 0 {
		t.Fatalf("pumpCount = %d after late rebirth, want 0 (no pump registered past Close)", pumps)
	}
}
