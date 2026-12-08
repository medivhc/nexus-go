package terminal

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// TestAttachDeadSessionAfterLoad (A2): a session that was dead when
// the daemon stopped must still be dead after Load — attaching to it
// replays its scrollback and then ends, never hangs waiting for an
// exit event no pump will ever send. Before the fix, Load left
// dead=false on the restored session, so attach registered a live
// subscriber whose channel nobody would ever close.
func TestAttachDeadSessionAfterLoad(t *testing.T) {
	dir := t.TempDir()
	self := testPeer(1)
	dev := core.Device{PeerID: self, Name: "alpha"}
	roster := newFakeRoster(dev)
	recs := []SessionRecord{{
		ID:      "dead-0001",
		Device:  "alpha",
		Command: "echo done",
		State:   core.SessionDead,
		Cols:    80,
		Rows:    24,
		Scrollback: []scrollbackChunk{
			{Stream: "stdout", Data: []byte("done\n")},
		},
	}}
	if err := saveSessions(dir, recs); err != nil {
		t.Fatal(err)
	}
	mgr := testManager(t, dir, "alpha", self, roster, &fakeExecutor{}, nil)
	if err := mgr.Load(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sub, err := mgr.Attach(ctx, "dead-0001", 0)
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	for _, c := range sub.Replay {
		sb.Write(c.Data)
	}
	if sb.String() != "done\n" {
		t.Fatalf("replay = %q, want %q", sb.String(), "done\n")
	}
	select {
	case _, ok := <-sub.C:
		if ok {
			t.Fatal("subscription channel delivered a chunk from a dead session, want it closed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("attach to a dead session did not end within 2s (hangs waiting for an exit event)")
	}
}

// TestOpenSetsCreatedAt (B5): a session opened locally carries a
// non-zero creation timestamp in its persisted record.
func TestOpenSetsCreatedAt(t *testing.T) {
	self := testPeer(1)
	dev := core.Device{PeerID: self, Name: "alpha"}
	roster := newFakeRoster(dev)
	mgr := testManager(t, t.TempDir(), "alpha", self, roster, &fakeExecutor{}, nil)
	if err := mgr.Load(); err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	id, err := mgr.Open(context.Background(), "alpha", "tail -f /dev/null")
	if err != nil {
		t.Fatal(err)
	}
	recs := mgr.List()
	if len(recs) != 1 || recs[0].ID != id {
		t.Fatalf("List = %+v, want the one opened session", recs)
	}
	if recs[0].CreatedAt.IsZero() {
		t.Fatal("CreatedAt is zero, want it set at open time")
	}
	if recs[0].CreatedAt.Before(before) {
		t.Fatalf("CreatedAt = %v, before the test started (%v)", recs[0].CreatedAt, before)
	}
}

// TestClampExecTimeout (Mn3): Exec timeouts are clamped into
// (0, MaxExecTimeout]: a non-positive timeout becomes the 30s
// default and a huge one is capped at 1h, so a client cannot ask
// the daemon to wait unboundedly (or for days) on one command.
func TestClampExecTimeout(t *testing.T) {
	if got := ClampExecTimeout(0); got != DefaultExecTimeout {
		t.Fatalf("ClampExecTimeout(0) = %v, want %v", got, DefaultExecTimeout)
	}
	if got := ClampExecTimeout(-time.Second); got != DefaultExecTimeout {
		t.Fatalf("ClampExecTimeout(-1s) = %v, want %v", got, DefaultExecTimeout)
	}
	if got := ClampExecTimeout(24 * time.Hour); got != MaxExecTimeout {
		t.Fatalf("ClampExecTimeout(24h) = %v, want %v", got, MaxExecTimeout)
	}
	if got := ClampExecTimeout(time.Minute); got != time.Minute {
		t.Fatalf("ClampExecTimeout(1m) = %v, want 1m", got)
	}
}

// TestManagerExecClampsTimeout (Mn3): the clamp is applied on the
// Manager.Exec path, not just the helper — a 24h request must reach
// the executor as 1h.
func TestManagerExecClampsTimeout(t *testing.T) {
	self := testPeer(1)
	dev := core.Device{PeerID: self, Name: "alpha"}
	roster := newFakeRoster(dev)
	ex := &fakeExecutor{}
	var seenTimeout time.Duration
	ex.execFunc = func(ctx context.Context, argv []string, env map[string]string, timeout time.Duration) (ExecResult, error) {
		seenTimeout = timeout
		return ExecResult{}, nil
	}
	mgr := testManager(t, t.TempDir(), "alpha", self, roster, ex, nil)
	if err := mgr.Load(); err != nil {
		t.Fatal(err)
	}
	_, err := mgr.Exec(context.Background(), ExecRequest{
		Device:  "alpha",
		Argv:    []string{"true"},
		Timeout: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if seenTimeout != MaxExecTimeout {
		t.Fatalf("executor saw timeout %v, want the 1h clamp", seenTimeout)
	}
}
