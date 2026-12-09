package terminal

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/observe"
)

// TestObserveTaskEvents (M12): opening a session records TaskStart
// with the command redacted; process exit records TaskEnd.
func TestObserveTaskEvents(t *testing.T) {
	dir := t.TempDir()
	self := testPeer(1)
	ex := &fakeExecutor{}
	m := testManager(t, dir, "alpha", self, newFakeRoster(), ex, nil)
	rec := observe.NewRecorder(nil, 0)
	m.Observe = rec

	id, err := m.Open(context.Background(), "alpha", "echo token=s3cr3t-value-12345")
	if err != nil {
		t.Fatal(err)
	}
	starts := rec.EventsOf("task-start")
	if len(starts) != 1 {
		t.Fatalf("task-start events = %d, want 1", len(starts))
	}
	sev := starts[0].Event.(observe.TaskEvent)
	if sev.ID != id || sev.Kind != "terminal-session" || sev.Status != "started" {
		t.Fatalf("task-start event = %+v", sev)
	}
	if strings.Contains(sev.Name, "s3cr3t-value-12345") {
		t.Fatalf("task-start name leaks the secret: %q", sev.Name)
	}
	if !strings.Contains(sev.Name, "[redacted]") {
		t.Fatalf("task-start name not redacted: %q", sev.Name)
	}

	h := ex.lastHandle()
	if h == nil {
		t.Fatal("no session handle created")
	}
	h.exit()
	waitFor(t, 2*time.Second, func() bool {
		return len(rec.EventsOf("task-end")) == 1
	})
	ends := rec.EventsOf("task-end")
	eev := ends[0].Event.(observe.TaskEvent)
	if eev.ID != id || eev.Status != "finished" || eev.ExitCode != 0 {
		t.Fatalf("task-end event = %+v", eev)
	}
	if eev.DurationMs < 0 {
		t.Fatalf("task-end duration = %d, want >= 0", eev.DurationMs)
	}
}
