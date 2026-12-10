package vault

import (
	"testing"
	"time"
)

// collectRuns drains n run timestamps from ch or fails.
func collectRuns(t *testing.T, ch chan time.Time, n int, timeout time.Duration) []time.Time {
	t.Helper()
	var out []time.Time
	deadline := time.After(timeout)
	for len(out) < n {
		select {
		case ts := <-ch:
			out = append(out, ts)
		case <-deadline:
			t.Fatalf("got %d runs, want %d in %v", len(out), n, timeout)
		}
	}
	return out
}

// TestPushGateCoalescesRapidFires (I5-D2, M-1): 10 fires in one
// burst produce exactly 2 rounds — the immediate one and one
// trailing round at the end of the window — not 10.
func TestPushGateCoalescesRapidFires(t *testing.T) {
	runs := make(chan time.Time, 16)
	gate := NewPushGate(200*time.Millisecond, func(name string) { runs <- time.Now() })
	start := time.Now()
	for i := 0; i < 10; i++ {
		gate.Fire("s")
	}
	got := collectRuns(t, runs, 2, 2*time.Second)
	if got[0].Sub(start) > 100*time.Millisecond {
		t.Fatalf("first round started %v after the burst, want < 100ms", got[0].Sub(start))
	}
	if gap := got[1].Sub(got[0]); gap < 150*time.Millisecond {
		t.Fatalf("trailing round only %v after the first, want >= 150ms (window 200ms)", gap)
	}
	select {
	case ts := <-runs:
		t.Fatalf("third round at %v, want exactly 2", ts)
	case <-time.After(400 * time.Millisecond):
	}
}

// TestPushGateTrailingRoundAfterRunning (I5-D2): a fire that arrives
// while a round is running is not lost — one trailing round follows
// the running one, and no more.
func TestPushGateTrailingRoundAfterRunning(t *testing.T) {
	runs := make(chan time.Time, 16)
	unblock := make(chan struct{})
	first := true
	gate := NewPushGate(50*time.Millisecond, func(name string) {
		runs <- time.Now()
		if first {
			first = false
			<-unblock
		}
	})
	gate.Fire("s")
	collectRuns(t, runs, 1, 2*time.Second)
	gate.Fire("s") // arrives while the first round is blocked
	gate.Fire("s") // second arrival merges into the same trailing round
	close(unblock)
	collectRuns(t, runs, 1, 2*time.Second)
	select {
	case ts := <-runs:
		t.Fatalf("third round at %v, want exactly 2", ts)
	case <-time.After(300 * time.Millisecond):
	}
}

// TestPushGateIndependentNames (I5-D2): the gate is per name —
// firing one name does not delay another's round.
func TestPushGateIndependentNames(t *testing.T) {
	runs := make(chan string, 16)
	gate := NewPushGate(time.Second, func(name string) { runs <- name })
	gate.Fire("a")
	gate.Fire("b")
	deadline := time.After(2 * time.Second)
	seen := map[string]bool{}
	for len(seen) < 2 {
		select {
		case name := <-runs:
			seen[name] = true
		case <-deadline:
			t.Fatalf("saw %v, want both a and b promptly", seen)
		}
	}
}
