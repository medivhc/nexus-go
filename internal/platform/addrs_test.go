package platform

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

// TestAddrWatcherDetectsChanges drives the watcher with a scripted
// address list: add, then remove, then stable. The watcher must emit
// exactly the two real changes (with correct deltas) and stay silent
// on stable polls.
func TestAddrWatcherDetectsChanges(t *testing.T) {
	a := mustAddr("10.0.0.1")
	b := mustAddr("10.0.0.2")
	steps := [][]netip.Addr{
		{a},    // baseline (silent)
		{a},    // stable (silent)
		{a, b}, // add b
		{a, b}, // stable (silent)
		{b},    // remove a
		{b},    // stable (silent)
	}
	var mu sync.Mutex
	i := 0
	w := NewAddrWatcher(5 * time.Millisecond)
	w.listFn = func() ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		if i >= len(steps) {
			return steps[len(steps)-1], nil
		}
		s := steps[i]
		i++
		return append([]netip.Addr(nil), s...), nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.Start(ctx)
	defer w.Stop()

	want := []struct {
		added, removed []netip.Addr
	}{
		{added: []netip.Addr{b}},
		{removed: []netip.Addr{a}},
	}
	for k, wantCh := range want {
		select {
		case ch, ok := <-w.Changes():
			if !ok {
				t.Fatalf("change %d: channel closed early", k)
			}
			if len(ch.Added) != len(wantCh.added) || len(ch.Removed) != len(wantCh.removed) {
				t.Fatalf("change %d: got added=%v removed=%v, want added=%v removed=%v", k, ch.Added, ch.Removed, wantCh.added, wantCh.removed)
			}
			for j, a := range wantCh.added {
				if ch.Added[j] != a {
					t.Fatalf("change %d: added[%d] = %v, want %v", k, j, ch.Added[j], a)
				}
			}
			for j, r := range wantCh.removed {
				if ch.Removed[j] != r {
					t.Fatalf("change %d: removed[%d] = %v, want %v", k, j, ch.Removed[j], r)
				}
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("change %d: no change event within 2s", k)
		}
	}
	// No third event: the trailing stable polls stay silent.
	select {
	case ch, ok := <-w.Changes():
		if ok {
			t.Fatalf("unexpected third change event: %+v", ch)
		}
	case <-time.After(100 * time.Millisecond):
	}
}

// TestAddrWatcherStopClosesChannel: Stop ends the loop and closes
// Changes; a second Stop is a no-op (no panic on double close).
func TestAddrWatcherStopClosesChannel(t *testing.T) {
	w := NewAddrWatcher(5 * time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.Start(ctx)
	w.Stop()
	w.Stop()
	select {
	case _, ok := <-w.Changes():
		if ok {
			t.Fatal("Changes still open after Stop")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Changes did not close after Stop")
	}
}

// TestAddrWatcherContextCancelEndsLoop: cancelling the Start context
// ends polling and closes Changes, even without Stop.
func TestAddrWatcherContextCancelEndsLoop(t *testing.T) {
	w := NewAddrWatcher(5 * time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	w.Start(ctx)
	cancel()
	select {
	case _, ok := <-w.Changes():
		if ok {
			t.Fatal("Changes still open after ctx cancel")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Changes did not close after ctx cancel")
	}
}

// TestAddrWatcherDoubleStartOnePoller: two Starts must not spawn two
// pollers racing on the channel — a single list change produces
// exactly one event.
func TestAddrWatcherDoubleStartOnePoller(t *testing.T) {
	a := mustAddr("10.0.0.1")
	b := mustAddr("10.0.0.2")
	var mu sync.Mutex
	step := 0
	w := NewAddrWatcher(5 * time.Millisecond)
	w.listFn = func() ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		step++
		if step <= 2 {
			return []netip.Addr{a}, nil
		}
		return []netip.Addr{a, b}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.Start(ctx)
	w.Start(ctx)
	defer w.Stop()
	select {
	case <-w.Changes():
	case <-time.After(2 * time.Second):
		t.Fatal("no change event after double Start")
	}
	select {
	case ch, ok := <-w.Changes():
		if ok {
			t.Fatalf("duplicate change event from double Start: %+v", ch)
		}
	case <-time.After(100 * time.Millisecond):
	}
}

// TestDiffAddrs is the pure set-difference unit test.
func TestDiffAddrs(t *testing.T) {
	a, b, c := mustAddr("10.0.0.1"), mustAddr("10.0.0.2"), mustAddr("10.0.0.3")
	added, removed := diffAddrs([]netip.Addr{a, b}, []netip.Addr{b, c})
	if len(added) != 1 || added[0] != c {
		t.Fatalf("added = %v, want [%v]", added, c)
	}
	if len(removed) != 1 || removed[0] != a {
		t.Fatalf("removed = %v, want [%v]", removed, a)
	}
	added, removed = diffAddrs([]netip.Addr{a}, []netip.Addr{a})
	if len(added) != 0 || len(removed) != 0 {
		t.Fatalf("identical sets: added=%v removed=%v, want none", added, removed)
	}
}

// TestListAddrsRealMachine is a smoke test on the real list: it must
// return at least the loopback address, sorted and de-duplicated.
func TestListAddrsRealMachine(t *testing.T) {
	addrs, err := listAddrs()
	if err != nil {
		t.Fatalf("listAddrs: %v", err)
	}
	if len(addrs) == 0 {
		t.Fatal("listAddrs returned no addresses (loopback should always be present)")
	}
	seen := map[netip.Addr]struct{}{}
	for i, a := range addrs {
		if _, dup := seen[a]; dup {
			t.Fatalf("duplicate address %v", a)
		}
		seen[a] = struct{}{}
		if i > 0 && addrs[i-1].Compare(a) >= 0 {
			t.Fatalf("addresses not sorted: %v", addrs)
		}
		if a.IsUnspecified() {
			t.Fatalf("unspecified address %v leaked into the list", a)
		}
	}
}
