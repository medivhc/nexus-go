package relay

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// TestAcceptCounts (I5-D2, M-1): Serve records every Accept outcome
// — "ok" for a completed handshake, one per-reason key for failures —
// so the accept drain rate is a number, not a log grep.
func TestAcceptCounts(t *testing.T) {
	// Failure half: an always-failing transport with a refused-style
	// error must accumulate under "refused", not "other".
	before := AcceptCounts()
	hub := newFakeHub()
	tr := newFakeTransport(t, hub)
	addr := mustAddr("127.0.0.1:14490")
	if err := tr.Listen(addr); err != nil {
		t.Fatal(err)
	}
	root := newRootKey(t)
	store := newMemStore(tr.self, tr.priv, root)
	flaky := &alwaysFailAcceptTransport{Transport: tr, failErr: errors.New("transport: accept handshake: dial tcp 10.0.0.1:4433: connect: connection refused")}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := &Server{Transport: flaky, Store: store, Self: tr.self, Logger: &testLogger{}, AcceptWorkers: 1}
	go func() { _ = srv.Serve(ctx) }()
	t.Cleanup(func() { _ = tr.Close() })
	deadline := time.Now().Add(5 * time.Second)
	for {
		if AcceptCounts()["refused"]-before["refused"] >= 10 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("refused accepts did not reach +10 in 5s: %v", AcceptCounts())
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()

	// Success half: one real dial through a plain server must
	// accumulate under "ok".
	before = AcceptCounts()
	hub2 := newFakeHub()
	tr2 := newFakeTransport(t, hub2)
	addr2 := mustAddr("127.0.0.1:14491")
	if err := tr2.Listen(addr2); err != nil {
		t.Fatal(err)
	}
	store2 := newMemStore(tr2.self, tr2.priv, root)
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	srv2 := &Server{Transport: tr2, Store: store2, Self: tr2.self, Logger: &testLogger{}, AcceptWorkers: 1}
	go func() { _ = srv2.Serve(ctx2) }()
	t.Cleanup(func() { _ = tr2.Close() })
	client := newFakeTransport(t, hub2)
	conn, err := client.Dial(ctx2, tr2.self, []netip.AddrPort{addr2})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	deadline = time.Now().Add(5 * time.Second)
	for {
		if AcceptCounts()["ok"]-before["ok"] >= 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("ok accepts did not reach +1 in 5s: %v", AcceptCounts())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// delayedAcceptTransport sleeps before each Accept: it simulates the
// application handshake latency (about 1 RTT; ~330ms to the far node)
// that capped the old single-loop drain rate.
type delayedAcceptTransport struct {
	Transport
	delay time.Duration
}

func (d *delayedAcceptTransport) Accept(ctx context.Context) (Conn, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(d.delay):
	}
	return d.Transport.Accept(ctx)
}

// drainElapsed runs Serve with the given worker count, dials n
// connections, and returns how long the accepts took to drain
// (measured on AcceptCounts()["ok"]). The client ends are closed on
// return so the server's handleConn loops exit.
func drainElapsed(t *testing.T, workers, n int, delay time.Duration) time.Duration {
	t.Helper()
	hub := newFakeHub()
	tr := newFakeTransport(t, hub)
	addr := mustAddr("127.0.0.1:14492")
	if err := tr.Listen(addr); err != nil {
		t.Fatal(err)
	}
	root := newRootKey(t)
	store := newMemStore(tr.self, tr.priv, root)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := &Server{Transport: &delayedAcceptTransport{Transport: tr, delay: delay}, Store: store, Self: tr.self, Logger: &testLogger{}, AcceptWorkers: workers}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx) }()
	t.Cleanup(func() { _ = tr.Close() })
	before := AcceptCounts()["ok"]
	client := newFakeTransport(t, hub)
	var conns []Conn
	for i := 0; i < n; i++ {
		c, err := client.Dial(ctx, tr.self, []netip.AddrPort{addr})
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		conns = append(conns, c)
	}
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	start := time.Now()
	deadline := start.Add(10 * time.Second)
	for {
		if AcceptCounts()["ok"]-before >= uint64(n) {
			return time.Since(start)
		}
		if time.Now().After(deadline) {
			t.Fatalf("workers=%d: only %d/%d accepts drained in 10s", workers, AcceptCounts()["ok"]-before, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestServeParallelAcceptDrainsFaster (I5-D2, M-1): with a 200ms
// handshake latency per Accept, 6 connections drain in ~200ms with
// 6 workers but take >= 1200ms with 1 worker (the old serial
// behaviour). Bounds leave 3–5x slack for a loaded machine:
// parallel must finish inside 700ms, serial must exceed 1000ms.
func TestServeParallelAcceptDrainsFaster(t *testing.T) {
	parallel := drainElapsed(t, 6, 6, 200*time.Millisecond)
	if parallel > 700*time.Millisecond {
		t.Fatalf("6 workers drained 6 x 200ms accepts in %v, want < 700ms", parallel)
	}
	serial := drainElapsed(t, 1, 6, 200*time.Millisecond)
	if serial < 1000*time.Millisecond {
		t.Fatalf("1 worker drained 6 x 200ms accepts in %v, want > 1000ms (serial must be slow)", serial)
	}
	t.Logf("drain: 6 workers %v, 1 worker %v", parallel, serial)
}

// TestServeAcceptPressureLogsParallel (I5-D2): the pressure detector
// still fires when the failures come from several workers at once
// (shared tracker, not per-loop state).
func TestServeAcceptPressureLogsParallel(t *testing.T) {
	hub := newFakeHub()
	tr := newFakeTransport(t, hub)
	addr := mustAddr("127.0.0.1:14493")
	if err := tr.Listen(addr); err != nil {
		t.Fatal(err)
	}
	root := newRootKey(t)
	store := newMemStore(tr.self, tr.priv, root)
	lg := &testLogger{}
	failErr := errors.New("transport: accept handshake: read handshake: Application error 0x0 (remote): dial: superseded")
	flaky := &alwaysFailAcceptTransport{Transport: tr, failErr: failErr}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := &Server{Transport: flaky, Store: store, Self: tr.self, Logger: lg, AcceptWorkers: 4}
	go func() { _ = srv.Serve(ctx) }()
	t.Cleanup(func() { _ = tr.Close() })
	deadline := time.Now().Add(10 * time.Second)
	for {
		if strings.Contains(lg.String(), "accept pressure:") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no accept-pressure line in 10s with 4 workers, log so far: %q", lg.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := lg.String(); !strings.Contains(got, "superseded=10") {
		t.Fatalf("pressure line lacks superseded=10: %q", got)
	}
}
