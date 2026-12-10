package terminal

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

func testAddrs() []netip.AddrPort {
	a, _ := netip.ParseAddrPort("10.0.0.1:4433")
	return []netip.AddrPort{a}
}

// TestDialDirectWins: the direct attempt establishes first and the
// relay attempts are closed as losers.
func TestDialDirectWins(t *testing.T) {
	peer := testPeer(1)
	direct := &memConn{open: func(byte) (Stream, error) { return nil, nil }}
	d := &Dialer{
		Direct: func(ctx context.Context, p core.PeerID, addrs []netip.AddrPort) (Conn, error) {
			return direct, nil
		},
		RelayCandidates: func(core.PeerID) []RelayCandidate {
			return []RelayCandidate{{Peer: testPeer(9)}}
		},
		DialViaRelay: func(ctx context.Context, relay, target core.PeerID) (Conn, error) {
			time.Sleep(500 * time.Millisecond)
			return &memConn{}, nil
		},
	}
	start := time.Now()
	conn, err := d.Dial(context.Background(), peer, testAddrs())
	if err != nil {
		t.Fatal(err)
	}
	if conn != Conn(direct) {
		t.Fatal("direct connection did not win")
	}
	if time.Since(start) > 400*time.Millisecond {
		t.Fatalf("dial waited for the slow relay loser: %v", time.Since(start))
	}
}

// TestDialRelayFallback: direct fails, the relay path establishes.
func TestDialRelayFallback(t *testing.T) {
	peer := testPeer(1)
	relayConn := &memConn{}
	d := &Dialer{
		Direct: func(ctx context.Context, p core.PeerID, addrs []netip.AddrPort) (Conn, error) {
			return nil, errDialTest
		},
		RelayCandidates: func(core.PeerID) []RelayCandidate {
			return []RelayCandidate{{Peer: testPeer(9)}}
		},
		DialViaRelay: func(ctx context.Context, relay, target core.PeerID) (Conn, error) {
			if relay != testPeer(9) || target != peer {
				t.Errorf("relay dial got relay=%x target=%x", relay, target)
			}
			return relayConn, nil
		},
	}
	conn, err := d.Dial(context.Background(), peer, testAddrs())
	if err != nil {
		t.Fatal(err)
	}
	if conn != Conn(relayConn) {
		t.Fatal("relay connection did not win")
	}
}

var errDialTest = errTestDial

type testError string

func (e testError) Error() string { return string(e) }

const errTestDial = testError("direct dial failed (test)")

// TestDialFanOutCap: with 6 relay candidates and no direct path, at
// most MaxDialFanOut attempts run concurrently. This is the bound the
// task asked for: the fan-out is capped, not unbounded.
func TestDialFanOutCap(t *testing.T) {
	peer := testPeer(1)
	var mu sync.Mutex
	inFlight, maxInFlight := 0, 0
	release := make(chan struct{})
	d := &Dialer{
		RelayCandidates: func(core.PeerID) []RelayCandidate {
			var out []RelayCandidate
			for i := byte(10); i < 16; i++ {
				out = append(out, RelayCandidate{Peer: testPeer(i)})
			}
			return out
		},
		DialViaRelay: func(ctx context.Context, relay, target core.PeerID) (Conn, error) {
			mu.Lock()
			inFlight++
			if inFlight > maxInFlight {
				maxInFlight = inFlight
			}
			mu.Unlock()
			defer func() {
				mu.Lock()
				inFlight--
				mu.Unlock()
			}()
			select {
			case <-release:
				return &memConn{}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := d.Dial(ctx, peer, nil)
		done <- err
	}()
	// Let the first wave start, then check the concurrency bound.
	waitFor(t, 5*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return maxInFlight >= 2
	})
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	peak := maxInFlight
	mu.Unlock()
	if peak > MaxDialFanOut {
		t.Fatalf("fan-out peaked at %d concurrent attempts, cap is %d", peak, MaxDialFanOut)
	}
	if peak < 2 {
		t.Fatalf("expected parallel attempts, peaked at %d", peak)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("dial failed: %v", err)
	}
}

// TestDialSecondWave: candidates past the first wave are still tried
// (sequentially) when the first wave fails — the cap bounds
// concurrency, not coverage.
func TestDialSecondWave(t *testing.T) {
	peer := testPeer(1)
	tried := make(chan core.PeerID, 8)
	d := &Dialer{
		RelayCandidates: func(core.PeerID) []RelayCandidate {
			var out []RelayCandidate
			for i := byte(10); i < 16; i++ {
				out = append(out, RelayCandidate{Peer: testPeer(i)})
			}
			return out
		},
		DialViaRelay: func(ctx context.Context, relay, target core.PeerID) (Conn, error) {
			tried <- relay
			if relay == testPeer(15) {
				return &memConn{}, nil
			}
			return nil, errTestDial
		},
	}
	conn, err := d.Dial(context.Background(), peer, nil)
	if err != nil {
		t.Fatal(err)
	}
	if conn == nil {
		t.Fatal("expected a connection from the last candidate")
	}
	close(tried)
	var seen []core.PeerID
	for p := range tried {
		seen = append(seen, p)
	}
	if len(seen) != 6 {
		t.Fatalf("expected all 6 candidates tried, saw %d: %v", len(seen), seen)
	}
}

// TestDialNoPaths: no addresses and no candidates is a clear error,
// not a hang.
func TestDialNoPaths(t *testing.T) {
	d := &Dialer{
		Direct: func(ctx context.Context, p core.PeerID, addrs []netip.AddrPort) (Conn, error) {
			return nil, errTestDial
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := d.Dial(ctx, testPeer(1), nil); err == nil {
		t.Fatal("expected an error with no dial path")
	}
}

// TestDialNeverReturnsNilNil (I5 D1, found by the -race gate): Dial
// must never return (nil, nil). The race() helper's doneCh branch
// returned errors.Join(errs...) — which is nil when the wave ended
// with no errors — while a winning connection sat unread in winCh:
// when the attempt goroutine finished (send + Done + the waiter
// closing doneCh) before the select goroutine ran, both winCh and
// doneCh were ready and the select could pick doneCh. The caller
// (openTerminalStream) then dereferenced the nil connection.
// The loop below hammers the instant-Direct case, where the window
// is widest; without the fix it fails within a few hundred
// iterations under -race.
func TestDialNeverReturnsNilNil(t *testing.T) {
	d := &Dialer{
		Direct: func(ctx context.Context, p core.PeerID, addrs []netip.AddrPort) (Conn, error) {
			return &memConn{open: func(byte) (Stream, error) { return nil, nil }}, nil
		},
	}
	for i := 0; i < 2000; i++ {
		conn, err := d.Dial(context.Background(), testPeer(1), nil)
		if err == nil && conn == nil {
			t.Fatalf("iteration %d: Dial returned (nil, nil)", i)
		}
		if err != nil {
			t.Fatalf("iteration %d: unexpected Dial error: %v", i, err)
		}
		_ = conn.Close()
	}
}
