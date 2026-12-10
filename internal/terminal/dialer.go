package terminal

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/medivhc/nexus-go/internal/core"
)

// Dial opens a connection to peer for a terminal exchange.
//
// Strategy: launch the direct dial and relay-via-candidate dials in
// parallel and take the first connection that establishes — a direct
// path that is blackholed must not delay the relay path (the I1
// lesson: sequential dialing let one dead address eat the whole
// budget). Concurrency is capped at MaxDialFanOut (1 direct + up to 3
// relay candidates in the first wave); candidates beyond the cap are
// tried sequentially afterwards, inside the same DialTimeout budget,
// so the cap bounds concurrency, never coverage. Losers are closed as
// soon as a winner is picked, so no half-open connection lingers.
//
// The dialer does not know QUIC: Direct and DialViaRelay are injected
// functions (the daemon wires transport.Dial and relay Pool.DialVia).
// A nil Direct or DialViaRelay simply means that path is unavailable.
// When both are nil, Dial fails fast instead of hanging.
func (d *Dialer) Dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (Conn, error) {
	if d == nil || (d.Direct == nil && d.DialViaRelay == nil) {
		return nil, errors.New("terminal: dialer not configured")
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DialTimeout)
		defer cancel()
	}
	dctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var candidates []RelayCandidate
	if d.RelayCandidates != nil {
		candidates = d.RelayCandidates(peer)
	}

	type attempt struct {
		name string
		fn   func(context.Context) (Conn, error)
	}
	var attempts []attempt
	if d.Direct != nil {
		directAddrs := append([]netip.AddrPort(nil), addrs...)
		attempts = append(attempts, attempt{name: "direct", fn: func(c context.Context) (Conn, error) {
			return d.Direct(c, peer, directAddrs)
		}})
	}
	// First wave: as many relay candidates as the fan-out cap allows
	// after the direct attempt. The rest wait for the second wave.
	firstWave := MaxDialFanOut - len(attempts)
	if firstWave < 0 {
		firstWave = 0
	}
	if d.DialViaRelay != nil && firstWave > 0 {
		for i, cand := range candidates {
			if i >= firstWave {
				break
			}
			c := cand
			attempts = append(attempts, attempt{name: "relay:" + shortPeer(c.Peer), fn: func(cc context.Context) (Conn, error) {
				return d.DialViaRelay(cc, c.Peer, peer)
			}})
		}
	}
	if len(attempts) == 0 {
		return nil, fmt.Errorf("terminal: no dial path to peer %x (no addresses, no relay candidates)", peer)
	}

	// race runs one wave of attempts in parallel and returns the first
	// established connection, closing the losers. It never returns
	// (nil, nil): a winner in winCh is preferred over the all-done
	// signal, and an attempt that returns (nil, nil) counts as a
	// failure (I5-D4 — the old select could pick doneCh with zero
	// collected errors, and errors.Join of none is nil).
	race := func(wave []attempt) (Conn, error) {
		winCh := make(chan Conn, 1)
		var won atomic.Bool
		var mu sync.Mutex
		var errs []error
		var wg sync.WaitGroup
		for _, a := range wave {
			wg.Add(1)
			go func(a attempt) {
				defer wg.Done()
				conn, err := a.fn(dctx)
				if err != nil {
					mu.Lock()
					errs = append(errs, fmt.Errorf("%s: %w", a.name, err))
					mu.Unlock()
					return
				}
				if conn == nil {
					// A dial function that returns (nil, nil)
					// violates the Dialer contract (Conn is an
					// interface; a nil one panics the caller at
					// OpenStream). Treat it as a failed attempt,
					// not a win: otherwise race could hand a
					// nil conn to the caller as a success.
					mu.Lock()
					errs = append(errs, fmt.Errorf("%s: dial returned no connection and no error", a.name))
					mu.Unlock()
					return
				}
				if !won.CompareAndSwap(false, true) {
					_ = conn.Close()
					return
				}
				winCh <- conn
			}(a)
		}
		doneCh := make(chan struct{})
		go func() { wg.Wait(); close(doneCh) }()
		select {
		case conn := <-winCh:
			cancel()
			// Losers still running clean themselves up on the
			// cancelled context; do not wait for them here, or a
			// stalled loser would delay the winner.
			return conn, nil
		case <-doneCh:
			// A winner may already be sitting in winCh: the
			// attempt goroutine sends there and then marks the
			// wave done, so both cases can be ready at once and
			// select picks at random. Prefer the winner — the
			// dial succeeded — over reporting failure with zero
			// collected errors (errors.Join of none is nil, so
			// the old code returned (nil, nil) here and the
			// caller panicked on conn.OpenStream; I5-D4, flaked
			// in TestAttachHeartbeat /
			// TestCloseRemoteKillFalseStaysLive; independently
			// found by I5-D1 in the same -race gate).
			// Every goroutine either errors (appended), wins
			// (sent), or loses (which implies someone won), so
			// an empty errs with no winner is unreachable — the
			// defensive error below is belt-and-braces only.
			select {
			case conn := <-winCh:
				cancel()
				return conn, nil
			default:
			}
			mu.Lock()
			defer mu.Unlock()
			if err := errors.Join(errs...); err != nil {
				return nil, err
			}
			return nil, errors.New("terminal: dial race ended with no connection and no error")
		case <-dctx.Done():
			// The caller cancelled: return at once with what has
			// been collected so far. The loser goroutines clean
			// themselves up on the cancelled context; waiting for
			// them here would make a cancelled Dial hang for
			// seconds after the caller has already given up.
			// A winner that landed at the same moment is closed,
			// not returned: the caller has already given up.
			select {
			case conn := <-winCh:
				_ = conn.Close()
			default:
			}
			mu.Lock()
			defer mu.Unlock()
			if len(errs) == 0 {
				return nil, fmt.Errorf("terminal: dial peer %x: %w", peer, dctx.Err())
			}
			return nil, fmt.Errorf("terminal: dial peer %x: %w (attempts so far: %w)", peer, dctx.Err(), errors.Join(errs...))
		}
	}

	conn, err := race(attempts)
	if err == nil {
		return conn, nil
	}
	firstErr := err
	// Second wave: remaining relay candidates, one at a time, inside
	// the remaining budget. Only reachable when the first wave failed
	// outright (a winner would have returned above).
	if d.DialViaRelay != nil && len(candidates) > firstWave {
		for _, cand := range candidates[firstWave:] {
			if dctx.Err() != nil {
				break
			}
			c := cand
			conn, err := d.DialViaRelay(dctx, c.Peer, peer)
			if err == nil {
				if conn == nil {
					// Same contract as the first wave: a
					// (nil, nil) dial is a failed attempt,
					// not a connection (I5-D4).
					firstErr = errors.Join(firstErr, fmt.Errorf("relay:%s: dial returned no connection and no error", shortPeer(c.Peer)))
					continue
				}
				return conn, nil
			}
			firstErr = errors.Join(firstErr, fmt.Errorf("relay:%s: %w", shortPeer(c.Peer), err))
		}
	}
	return nil, fmt.Errorf("terminal: dial peer %x failed: %w", peer, firstErr)
}

func shortPeer(p core.PeerID) string {
	return fmt.Sprintf("%x", p[:4])
}
