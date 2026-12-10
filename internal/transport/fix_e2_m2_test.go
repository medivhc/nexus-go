package transport

import (
	"context"
	"testing"
	"time"
)

// TestAwaitDialResultPrefersWinnerOverDone (I5-E2, M2): when the
// winning attempt and the all-done signal are ready at the same
// time, the winner must win. The winning goroutine sends on winCh
// and then returns, so both channels are ready at once and a plain
// select picks at random — the old code reported "all addresses
// failed" for a dial that succeeded and leaked the winner QUIC
// connection (winCh is buffered, nobody drained it). Both channels
// are pre-readied here, so the test is deterministic, not a timing
// loop: pre-fix it fails ~half the iterations.
//
// The marker distinguishes the queued winner from a zero value:
// attemptResult carries no ID of its own, so the test tags the
// winner with a non-nil *quicConn.
func TestAwaitDialResultPrefersWinnerOverDone(t *testing.T) {
	for i := 0; i < 1000; i++ {
		winCh := make(chan attemptResult, 1)
		winCh <- attemptResult{conn: &quicConn{}, rtt: time.Millisecond}
		doneCh := make(chan struct{})
		close(doneCh)
		win, kind := awaitDialResult(context.Background(), winCh, doneCh)
		if kind != dialWon {
			t.Fatalf("iteration %d: kind = %v, want dialWon (winner queued, done closed)", i, kind)
		}
		if win.conn == nil || win.rtt != time.Millisecond {
			t.Fatalf("iteration %d: winner = %+v, want the queued attemptResult", i, win)
		}
	}
}

// TestAwaitDialResultAllDone: done closed with no queued winner
// reports all-done.
func TestAwaitDialResultAllDone(t *testing.T) {
	winCh := make(chan attemptResult, 1)
	doneCh := make(chan struct{})
	close(doneCh)
	_, kind := awaitDialResult(context.Background(), winCh, doneCh)
	if kind != dialAllDone {
		t.Fatalf("kind = %v, want dialAllDone", kind)
	}
}

// TestAwaitDialResultCtxDone: a cancelled context with no queued
// winner reports ctx-done. With a queued winner the outcome is
// either dialWon or dialCtxDone (both channels are ready, so select
// picks at random — the same as race() in terminal/dialer.go), but
// the winner must always be returned either way: as a success, or
// with dialCtxDone so the caller can close it. It must never be
// dropped silently into the buffered channel.
func TestAwaitDialResultCtxDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	winCh := make(chan attemptResult, 1)
	doneCh := make(chan struct{})
	_, kind := awaitDialResult(ctx, winCh, doneCh)
	if kind != dialCtxDone {
		t.Fatalf("no winner: kind = %v, want dialCtxDone", kind)
	}

	for i := 0; i < 200; i++ {
		winCh <- attemptResult{conn: &quicConn{}}
		win, kind := awaitDialResult(ctx, winCh, doneCh)
		if kind != dialWon && kind != dialCtxDone {
			t.Fatalf("iteration %d: kind = %v, want dialWon or dialCtxDone", i, kind)
		}
		if win.conn == nil {
			t.Fatalf("iteration %d: kind = %v but winner not returned (caller cannot close it)", i, kind)
		}
	}
}
