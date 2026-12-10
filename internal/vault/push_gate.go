package vault

import (
	"sync"
	"time"
)

// PushGate bounds OnPut-class hook fan-out (I5-D2, M-1).
//
// The M-1 trigger was an unbounded echo: every stored put fired
// OnPut, and a push arriving from a peer re-fired it. The change-gate
// broke that exact loop, but any future synchronous trigger point —
// or two writers racing the same name — could fan out the same way:
// one event, one push round per peer, no bound. The gate is the
// bound: at most one push round per secret name per window, with a
// merging window and a trailing round.
//
// Semantics, per name:
//   - The first Fire starts a round immediately (run runs in its own
//     goroutine; Fire never blocks).
//   - A Fire while a round is running, or within window of the last
//     round's start, does not start another round: it marks the name
//     pending. When the running round finishes, or the window elapses
//     after a quiet finish, one trailing round runs and reads the
//     then-current value — so no change is lost, and a runaway event
//     source can only produce ~1 round per window per name.
//   - The per-peer bound follows: one round fans out to every peer
//     once, so each peer sees at most ~1 push per name per window.
//
// The gate is deliberately dumb about *why* events arrive: it bounds
// the rate, it does not judge the cause. A burst of distinct names
// still fans out (one round each) — the bound is per name, and the
// syncer's per-peer circuit breaker remains the cross-name guard.
const DefaultPushGateWindow = time.Second

// PushGate is the per-name push limiter. The zero value is unusable:
// use NewPushGate.
type PushGate struct {
	window time.Duration
	run    func(name string)

	mu    sync.Mutex
	state map[string]*pushGateState
}

type pushGateState struct {
	running   bool
	pending   bool
	scheduled bool
	lastStart time.Time
}

// NewPushGate builds a gate with the given merging window; run is the
// push round (PushSecretWithRetry in production). A zero window means
// DefaultPushGateWindow.
func NewPushGate(window time.Duration, run func(name string)) *PushGate {
	if window <= 0 {
		window = DefaultPushGateWindow
	}
	return &PushGate{window: window, run: run, state: map[string]*pushGateState{}}
}

// Fire records one push event for name: it starts a round now, merges
// the event into a running or recent round, or schedules the trailing
// round at the end of the window. It never blocks.
func (g *PushGate) Fire(name string) {
	g.mu.Lock()
	st := g.state[name]
	if st == nil {
		st = &pushGateState{}
		g.state[name] = st
	}
	if st.running {
		st.pending = true
		g.mu.Unlock()
		return
	}
	if wait := g.window - time.Since(st.lastStart); wait > 0 {
		st.pending = true
		if !st.scheduled {
			st.scheduled = true
			time.AfterFunc(wait, func() { g.kick(name) })
		}
		g.mu.Unlock()
		return
	}
	st.running = true
	st.lastStart = time.Now()
	g.mu.Unlock()
	go g.execute(name)
}

// kick runs the trailing round scheduled by Fire when the window
// elapsed with no round running. A round that started in the meantime
// owns the pending flag instead; the kick then does nothing.
func (g *PushGate) kick(name string) {
	g.mu.Lock()
	st := g.state[name]
	if st == nil || st.running || !st.pending {
		if st != nil {
			st.scheduled = false
		}
		g.mu.Unlock()
		return
	}
	st.pending = false
	st.scheduled = false
	st.running = true
	st.lastStart = time.Now()
	g.mu.Unlock()
	go g.execute(name)
}

// execute runs push rounds for name until no event arrived during the
// last round (and the window has elapsed since the round started).
// The window wait between back-to-back rounds is what bounds the
// rate: a round that finished inside its window waits out the rest
// before the trailing round starts.
func (g *PushGate) execute(name string) {
	for {
		g.run(name)
		g.mu.Lock()
		st := g.state[name]
		if !st.pending {
			st.running = false
			g.mu.Unlock()
			return
		}
		st.pending = false
		wait := g.window - time.Since(st.lastStart)
		if wait <= 0 {
			st.lastStart = time.Now()
			g.mu.Unlock()
			continue
		}
		// Wait out the window with running held, so further Fires
		// merge into this trailing round instead of starting one.
		g.mu.Unlock()
		time.Sleep(wait)
		g.mu.Lock()
		st.lastStart = time.Now()
		g.mu.Unlock()
	}
}
