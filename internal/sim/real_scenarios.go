// Real-tier scenarios. Each is a pure function of its seed (plus the
// fixed scenario parameters): the same seed twice produces a
// byte-identical transcript — see the determinism tests.
//
// Phasing: a scenario runs in phases separated by Pump returns.
// Each phase runs ONE application operation (one dial, one echo),
// pumps until the queue is empty, a full quiet window passed, and
// the operation finished, then logs its outcome. Serialising the
// operations is load-bearing, not stylistic: when two dials run
// concurrently, quic-go's run loop may batch two received packets
// into one response or send two responses, and the per-edge packet
// count varies by one run to run. One operation per phase makes
// every exchange a strictly alternating request/response.
//
// The transcript holds outcomes and faults only — no packet counts,
// no clock stamps (see realstack.go: both vary run to run with a
// real concurrent stack, proven by frame-level tracing). Faults are
// injected between phases, never during one: by construction no
// application send is in flight when a fault lands, so a late
// application Write cannot land on the other side of a fault
// boundary (the >= 200ms virtual margin rule in vnet.go is
// satisfied by the phase separation itself).
package sim

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"time"

	transport "github.com/medivhc/nexus-go/internal/transport"
)

const (
	// settleLossless is the pump settle for lossless runs: it covers
	// quic-go's 25ms delayed ACK with margin.
	settleLossless = 100 * time.Millisecond
	// settleLossy is the pump settle for lossy runs: it covers a
	// first PTO (200ms, no RTT sample yet) with margin. Each PTO
	// cycle restarts the window (see VirtualNet.Pump).
	settleLossy = 500 * time.Millisecond
	// opTimeout bounds one application operation (wall clock).
	opTimeout = 10 * time.Second
	// failTimeout bounds an operation that is expected to fail
	// (partitioned dial/echo): it must fail fast enough to keep the
	// test quick, but long enough that a merely-slow success would
	// not be misread as a failure (a healthy echo takes ms).
	failTimeout = 2 * time.Second
)

// pumpOrFail pumps and, on a stuck pump, records it in the
// transcript (tests assert the line is absent) and returns false.
func pumpOrFail(w *RealWorld, settle time.Duration) bool {
	if w.Pump(settle) {
		return true
	}
	w.AppendLine("pump stuck")
	return false
}

// runPhase runs one application operation as its own pump phase:
// start it, pump until it finishes and the queue settles, and
// return its result. ok is false only when the pump stuck (the
// "pump stuck" line is already in the transcript).
func (w *RealWorld) runPhase(fn func() opResult, settle time.Duration) (opResult, bool) {
	ch := w.runOp(fn)
	if !pumpOrFail(w, settle) {
		return opResult{}, false
	}
	return <-ch, true
}

// RealHandshake runs a 2-node direct handshake + echo in both
// directions over the real QUIC stack (serialised: one direction
// per phase).
func RealHandshake(seed int64, latency time.Duration) *RealResult {
	w, err := NewRealWorld(seed, []string{"a", "b"}, latency, 0)
	if err != nil {
		return &RealResult{Transcript: []string{"scenario real-handshake error: " + err.Error()}}
	}
	defer w.Close()
	r := &RealResult{}
	w.Header("handshake", latency, 0)
	a, b := w.Nodes["a"], w.Nodes["b"]
	ab, ok := w.runPhase(func() opResult { return w.dialEcho(a, b, "hello", opTimeout) }, settleLossless)
	if !ok {
		return w.finish(r, "handshake")
	}
	ba, ok := w.runPhase(func() opResult { return w.dialEcho(b, a, "hello", opTimeout) }, settleLossless)
	if !ok {
		return w.finish(r, "handshake")
	}
	w.tally(r, "echo", []opResult{ab, ba}, [][2]string{{"a", "b"}, {"b", "a"}})
	return w.finish(r, "handshake")
}

// RealMesh runs a full-mesh handshake + echo between every pair of
// nodes (one dial per pair, lower id dials higher, one pair per
// phase).
func RealMesh(seed int64, ids []string, latency time.Duration) *RealResult {
	w, err := NewRealWorld(seed, ids, latency, 0)
	if err != nil {
		return &RealResult{Transcript: []string{"scenario real-mesh error: " + err.Error()}}
	}
	defer w.Close()
	r := &RealResult{}
	w.Header("mesh", latency, 0)
	var results []opResult
	var pairs [][2]string
	for i, a := range ids {
		for _, b := range ids[i+1:] {
			a, b := a, b
			res, ok := w.runPhase(func() opResult { return w.dialEcho(w.Nodes[a], w.Nodes[b], "hello", opTimeout) }, settleLossless)
			if !ok {
				return w.finish(r, "mesh")
			}
			results = append(results, res)
			pairs = append(pairs, [2]string{a, b})
		}
	}
	w.tally(r, "echo", results, pairs)
	return w.finish(r, "mesh")
}

// RealRelay runs a direct echo and a relayed echo (a -> r -> b)
// over the real relay stack (one per phase).
func RealRelay(seed int64, latency time.Duration) *RealResult {
	w, err := NewRealWorld(seed, []string{"a", "r", "b"}, latency, 0)
	if err != nil {
		return &RealResult{Transcript: []string{"scenario real-relay error: " + err.Error()}}
	}
	defer w.Close()
	r := &RealResult{}
	w.Header("relay", latency, 0)
	a, rr, b := w.Nodes["a"], w.Nodes["r"], w.Nodes["b"]
	direct, ok := w.runPhase(func() opResult { return w.dialEcho(a, b, "hello", opTimeout) }, settleLossless)
	if !ok {
		return w.finish(r, "relay")
	}
	relayed, ok := w.runPhase(func() opResult { return w.relayEcho(a, rr, b, "hello", opTimeout) }, settleLossless)
	if !ok {
		return w.finish(r, "relay")
	}
	w.tally(r, "echo", []opResult{direct}, [][2]string{{"a", "b"}})
	w.tally(r, "relay-echo", []opResult{relayed}, [][2]string{{"a", "b"}})
	return w.finish(r, "relay")
}

// RealPartition replays a partition: echoes before it, a failing
// echo during it, and a working echo after the heal.
func RealPartition(seed int64, latency time.Duration) *RealResult {
	w, err := NewRealWorld(seed, []string{"a", "b"}, latency, 0)
	if err != nil {
		return &RealResult{Transcript: []string{"scenario real-partition error: " + err.Error()}}
	}
	defer w.Close()
	r := &RealResult{}
	w.Header("partition", latency, 0)
	a, b := w.Nodes["a"], w.Nodes["b"]
	// Phase 1: healthy echoes both ways.
	ab, ok := w.runPhase(func() opResult { return w.dialEcho(a, b, "hello", opTimeout) }, settleLossless)
	if !ok {
		return w.finish(r, "partition")
	}
	ba, ok := w.runPhase(func() opResult { return w.dialEcho(b, a, "hello", opTimeout) }, settleLossless)
	if !ok {
		return w.finish(r, "partition")
	}
	w.tally(r, "echo", []opResult{ab, ba}, [][2]string{{"a", "b"}, {"b", "a"}})
	// Fault: cut both directions.
	w.faultPartition("a", "b")
	// Phase 2: an echo during the partition must fail (dial times
	// out: its packets are dropped, PTO retransmits likewise).
	during, ok := w.runPhase(func() opResult { return w.dialEcho(a, b, "hello", failTimeout) }, settleLossless)
	if !ok {
		return w.finish(r, "partition")
	}
	w.tally(r, "echo", []opResult{during}, [][2]string{{"a", "b"}})
	// Heal, then an echo must work again.
	w.faultHeal("a", "b")
	after, ok := w.runPhase(func() opResult { return w.dialEcho(a, b, "hello", opTimeout) }, settleLossless)
	if !ok {
		return w.finish(r, "partition")
	}
	w.tally(r, "echo", []opResult{after}, [][2]string{{"a", "b"}})
	return w.finish(r, "partition")
}

// RealRelayDown replays a relay going down: the relayed echo fails
// while the direct echo keeps working.
func RealRelayDown(seed int64, latency time.Duration) *RealResult {
	w, err := NewRealWorld(seed, []string{"a", "r", "b"}, latency, 0)
	if err != nil {
		return &RealResult{Transcript: []string{"scenario real-relay-down error: " + err.Error()}}
	}
	defer w.Close()
	r := &RealResult{}
	w.Header("relay-down", latency, 0)
	a, rr, b := w.Nodes["a"], w.Nodes["r"], w.Nodes["b"]
	// Phase 1: both paths healthy.
	direct, ok := w.runPhase(func() opResult { return w.dialEcho(a, b, "hello", opTimeout) }, settleLossless)
	if !ok {
		return w.finish(r, "relay-down")
	}
	relayed, ok := w.runPhase(func() opResult { return w.relayEcho(a, rr, b, "hello", opTimeout) }, settleLossless)
	if !ok {
		return w.finish(r, "relay-down")
	}
	w.tally(r, "echo", []opResult{direct}, [][2]string{{"a", "b"}})
	w.tally(r, "relay-echo", []opResult{relayed}, [][2]string{{"a", "b"}})
	// Fault: the relay node goes down (all its links cut).
	w.faultDownNode("r")
	// Phase 2: relayed echo fails, direct echo works.
	relayed2, ok := w.runPhase(func() opResult { return w.relayEcho(a, rr, b, "hello", failTimeout) }, settleLossless)
	if !ok {
		return w.finish(r, "relay-down")
	}
	direct2, ok := w.runPhase(func() opResult { return w.dialEcho(a, b, "hello", opTimeout) }, settleLossless)
	if !ok {
		return w.finish(r, "relay-down")
	}
	w.tally(r, "relay-echo", []opResult{relayed2}, [][2]string{{"a", "b"}})
	w.tally(r, "echo", []opResult{direct2}, [][2]string{{"a", "b"}})
	return w.finish(r, "relay-down")
}

// RealRosterChange replays a revocation: after b is revoked, a's
// dial to b fails fast at the handshake (transport Revoked
// callback, no packets sent) and a relayed stream to b is refused
// by the relay's Forwarder (roster admission).
func RealRosterChange(seed int64, latency time.Duration) *RealResult {
	w, err := NewRealWorld(seed, []string{"a", "r", "b"}, latency, 0)
	if err != nil {
		return &RealResult{Transcript: []string{"scenario real-roster-change error: " + err.Error()}}
	}
	defer w.Close()
	r := &RealResult{}
	w.Header("roster-change", latency, 0)
	a, rr, b := w.Nodes["a"], w.Nodes["r"], w.Nodes["b"]
	// Phase 1: both paths healthy.
	direct, ok := w.runPhase(func() opResult { return w.dialEcho(a, b, "hello", opTimeout) }, settleLossless)
	if !ok {
		return w.finish(r, "roster-change")
	}
	relayed, ok := w.runPhase(func() opResult { return w.relayEcho(a, rr, b, "hello", opTimeout) }, settleLossless)
	if !ok {
		return w.finish(r, "roster-change")
	}
	w.tally(r, "echo", []opResult{direct}, [][2]string{{"a", "b"}})
	w.tally(r, "relay-echo", []opResult{relayed}, [][2]string{{"a", "b"}})
	// Fault: revoke b from the shared roster.
	w.Revoke("b")
	w.AppendLine("roster revoke b")
	// Phase 2: dial fails fast (revoked), relayed echo is refused.
	dial, ok := w.runPhase(func() opResult { return w.dialOnly(a, b, failTimeout) }, settleLossless)
	if !ok {
		return w.finish(r, "roster-change")
	}
	relayed2, ok := w.runPhase(func() opResult { return w.relayEcho(a, rr, b, "hello", opTimeout) }, settleLossless)
	if !ok {
		return w.finish(r, "roster-change")
	}
	w.tally(r, "dial", []opResult{dial}, [][2]string{{"a", "b"}})
	w.tally(r, "relay-echo", []opResult{relayed2}, [][2]string{{"a", "b"}})
	return w.finish(r, "roster-change")
}

// openEchoConn dials to and opens a terminal stream with the kind
// byte written, returning the connection and stream for the caller
// to hold across phases (RealClockJump keeps one connection open
// across the virtual jump).
func (w *RealWorld) openEchoConn(from, to *RealNode, timeout time.Duration) (transport.Conn, transport.Stream, opResult) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := from.tr.Dial(ctx, to.PeerID, []netip.AddrPort{to.Addr})
	if err != nil {
		return nil, nil, opResult{reason: classifyErr(err), err: err}
	}
	st, err := conn.OpenStream(transport.StreamTerminal)
	if err != nil {
		_ = conn.Close()
		return nil, nil, opResult{dialOK: true, reason: classifyErr(err), err: err}
	}
	_ = st.SetWriteDeadline(time.Now().Add(timeout))
	_ = st.SetReadDeadline(time.Now().Add(timeout))
	if _, err := st.Write([]byte{byte(transport.StreamTerminal)}); err != nil {
		_ = st.Close()
		_ = conn.Close()
		return nil, nil, opResult{dialOK: true, reason: classifyErr(err), err: err}
	}
	return conn, st, opResult{dialOK: true, ok: true}
}

// echoOnStream writes payload on an already-open stream and reads
// the echo back. The caller sets fresh deadlines per exchange.
// dialOK is false: the connection was opened by an earlier phase,
// this op is an echo, not a handshake.
func echoOnStream(st transport.Stream, payload string, timeout time.Duration) opResult {
	_ = st.SetWriteDeadline(time.Now().Add(timeout))
	_ = st.SetReadDeadline(time.Now().Add(timeout))
	if _, err := st.Write([]byte(payload)); err != nil {
		return opResult{reason: classifyErr(err), err: err}
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(st, buf); err != nil {
		return opResult{reason: classifyErr(err), err: err}
	}
	if string(buf) != payload {
		return opResult{reason: "mismatch", err: fmt.Errorf("echo = %q, want %q", buf, payload)}
	}
	return opResult{ok: true}
}

// echoOnNewStream opens a terminal stream on an already-open
// connection, writes kind + payload in ONE Write (a single Write
// is one frame batch: two back-to-back Writes may or may not be
// packed into one packet, depending on run-loop scheduling), and
// reads the echo back. dialOK is false (no new handshake).
func echoOnNewStream(conn transport.Conn, payload string, timeout time.Duration) opResult {
	st, err := conn.OpenStream(transport.StreamTerminal)
	if err != nil {
		return opResult{reason: classifyErr(err), err: err}
	}
	defer st.Close()
	_ = st.SetWriteDeadline(time.Now().Add(timeout))
	_ = st.SetReadDeadline(time.Now().Add(timeout))
	frame := append([]byte{byte(transport.StreamTerminal)}, []byte(payload)...)
	if _, err := st.Write(frame); err != nil {
		return opResult{reason: classifyErr(err), err: err}
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(st, buf); err != nil {
		return opResult{reason: classifyErr(err), err: err}
	}
	if string(buf) != payload {
		return opResult{reason: "mismatch", err: fmt.Errorf("echo = %q, want %q", buf, payload)}
	}
	return opResult{ok: true}
}

// RealClockJump replays a clock jump: a sim timer due at +30s
// virtual fires during the jump (at its own due time), virtual time
// ends 1h after the pre-jump clock, and the same QUIC connection
// and stream established before the jump still carry an echo after
// it (quic-go's timers are wall clock, so the virtual jump does not
// age the connection — the documented approximation). The timer and
// jump lines are unstamped: the pre-jump clock is a function of the
// packet flow and is not reproducible (see realstack.go).
func RealClockJump(seed int64, latency time.Duration) *RealResult {
	w, err := NewRealWorld(seed, []string{"a", "b"}, latency, 0)
	if err != nil {
		return &RealResult{Transcript: []string{"scenario real-clock-jump error: " + err.Error()}}
	}
	defer w.Close()
	r := &RealResult{}
	w.Header("clock-jump", latency, 0)
	a, b := w.Nodes["a"], w.Nodes["b"]
	// Phase 1: open one connection + stream, echo once.
	connCh := make(chan transport.Conn, 1)
	stCh := make(chan transport.Stream, 1)
	open, ok := w.runPhase(func() opResult {
		conn, st, res := w.openEchoConn(a, b, opTimeout)
		if res.ok {
			connCh <- conn
			stCh <- st
		}
		return res
	}, settleLossless)
	if !ok {
		return w.finish(r, "clock-jump")
	}
	w.tallyOpen(r, "open", open, [2]string{"a", "b"})
	if r.EchoesFail > 0 {
		return w.finish(r, "clock-jump")
	}
	conn, st := <-connCh, <-stCh
	defer conn.Close()
	defer st.Close()
	echo1, ok := w.runPhase(func() opResult { return echoOnStream(st, "hello", opTimeout) }, settleLossless)
	if !ok {
		return w.finish(r, "clock-jump")
	}
	w.tally(r, "echo", []opResult{echo1}, [][2]string{{"a", "b"}})
	// A sim timer due at +30s virtual, scheduled AFTER phase 1:
	// the pump pops timer events in (time, sequence) order, so a
	// timer scheduled before phase 1 could fire mid-phase at a
	// queue drain (a scheduling-sensitive point). Scheduled here,
	// the queue is empty and no application work is outstanding,
	// so the timer can only fire during the Advance below, at its
	// own due time.
	w.VNet.After(30*time.Second, func() {
		w.VNet.AppendLine("session-expired timer fired")
	})
	// The jump itself: Advance fires the +30s timer at its due
	// time, and ends virtual time 1h after the pre-jump clock.
	// The pump is not running (phase boundary) and no application
	// work is outstanding, so no quic-go goroutine can enqueue
	// while Advance runs.
	w.VNet.Advance(time.Hour)
	w.AppendLine("clock jump +1h")
	// Phase 2: the same stream still echoes after the jump.
	echo2, ok := w.runPhase(func() opResult { return echoOnStream(st, "hello2", opTimeout) }, settleLossless)
	if !ok {
		return w.finish(r, "clock-jump")
	}
	w.tally(r, "echo", []opResult{echo2}, [][2]string{{"a", "b"}})
	return w.finish(r, "clock-jump")
}

// RealLossy runs sequential ping/pong exchanges over one QUIC
// connection on a lossy link (loss probability per packet). Each
// ping is its own pump phase with the loss settle, so the seeded
// loss draws happen in a fixed order (single sender at a time:
// ping, pong+ack, delayed ack) and the run is seed-replayable.
// quic-go's PTO retransmits recover the lost packets. The loss is
// visible in RealResult.Stats (dropped > 0, delivered < sent) —
// asserted as test invariants, not transcript lines, because the
// exact counts vary run to run (see realstack.go).
func RealLossy(seed int64, latency time.Duration, loss float64, count int) *RealResult {
	w, err := NewRealWorld(seed, []string{"a", "b"}, latency, loss)
	if err != nil {
		return &RealResult{Transcript: []string{"scenario real-lossy error: " + err.Error()}}
	}
	defer w.Close()
	r := &RealResult{}
	w.Header("lossy", latency, loss)
	a, b := w.Nodes["a"], w.Nodes["b"]
	connCh := make(chan transport.Conn, 1)
	open, ok := w.runPhase(func() opResult {
		conn, st, res := w.openEchoConn(a, b, opTimeout)
		if res.ok {
			connCh <- conn
			_ = st.Close()
		}
		return res
	}, settleLossy)
	if !ok {
		return w.finish(r, "lossy")
	}
	w.tallyOpen(r, "open", open, [2]string{"a", "b"})
	if r.EchoesFail > 0 {
		return w.finish(r, "lossy")
	}
	conn := <-connCh
	defer conn.Close()
	for i := 1; i <= count; i++ {
		i := i
		payload := fmt.Sprintf("ping %d", i)
		res, ok := w.runPhase(func() opResult { return echoOnNewStream(conn, payload, opTimeout) }, settleLossy)
		if !ok {
			return w.finish(r, "lossy")
		}
		w.tally(r, "echo", []opResult{res}, [][2]string{{"a", "b"}})
	}
	return w.finish(r, "lossy")
}
