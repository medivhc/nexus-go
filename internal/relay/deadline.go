package relay

import "time"

// Read and write deadlines for relay streams (fix-relay m5).
//
// relay.Stream is only io.ReadWriteCloser, so a deadline is best-effort:
// setReadDeadline/setWriteDeadline apply it when the stream (or the
// stream it wraps) supports the setter and silently do nothing when it
// does not (a frameStream over a stream without deadline support, a test
// fake without it). Real QUIC streams and net.Pipe fakes both support
// them, so in production the bounds below hold; a stream that cannot
// take a deadline keeps the old unbounded behaviour instead of failing.
//
// The bounds and the basis for each value live with the declarations
// below.
const (
	// relayPumpIdleTimeout bounds how long one relay pump waits for the
	// next frame. Basis: relay sessions are long-lived by design (they
	// will carry terminal/service traffic, where pauses of minutes
	// are normal), and I1 has no keepalive, so a session idle for 10
	// minutes is indistinguishable from a dead peer; 10 minutes keeps a
	// leaked pump pair to a bounded lifetime without cutting ordinary
	// interactive use.
	relayPumpIdleTimeout = 10 * time.Minute
)

// joinReadTimeout and joinWriteTimeout are vars, not consts, so tests
// can shrink them (with a cleanup restore) and prove a stalled peer is
// cut off instead of waiting out the production budget. Production
// values:
//
//   - joinReadTimeout (30s) bounds the opening reads of one join or
//     relay establishment exchange. Basis: cmd/nexus join already
//     promises a 30s overall join timeout, so a peer that stalls
//     mid-exchange fails the join inside the budget the CLI advertises;
//     30s is also orders of magnitude above mesh handshake RTTs
//     (hundreds of ms), so it cannot fire on a live peer.
//   - joinWriteTimeout (30s) bounds one response write from the join
//     handler (N5): signing and roster admission precede it, but a
//     peer that stops reading must not hold the handler goroutine
//     forever. 30s matches the read budget; a live peer drains a
//     sub-KiB response in milliseconds.
var (
	joinReadTimeout  = 30 * time.Second
	joinWriteTimeout = 30 * time.Second
)

// readDeadliner is the optional Stream extension for bounding reads.
type readDeadliner interface {
	SetReadDeadline(time.Time) error
}

// writeDeadliner is the optional Stream extension for bounding writes.
type writeDeadliner interface {
	SetWriteDeadline(time.Time) error
}

func setReadDeadline(s Stream, d time.Time) {
	if ds, ok := s.(readDeadliner); ok {
		_ = ds.SetReadDeadline(d)
	}
}

func clearReadDeadline(s Stream) { setReadDeadline(s, time.Time{}) }

func setWriteDeadline(s Stream, d time.Time) {
	if ds, ok := s.(writeDeadliner); ok {
		_ = ds.SetWriteDeadline(d)
	}
}

func clearWriteDeadline(s Stream) { setWriteDeadline(s, time.Time{}) }
