package relay

import "time"

// Read deadlines for relay streams (fix-relay m5).
//
// relay.Stream is only io.ReadWriteCloser, so a deadline is best-effort:
// setReadDeadline applies it when the stream (or the stream it wraps)
// supports SetReadDeadline and silently does nothing when it does not
// (a frameStream over a stream without deadline support, a test fake
// without it). Real QUIC streams and net.Pipe fakes both support it, so
// in production the bounds below hold; a stream that cannot take a
// deadline keeps the old unbounded behaviour instead of failing.
//
// Two bounds, each with its basis:
//
//   - joinReadTimeout (30s) bounds the opening reads of one join or relay
//     establishment exchange. Basis: cmd/nexus join already promises a
//     30s overall join timeout, so a peer that stalls mid-exchange fails
//     the join inside the budget the CLI advertises; 30s is also orders
//     of magnitude above mesh handshake RTTs (hundreds of ms), so it
//     cannot fire on a live peer.
//   - relayPumpIdleTimeout (10min) bounds how long one relay pump waits
//     for the next frame. Basis: relay sessions are long-lived by design
//     (they will carry terminal/service traffic, where pauses of minutes
//     are normal), and I1 has no keepalive, so a session idle for 10
//     minutes is indistinguishable from a dead peer; 10 minutes keeps a
//     leaked pump pair to a bounded lifetime without cutting ordinary
//     interactive use.
const (
	joinReadTimeout      = 30 * time.Second
	relayPumpIdleTimeout = 10 * time.Minute
)

// readDeadliner is the optional Stream extension for bounding reads.
type readDeadliner interface {
	SetReadDeadline(time.Time) error
}

func setReadDeadline(s Stream, d time.Time) {
	if ds, ok := s.(readDeadliner); ok {
		_ = ds.SetReadDeadline(d)
	}
}

func clearReadDeadline(s Stream) { setReadDeadline(s, time.Time{}) }
