// Accept-side observability (I5-D2, M-1).
//
// DialFailureCounts counts the dial side; the accept side had no
// equivalent, so the drain rate of Server.Serve was only visible in
// log lines — the 2026-12-09 storm analysis had to infer it from
// "accept failed" counts. Every Accept outcome is counted here:
// "ok" for a completed QUIC + application handshake, one key per
// failure reason (ClassifyDialError) for failures. Serve is the only
// production caller: it records every Accept it makes, so the
// counters are the accept-queue drain rate in numbers (ok) and the
// pressure that did not fit through it (refused/timeout/...).
package relay

import "sync"

var (
	acceptMu     sync.Mutex
	acceptCounts = map[string]uint64{}
)

// RecordAccept counts one Accept outcome: ok=true for a completed
// handshake, ok=false with err classified by reason otherwise.
func RecordAccept(ok bool, err error) {
	reason := "ok"
	if !ok {
		reason = ClassifyDialError(err)
	}
	acceptMu.Lock()
	acceptCounts[reason]++
	acceptMu.Unlock()
}

// AcceptCounts snapshots the per-outcome accept counters. The map is
// a copy; mutating it changes nothing.
func AcceptCounts() map[string]uint64 {
	acceptMu.Lock()
	defer acceptMu.Unlock()
	out := make(map[string]uint64, len(acceptCounts))
	for reason, n := range acceptCounts {
		out[reason] = n
	}
	return out
}
