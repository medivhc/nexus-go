package relay

import (
	"strings"
	"sync"
)

// Dial-failure observability (acceptance M-1, fix-i4-review1).
//
// During the 2026-12-09 QUIC degradation the vault syncer hot-retried
// the same secret ~10 times a second, and the only evidence of WHY
// the dials failed was the raw error text in the log. The fix for the
// hot retry itself is in the vault syncer (backoff + per-peer
// cooldown) and the VaultService change-gate; this file adds the
// counting that the I5 trigger-localization work needs, without
// changing any dial behavior: every dial failure is classified by
// reason, counted, and tagged in the log line as [dial:<reason>], so
// a future degradation can be counted from logs (grep
// "[dial:refused]" vs "[dial:timeout]") and the trigger candidates
// (parallel dial fan-out, handshake half-open limits, quic-go
// CONNECTION_REFUSED source) can be told apart.
//
// The counters live here (relay) because both dial sites that matter
// — control.DialPeer (vault path) and dialManagerForSync (roster
// sync / control channel path) — already import relay. Callers of
// DialViaAny must NOT record again: its attempts are already counted
// by the caller that invoked it.

var (
	dialFailureMu     sync.Mutex
	dialFailureCounts = map[string]uint64{}
)

// ClassifyDialError maps a dial error onto a short reason string.
// The match is on the error text: quic-go carries its error code
// (CONNECTION_REFUSED, etc.) in the message, and the stdlib net
// errors read "connection refused" / "i/o timeout" the same way.
// Unknown errors are "other" — never dropped, never mislabeled.
func ClassifyDialError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "refused"):
		return "refused"
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "timed out"), strings.Contains(msg, "deadline"):
		return "timeout"
	case strings.Contains(msg, "reset"):
		return "reset"
	case strings.Contains(msg, "unreachable"), strings.Contains(msg, "no route"):
		return "unreachable"
	case strings.Contains(msg, "superseded"):
		return "superseded"
	default:
		return "other"
	}
}

// RecordDialFailure counts one dial failure under its classified
// reason.
func RecordDialFailure(err error) {
	if err == nil {
		return
	}
	reason := ClassifyDialError(err)
	dialFailureMu.Lock()
	dialFailureCounts[reason]++
	dialFailureMu.Unlock()
}

// DialFailureCounts snapshots the per-reason failure counters. The
// map is a copy; mutating it changes nothing.
func DialFailureCounts() map[string]uint64 {
	dialFailureMu.Lock()
	defer dialFailureMu.Unlock()
	out := make(map[string]uint64, len(dialFailureCounts))
	for reason, n := range dialFailureCounts {
		out[reason] = n
	}
	return out
}
