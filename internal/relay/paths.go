// Path listing (I4, legacy 17, P1/P2) — the non-proto half.
//
// ListPaths and ListRelays are the server-side logic for the proposed
// RoutingService.ListPaths / ListRelays RPCs (see
// ~/workspace/nexus-go-rewrite/m6-multipath-proto-proposal.md). They are
// implemented here, against the frozen types only, so that once the
// coordinator approves the proto change the control handler is a thin
// wrapper. Until then they are called by nothing in production —
// deliberately: no proto change without approval.
//
// Semantics (the定夺 in the proposal):
//   - Local view only: only paths this node initiates are returned.
//     Cross-pairs (other devices talking to each other) are not
//     measured here and are never returned — a missing row means
//     "not measured from here", never "down".
//   - The direct row is measured by one dial (the ExplainProbed probe,
//     3s budget); a failed direct dial omits the row instead of
//     erroring the whole call.
//   - Relay rows come from the probe cache only (ProbeCached): ListPaths
//     never triggers a full re-probe. An unprobed relay reports RTT 0
//     ("never probed", not "0ms") and is still listed, so the page can
//     show it as unknown rather than absent.
package relay

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/transport"
)

// listPathsDialTimeout bounds the direct dial inside ListPaths: the
// same budget as the ExplainProbed probe (routing.Engine.ProbeTimeout).
const listPathsDialTimeout = 3 * time.Second

// ListPaths returns this node's paths to peer: the direct path (when
// the dial succeeds) plus one row per relay candidate (from the probe
// cache), sorted by score, best first. peer must be in the roster;
// otherwise the call errors. A failed direct dial is not an error —
// the direct row is simply absent.
func ListPaths(ctx context.Context, tr Transport, pool *PoolImpl, store identity.Store, peer core.PeerID) ([]core.Path, error) {
	dev, ok := findRoster(store, peer)
	if !ok {
		return nil, fmt.Errorf("relay: list paths: peer %x is not in the roster", peer)
	}
	var out []core.Path
	// Direct row: one measured dial, bounded.
	if len(dev.Addrs) > 0 {
		dctx, cancel := context.WithTimeout(ctx, listPathsDialTimeout)
		start := time.Now()
		conn, err := tr.Dial(dctx, peer, dev.Addrs)
		cancel()
		if err == nil {
			rtt := time.Since(start)
			p := core.Path{
				ID:  "direct:" + fmt.Sprintf("%x", peer[:4]),
				Via: core.PathDirect,
				RTT: rtt,
			}
			p.Score = transport.ScorePath(p)
			out = append(out, p)
			_ = conn.Close()
		}
	}
	// Relay rows: cached probes only, never a fresh dial.
	for _, c := range pool.RelayStatus(peer) {
		p := core.Path{
			ID:    "relay:" + fmt.Sprintf("%x", c.Peer[:4]),
			Via:   core.PathRelay,
			Relay: c.Peer,
			RTT:   c.RTT,
		}
		p.Score = transport.ScorePath(p)
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return out, nil
}

// ListRelays returns the relay-pool card data (P2): candidates for
// reaching peer with their last probe results. It is RelayStatus under
// the name the future RPC handler will call.
func ListRelays(pool *PoolImpl, peer core.PeerID) []RelayCandidate {
	return pool.RelayStatus(peer)
}
