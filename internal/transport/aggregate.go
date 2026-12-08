// Application-layer multi-connection aggregation (DESIGN D1, SPK-1).
//
// quic-go v0.54.0 has no native multipath: one connection has exactly one
// active path (AddPath/Probe/Switch is connection migration, not
// aggregation). So one logical path to a peer == one QUIC connection, and
// an Aggregate bundles several Conns to the same peer (different local
// addresses / exits / relays) into one multipath endpoint.
//
//   - R56 (many networks): one Conn per network, all registered here.
//   - R57 (failover): OpenStream tries members in score order.
//   - R58 (interactive redundancy): OpenStreamRedundant opens on every
//     healthy member; the caller writes the same payload to all and takes
//     the first response.
//   - R59 (bulk split): BulkShares plans a byte split weighted by score.
//   - R60 (metered): metered paths score -25, so they are used last.
//   - R61 (measurement): scores come from measured RTT/Loss fed via
//     UpdateStats (M5/M6 probes) plus the handshake-duration seed sample.
//   - R86 (via relay): relay transit is the 0x05 stream relay
//     (Pool.DialVia). The UDP DialRelay mechanism was removed in I2
//     (no callers, unverified source-address behaviour), so no
//     transport Conn carries Via=relay yet; I4 migration work may
//     restore it.
//
// I1 scope: structure + scoring inputs + primary/backup selection. The
// split plan is pure planning (no I/O); live per-packet scheduling across
// members is I4 work. If upstream quic-go ever ships real multipath, the
// replacement stays inside this package: Conn/Path interfaces do not move.
package transport

import (
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/medivhc/nexus-go/internal/core"
)

// ScorePath scores one path for selection (R108 inputs). Higher is better,
// clamped to [0,100]. The formula is deliberately simple and documented so
// M5 can reason about it:
//
//	score = 100 - rttPenalty - lossPenalty - meteredPenalty - viaPenalty
//	  rttPenalty:  1 point per 2 ms of RTT, capped at 50; unmeasured
//	               (RTT <= 0) counts as 15, so a measured-good path beats
//	               an unmeasured one but unmeasured stays usable.
//	  lossPenalty: loss * 200 (loss in [0,1]); 10% loss costs 20 points.
//	  metered:     -25 (R60: paid networks are a last resort).
//	  via:         direct 0, relay -10, transit -15.
func ScorePath(p core.Path) float64 {
	score := 100.0
	if p.RTT <= 0 {
		score -= 15
	} else {
		pen := float64(p.RTT.Milliseconds()) / 2
		if pen > 50 {
			pen = 50
		}
		score -= pen
	}
	loss := p.Loss
	if loss < 0 {
		loss = 0
	}
	if loss > 1 {
		loss = 1
	}
	score -= loss * 200
	if p.Metered {
		score -= 25
	}
	switch p.Via {
	case core.PathRelay:
		score -= 10
	case core.PathTransit:
		score -= 15
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	return score
}

// viaPenalty orders PathVia for tie-breaking (lower is better).
func viaPenalty(via core.PathVia) float64 {
	switch via {
	case core.PathDirect:
		return 0
	case core.PathRelay:
		return 10
	case core.PathTransit:
		return 15
	default:
		return 20
	}
}

// AddOptions tunes a member added to an Aggregate.
type AddOptions struct {
	// Metered marks the member's path as a paid network (R60).
	Metered bool
}

// Aggregate bundles several Conns to the same peer into one multipath
// endpoint. It is safe for concurrent use. Members are keyed by the ID of
// their first reported path; a Conn reporting no paths cannot join.
type Aggregate struct {
	mu      sync.Mutex
	members map[string]Conn
	order   []string // insertion order (tie-break)
}

// NewAggregate returns an empty Aggregate.
func NewAggregate() *Aggregate {
	return &Aggregate{members: make(map[string]Conn)}
}

// Add registers conn as a member and returns its path ID. A conn whose
// first path ID is already present is rejected as a duplicate.
func (a *Aggregate) Add(conn Conn, opts AddOptions) (string, error) {
	if conn == nil {
		return "", errors.New("transport: aggregate: nil conn")
	}
	if s, ok := conn.(interface{ SetMetered(bool) }); ok {
		s.SetMetered(opts.Metered)
	}
	paths := conn.Paths()
	if len(paths) == 0 {
		return "", errors.New("transport: aggregate: conn reports no paths")
	}
	id := paths[0].ID
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, dup := a.members[id]; dup {
		return "", fmt.Errorf("transport: aggregate: path %s already present", id)
	}
	a.members[id] = conn
	a.order = append(a.order, id)
	return id, nil
}

// Remove drops the member with the given path ID. It reports whether one
// was present. Removing does not close the Conn; the caller owns that.
func (a *Aggregate) Remove(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.members[id]; !ok {
		return false
	}
	delete(a.members, id)
	for i, oid := range a.order {
		if oid == id {
			a.order = append(a.order[:i], a.order[i+1:]...)
			break
		}
	}
	return true
}

// Get returns the member Conn for a path ID.
func (a *Aggregate) Get(id string) (Conn, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, ok := a.members[id]
	return c, ok
}

// Len returns the member count.
func (a *Aggregate) Len() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.members)
}

// memberPaths snapshots each member with its first (best) path, scored.
func (a *Aggregate) memberPaths() []memberPath {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]memberPath, 0, len(a.order))
	for _, id := range a.order {
		conn, ok := a.members[id]
		if !ok {
			continue
		}
		paths := conn.Paths()
		if len(paths) == 0 {
			continue
		}
		p := paths[0]
		p.Score = ScorePath(p)
		out = append(out, memberPath{id: id, conn: conn, path: p})
	}
	return out
}

type memberPath struct {
	id   string
	conn Conn
	path core.Path
}

// Paths returns all member paths, each with its current Score.
func (a *Aggregate) Paths() []core.Path {
	mps := a.memberPaths()
	out := make([]core.Path, 0, len(mps))
	for _, mp := range mps {
		out = append(out, mp.path)
	}
	return out
}

// better orders two member paths: higher score wins; ties prefer the
// cheaper Via, then earlier insertion.
func better(x, y memberPath) bool {
	if x.path.Score != y.path.Score {
		return x.path.Score > y.path.Score
	}
	if viaPenalty(x.path.Via) != viaPenalty(y.path.Via) {
		return viaPenalty(x.path.Via) < viaPenalty(y.path.Via)
	}
	return false // keep insertion order (stable sort)
}

// Primary returns the best-scoring member Conn and its path (R57/R59
// selection). ok is false when the Aggregate is empty.
func (a *Aggregate) Primary() (Conn, core.Path, bool) {
	mps := a.memberPaths()
	if len(mps) == 0 {
		return nil, core.Path{}, false
	}
	sort.SliceStable(mps, func(i, j int) bool { return better(mps[i], mps[j]) })
	return mps[0].conn, mps[0].path, true
}

// OpenStream opens a stream of the given kind on the primary member,
// falling back to the next-best members on failure (R57 failover).
func (a *Aggregate) OpenStream(kind StreamKind) (Stream, error) {
	mps := a.memberPaths()
	if len(mps) == 0 {
		return nil, errors.New("transport: aggregate: no paths")
	}
	sort.SliceStable(mps, func(i, j int) bool { return better(mps[i], mps[j]) })
	var errs []error
	for _, mp := range mps {
		st, err := mp.conn.OpenStream(kind)
		if err == nil {
			return st, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", mp.id, err))
	}
	return nil, fmt.Errorf("transport: aggregate: open stream on all %d paths failed: %w", len(mps), errors.Join(errs...))
}

// OpenStreamRedundant opens a stream of the given kind on EVERY member
// (R58 interactive redundancy). The caller writes the same payload to all
// returned streams and takes the first response; it must close all of
// them. At least one member must succeed.
func (a *Aggregate) OpenStreamRedundant(kind StreamKind) ([]Stream, error) {
	mps := a.memberPaths()
	if len(mps) == 0 {
		return nil, errors.New("transport: aggregate: no paths")
	}
	var streams []Stream
	var errs []error
	for _, mp := range mps {
		st, err := mp.conn.OpenStream(kind)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", mp.id, err))
			continue
		}
		streams = append(streams, st)
	}
	if len(streams) == 0 {
		return nil, fmt.Errorf("transport: aggregate: redundant open on all %d paths failed: %w", len(mps), errors.Join(errs...))
	}
	return streams, nil
}

// BulkShare is one member's part of a BulkShares plan (R59).
type BulkShare struct {
	PathID string
	Conn   Conn
	Bytes  int64   // bytes assigned to this member
	Weight float64 // member score / sum of scores (0 when all scores are 0)
}

// BulkShares plans how to split total bytes across members, weighted by
// score (R59). Members with score 0 get no bytes; when every score is 0
// the bytes split equally (a bad path still moves data). Leftover bytes
// from integer division go to the best member. Pure planning — no I/O.
func (a *Aggregate) BulkShares(total int64) []BulkShare {
	mps := a.memberPaths()
	if len(mps) == 0 || total <= 0 {
		return nil
	}
	sort.SliceStable(mps, func(i, j int) bool { return better(mps[i], mps[j]) })
	var sum float64
	for _, mp := range mps {
		sum += mp.path.Score
	}
	shares := make([]BulkShare, len(mps))
	if sum <= 0 {
		each := total / int64(len(mps))
		for i, mp := range mps {
			shares[i] = BulkShare{PathID: mp.id, Conn: mp.conn, Bytes: each, Weight: 1 / float64(len(mps))}
		}
		shares[0].Bytes += total - each*int64(len(mps))
		return shares
	}
	var assigned int64
	for i, mp := range mps {
		w := mp.path.Score / sum
		b := int64(w * float64(total))
		shares[i] = BulkShare{PathID: mp.id, Conn: mp.conn, Bytes: b, Weight: w}
		assigned += b
	}
	shares[0].Bytes += total - assigned
	return shares
}
