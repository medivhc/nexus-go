// Package sim is the deterministic simulation harness (DESIGN §M14,
// R26/G13): a virtual clock plus a virtual network in which latency,
// loss and partitions are injected from a seeded RNG.
//
// Two tiers share this harness:
//
//   - Minimum tier (wave C): protocol logic is scripted (scenario.go);
//     the transcript is a per-packet log and is a pure function of the
//     seed, because the whole run is single-threaded.
//   - Real tier (wave D, vnet.go + realstack.go): the real QUIC/relay
//     stack (internal/transport + internal/relay) runs over virtual
//     UDP (virtualConn) driven by the pump. The real stack brings
//     wall-clock timers (quic-go delayed ACKs, PTO) and goroutines, so
//     a per-packet chronological log cannot be byte-deterministic —
//     see vnet.go for the full trade-off. The real tier therefore
//     reports deterministic aggregates instead: per-edge packet counts
//     (EdgeStats, snapshotted at causally-closed phase boundaries),
//     scheduled fault lines, and application-level outcomes. Same seed
//     still replays the same transcript bytes; the transcript just does
//     not pretend to order wall-clock events it cannot order.
package sim

import (
	"container/heap"
	"fmt"
	"math/rand"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// Clock is a virtual clock. It never reads wall time: Now only moves
// when Advance is called, and Advance fires every due timer in
// (time, sequence) order, so a clock jump is itself deterministic.
type Clock struct {
	now time.Duration
}

// Now returns the current virtual time.
func (c *Clock) Now() time.Duration { return c.now }

// Advance moves virtual time forward by d, firing due events on the
// network it is attached to via the caller (see Network.Advance).
func (c *Clock) Advance(d time.Duration) { c.now += d }

// event is one scheduled delivery (or timer) in the virtual network.
// seq breaks ties so two events at the same virtual instant always
// fire in insertion order. packet marks a packet delivery (as opposed
// to a timer/fault event): the pump waits for quiescence after one.
type event struct {
	at     time.Duration
	seq    uint64
	packet bool
	fn     func()
}

type eventHeap []event

func (h eventHeap) Len() int { return len(h) }
func (h eventHeap) Less(i, j int) bool {
	if h[i].at != h[j].at {
		return h[i].at < h[j].at
	}
	return h[i].seq < h[j].seq
}
func (h eventHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *eventHeap) Push(x any)   { *h = append(*h, x.(event)) }
func (h *eventHeap) Pop() any {
	old := *h
	n := len(old)
	e := old[n-1]
	*h = old[:n-1]
	return e
}

// Link is the virtual-network behaviour of one directed edge.
// Loss is a per-packet drop probability in [0, 1]; Down drops
// everything (partition / path cut / dead relay leg).
type Link struct {
	Latency time.Duration
	Loss    float64
	Down    bool
}

// Node is one endpoint on the virtual network. OnRecv is called for
// every delivered packet, in virtual-time order; it may Send replies
// and write transcript lines. Peers is the node's roster: a packet
// from a peer not in Peers is refused (admission), which is how the
// roster-change fault is replayed.
type Node struct {
	ID     string
	Peers  map[string]bool
	OnRecv func(net *Network, from string, payload []byte)
}

// EdgeStats counts packets on one directed edge. Sent counts packets
// accepted for delivery (enqueued); Delivered counts packets that
// reached the destination; Dropped counts packets dropped at send
// (unknown node, admission refusal, link down, seeded loss) or
// in flight (link cut after send).
type EdgeStats struct {
	Sent      int
	Delivered int
	Dropped   int
}

// EdgeStat is one directed edge with its counters, for snapshots.
type EdgeStat struct {
	From, To string
	EdgeStats
}

// Network is the virtual network: a set of nodes, per-edge links, a
// seeded RNG and the event queue. All randomness comes from rng, so
// a run is a pure function of (seed, scenario, inputs).
//
// Concurrency: the minimum tier drives a Network from one goroutine,
// but the real tier's virtual UDP (vnet.go) calls SendDatagram from
// quic-go goroutines while the pump drains the queue. Every method
// that touches shared state holds mu, and no user callback (OnRecv,
// event fn) is ever invoked with mu held, so callbacks may call
// back into the network.
type Network struct {
	Clock
	mu    sync.Mutex
	rng   *rand.Rand
	seq   uint64
	nodes map[string]*Node
	links map[[2]string]*Link
	stats map[[2]string]*EdgeStats
	// packetConns routes deliveries to real-stack virtual UDP
	// endpoints (vnet.go) instead of Node.OnRecv. Empty in the
	// minimum tier.
	packetConns map[string]*virtualConn
	events      eventHeap
	// Transcript records every observable step in virtual-time
	// order. It is the run's output: same seed => same bytes.
	Transcript []string
	// Drops counts packets dropped by Send or at delivery time
	// (link down, admission refusal, seeded loss).
	Drops int
}

// NewNetwork builds a network driven by seed. Two networks built
// from the same seed and driven by the same scenario produce
// identical transcripts.
func NewNetwork(seed int64) *Network {
	return &Network{
		rng:         rand.New(rand.NewSource(seed)),
		nodes:       map[string]*Node{},
		links:       map[[2]string]*Link{},
		stats:       map[[2]string]*EdgeStats{},
		packetConns: map[string]*virtualConn{},
	}
}

// Now returns the current virtual time. It locks: the real tier
// reads the clock from quic-go goroutines while the pump advances
// it. (This shadows the embedded Clock.Now for Network receivers;
// Clock.Now itself stays for direct Clock use.)
func (n *Network) Now() time.Duration {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.now
}

// AddNode registers a node. IDs must be unique.
func (n *Network) AddNode(node *Node) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if node.Peers == nil {
		node.Peers = map[string]bool{}
	}
	n.nodes[node.ID] = node
}

// SetLink sets the directed edge from->to. The zero Link is a
// lossless zero-latency edge.
func (n *Network) SetLink(from, to string, l Link) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.links[[2]string{from, to}] = &Link{Latency: l.Latency, Loss: l.Loss, Down: l.Down}
}

// Link returns the edge from->to, creating a default one on first use.
func (n *Network) link(from, to string) *Link {
	k := [2]string{from, to}
	if l, ok := n.links[k]; ok {
		return l
	}
	l := &Link{}
	n.links[k] = l
	return l
}

// edgeStats returns the counters for from->to, creating them on
// first use. Callers must hold n.mu.
func (n *Network) edgeStats(from, to string) *EdgeStats {
	k := [2]string{from, to}
	st, ok := n.stats[k]
	if !ok {
		st = &EdgeStats{}
		n.stats[k] = st
	}
	return st
}

// EdgeStatsSnapshot returns the per-edge counters in sorted
// (from, to) order, so a snapshot renders deterministically.
func (n *Network) EdgeStatsSnapshot() []EdgeStat {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]EdgeStat, 0, len(n.stats))
	for k, st := range n.stats {
		out = append(out, EdgeStat{From: k[0], To: k[1], EdgeStats: *st})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		return out[i].To < out[j].To
	})
	return out
}

// Partition cuts both directions between a and b (fault injection:
// network partition / single-path disconnect). The silent core
// (setDown) does the mutation; the logging wrapper stamps the fault
// line for the min tier. The real tier calls setDown directly and
// logs the fault itself, unstamped (the virtual clock at a phase
// boundary is not reproducible — a PTO retransmit adds a round —
// so the real tier carries no clock stamps; see vnet.go).
func (n *Network) setDown(a, b string, down bool) {
	n.mu.Lock()
	n.link(a, b).Down = down
	n.link(b, a).Down = down
	n.mu.Unlock()
}

func (n *Network) Partition(a, b string) {
	n.setDown(a, b, true)
	n.Logf("partition %s<->%s", a, b)
}

// Heal restores both directions between a and b.
func (n *Network) Heal(a, b string) {
	n.setDown(a, b, false)
	n.Logf("heal %s<->%s", a, b)
}

// DownNode drops every edge touching id (fault injection: relay or
// peer goes down). UpNode restores the edges to their pre-down state
// (links that were already down stay down).
func (n *Network) downNode(id string) {
	n.mu.Lock()
	for k, l := range n.links {
		if k[0] == id || k[1] == id {
			l.Down = true
		}
	}
	n.mu.Unlock()
}

func (n *Network) DownNode(id string) {
	n.downNode(id)
	n.Logf("node-down %s", id)
}

// RemovePeer deletes peer from node's roster (fault injection:
// roster change / revocation). Packets from peer are refused after
// this point.
func (n *Network) RemovePeer(nodeID, peer string) {
	n.mu.Lock()
	if nd, ok := n.nodes[nodeID]; ok {
		delete(nd.Peers, peer)
	}
	n.mu.Unlock()
	n.Logf("roster %s removes %s", nodeID, peer)
}

// Logf appends one transcript line stamped with virtual time.
func (n *Network) Logf(format string, args ...any) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.logfLocked(format, args...)
}

// logfLocked is Logf with mu already held.
func (n *Network) logfLocked(format string, args ...any) {
	n.Transcript = append(n.Transcript, fmt.Sprintf("t=+%06dms %s", n.now.Milliseconds(), fmt.Sprintf(format, args...)))
}

// AppendLine appends one unstamped transcript line. The real tier
// uses it for outcome, stats and done lines: those carry no virtual
// timestamp, because stamping them from a goroutine-observed clock
// would depend on wall-clock scheduling. Callers append in
// scenario order (main goroutine, between pumps).
func (n *Network) AppendLine(line string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.Transcript = append(n.Transcript, line)
}

// Send enqueues one packet from->to. Drops are recorded in the
// transcript (link down, admission refusal, seeded loss) so the
// transcript fully explains what happened. Minimum tier: the
// payload is logged on delivery (scripted payloads are short and
// deterministic).
func (n *Network) Send(from, to string, payload []byte) {
	n.send(from, to, payload, true)
}

// SendDatagram enqueues one real-stack packet from->to (virtual UDP,
// vnet.go). It shares Send's admission, link and seeded-loss
// decisions and the same per-edge counters — but it logs NOTHING
// per packet. Rationale: a real QUIC packet's delivery line would
// carry a virtual timestamp stamped from a quic-go goroutine, and
// that timestamp depends on wall-clock scheduling (app wakeups,
// delayed-ACK timers, PTO) — it cannot be byte-deterministic. The
// real tier reports per-edge counts (EdgeStatsSnapshot, taken at
// causally-closed phase boundaries) and application outcomes
// instead; the packet-level evidence is the counters, not a
// chronological log. See vnet.go.
func (n *Network) SendDatagram(from, to string, payload []byte) {
	n.send(from, to, payload, false)
}

// send is the shared enqueue path. logPayload selects the minimum
// tier's per-packet transcript lines.
func (n *Network) send(from, to string, payload []byte, logPayload bool) {
	n.mu.Lock()
	dst, ok := n.nodes[to]
	if !ok {
		n.Drops++
		n.edgeStats(from, to).Dropped++
		if logPayload {
			n.logfLocked("drop %s->%s: unknown node", from, to)
		}
		n.mu.Unlock()
		return
	}
	if !dst.Peers[from] && from != "" {
		n.Drops++
		n.edgeStats(from, to).Dropped++
		if logPayload {
			n.logfLocked("drop %s->%s: not-admitted (roster)", from, to)
		}
		n.mu.Unlock()
		return
	}
	l := n.link(from, to)
	if l.Down {
		n.Drops++
		n.edgeStats(from, to).Dropped++
		if logPayload {
			n.logfLocked("drop %s->%s: link down", from, to)
		}
		n.mu.Unlock()
		return
	}
	if l.Loss > 0 && n.rng.Float64() < l.Loss {
		n.Drops++
		n.edgeStats(from, to).Dropped++
		if logPayload {
			n.logfLocked("drop %s->%s: loss (seeded)", from, to)
		}
		n.mu.Unlock()
		return
	}
	at := n.now + l.Latency
	p := append([]byte(nil), payload...)
	n.edgeStats(from, to).Sent++
	n.seq++
	heap.Push(&n.events, event{at: at, seq: n.seq, packet: true, fn: func() {
		n.deliver(from, to, p, logPayload)
	}})
	n.mu.Unlock()
}

// deliver runs a scheduled packet delivery. It holds mu only for
// the link check and the counters; OnRecv runs without mu held so
// it may call back into the network.
func (n *Network) deliver(from, to string, payload []byte, logPayload bool) {
	n.mu.Lock()
	// A cut between send and delivery drops the in-flight
	// packet too (the path is gone, not just closed to new
	// sends).
	if n.link(from, to).Down {
		n.Drops++
		n.edgeStats(from, to).Dropped++
		if logPayload {
			n.logfLocked("drop %s->%s: link down in flight", from, to)
		}
		n.mu.Unlock()
		return
	}
	dst := n.nodes[to]
	pc := n.packetConns[to]
	srcPC := n.packetConns[from]
	n.edgeStats(from, to).Delivered++
	if logPayload {
		n.logfLocked("deliver %s->%s %q", from, to, string(payload))
	}
	n.mu.Unlock()
	if pc != nil {
		// Real tier: hand the packet to the virtual UDP endpoint,
		// stamped with the sender's address (the receiving stack
		// replies to this address).
		var src net.Addr
		if srcPC != nil {
			src = srcPC.LocalAddr()
		}
		pc.deliver(payload, src)
		return
	}
	if dst != nil && dst.OnRecv != nil {
		dst.OnRecv(n, from, payload)
	}
}

func (n *Network) schedule(at time.Duration, fn func()) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.seq++
	heap.Push(&n.events, event{at: at, seq: n.seq, fn: fn})
}

// After schedules fn to run at now+d (a virtual timer: session
// expiry, heartbeat, retransmit).
func (n *Network) After(d time.Duration, fn func()) {
	n.schedule(n.Now()+d, fn)
}

// popNext removes and returns the earliest scheduled event,
// advancing the clock to its time. ok=false when the queue is
// empty. The event fn runs after popNext returns (never with mu
// held). The pump (vnet.go) uses this to interleave its
// quiescence barrier between events.
func (n *Network) popNext() (event, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.events) == 0 {
		return event{}, false
	}
	e := heap.Pop(&n.events).(event)
	n.now = e.at
	return e, true
}

// peekNext returns the earliest scheduled event without removing
// it or moving the clock. ok=false when the queue is empty.
func (n *Network) peekNext() (event, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.events) == 0 {
		return event{}, false
	}
	return n.events[0], true
}

// pending returns the number of scheduled events.
func (n *Network) pending() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.events)
}

// Advance moves virtual time forward by d, firing every event due
// up to the new time in order. A clock jump is just a large Advance:
// timers that came due in between fire at their own due times, in
// order, which is what makes the jump replay deterministic.
func (n *Network) Advance(d time.Duration) {
	target := n.Now() + d
	for {
		e, ok := n.peekNext()
		if !ok || e.at > target {
			n.mu.Lock()
			n.now = target
			n.mu.Unlock()
			return
		}
		e, _ = n.popNext()
		e.fn()
	}
}

// Run drains the event queue (until empty). Virtual time ends at the
// last event's time.
func (n *Network) Run() {
	for {
		e, ok := n.popNext()
		if !ok {
			return
		}
		e.fn()
	}
}

// Bytes renders the whole transcript as one byte string (header +
// lines). Same seed + same scenario => identical bytes.
func (n *Network) Bytes() []byte {
	return []byte(strings.Join(n.Transcript, "\n") + "\n")
}

// NodeIDs returns the node IDs in sorted order (deterministic
// iteration; never range over the node map for output).
func (n *Network) NodeIDs() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	ids := make([]string, 0, len(n.nodes))
	for id := range n.nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
