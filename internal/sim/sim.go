// Package sim is the deterministic simulation harness (DESIGN §M14,
// R26/G13): a virtual clock plus a virtual network in which latency,
// loss and partitions are injected from a seeded RNG. Protocol logic
// runs against the virtual network instead of real sockets, so a run
// is a pure function of its seed: the same seed twice produces a
// byte-identical transcript.
//
// Scope note (I5 wave C, minimum tier): this package is the harness
// plus small scripted scenarios (ping/pong, failover, lossy latency,
// throughput) and the fault-injection replay tests. A full virtual
// network in which the real QUIC/relay stack runs end to end is
// wave D work; the harness is shaped for it (nodes expose a
// Send/Recv pair and the event queue is the only source of time),
// but the real stack is not yet wired in.
package sim

import (
	"container/heap"
	"fmt"
	"math/rand"
	"sort"
	"strings"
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
// fire in insertion order.
type event struct {
	at  time.Duration
	seq uint64
	fn  func()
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

// Network is the virtual network: a set of nodes, per-edge links, a
// seeded RNG and the event queue. All randomness comes from rng, so
// a run is a pure function of (seed, scenario, inputs).
type Network struct {
	Clock
	rng    *rand.Rand
	seq    uint64
	nodes  map[string]*Node
	links  map[[2]string]*Link
	events eventHeap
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
		rng:   rand.New(rand.NewSource(seed)),
		nodes: map[string]*Node{},
		links: map[[2]string]*Link{},
	}
}

// AddNode registers a node. IDs must be unique.
func (n *Network) AddNode(node *Node) {
	if node.Peers == nil {
		node.Peers = map[string]bool{}
	}
	n.nodes[node.ID] = node
}

// SetLink sets the directed edge from->to. The zero Link is a
// lossless zero-latency edge.
func (n *Network) SetLink(from, to string, l Link) {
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

// Partition cuts both directions between a and b (fault injection:
// network partition / single-path disconnect).
func (n *Network) Partition(a, b string) {
	n.link(a, b).Down = true
	n.link(b, a).Down = true
	n.Logf("partition %s<->%s", a, b)
}

// Heal restores both directions between a and b.
func (n *Network) Heal(a, b string) {
	n.link(a, b).Down = false
	n.link(b, a).Down = false
	n.Logf("heal %s<->%s", a, b)
}

// DownNode drops every edge touching id (fault injection: relay or
// peer goes down). UpNode restores the edges to their pre-down state
// (links that were already down stay down).
func (n *Network) DownNode(id string) {
	for k, l := range n.links {
		if k[0] == id || k[1] == id {
			l.Down = true
		}
	}
	n.Logf("node-down %s", id)
}

// RemovePeer deletes peer from node's roster (fault injection:
// roster change / revocation). Packets from peer are refused after
// this point.
func (n *Network) RemovePeer(nodeID, peer string) {
	if nd, ok := n.nodes[nodeID]; ok {
		delete(nd.Peers, peer)
		n.Logf("roster %s removes %s", nodeID, peer)
	}
}

// Logf appends one transcript line stamped with virtual time.
func (n *Network) Logf(format string, args ...any) {
	n.Transcript = append(n.Transcript, fmt.Sprintf("t=+%06dms %s", n.Now().Milliseconds(), fmt.Sprintf(format, args...)))
}

// Send enqueues one packet from->to. Drops are recorded in the
// transcript (link down, admission refusal, seeded loss) so the
// transcript fully explains what happened.
func (n *Network) Send(from, to string, payload []byte) {
	dst, ok := n.nodes[to]
	if !ok {
		n.Drops++
		n.Logf("drop %s->%s: unknown node", from, to)
		return
	}
	if !dst.Peers[from] && from != "" {
		n.Drops++
		n.Logf("drop %s->%s: not-admitted (roster)", from, to)
		return
	}
	l := n.link(from, to)
	if l.Down {
		n.Drops++
		n.Logf("drop %s->%s: link down", from, to)
		return
	}
	if l.Loss > 0 && n.rng.Float64() < l.Loss {
		n.Drops++
		n.Logf("drop %s->%s: loss (seeded)", from, to)
		return
	}
	at := n.Now() + l.Latency
	p := append([]byte(nil), payload...)
	n.schedule(at, func() {
		// A cut between send and delivery drops the in-flight
		// packet too (the path is gone, not just closed to new
		// sends).
		if n.link(from, to).Down {
			n.Drops++
			n.Logf("drop %s->%s: link down in flight", from, to)
			return
		}
		n.Logf("deliver %s->%s %q", from, to, string(p))
		if dst.OnRecv != nil {
			dst.OnRecv(n, from, p)
		}
	})
}

func (n *Network) schedule(at time.Duration, fn func()) {
	n.seq++
	heap.Push(&n.events, event{at: at, seq: n.seq, fn: fn})
}

// After schedules fn to run at now+d (a virtual timer: session
// expiry, heartbeat, retransmit).
func (n *Network) After(d time.Duration, fn func()) {
	n.schedule(n.Now()+d, fn)
}

// Advance moves virtual time forward by d, firing every event due
// up to the new time in order. A clock jump is just a large Advance:
// timers that came due in between fire at their own due times, in
// order, which is what makes the jump replay deterministic.
func (n *Network) Advance(d time.Duration) {
	target := n.Now() + d
	for len(n.events) > 0 && n.events[0].at <= target {
		e := heap.Pop(&n.events).(event)
		n.Clock.now = e.at
		e.fn()
	}
	n.Clock.now = target
}

// Run drains the event queue (until empty). Virtual time ends at the
// last event's time.
func (n *Network) Run() {
	for len(n.events) > 0 {
		e := heap.Pop(&n.events).(event)
		n.Clock.now = e.at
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
	ids := make([]string, 0, len(n.nodes))
	for id := range n.nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
