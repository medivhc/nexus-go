// Virtual UDP for the real tier: a net.PacketConn per simulated node
// whose WriteTo goes through the sim Network (seeded latency/loss/
// partition) and whose ReadFrom is fed by the sim event queue, plus
// the pump that drives the queue while the real quic-go stack runs
// on top.
//
// # Why the pump, and what it can and cannot promise
//
// quic-go is a real concurrent stack: it runs a listen loop, one run
// loop per connection, and one send-queue goroutine per connection,
// and its timers (delayed ACK 25ms, PTO, keepalive, idle timeout)
// run on wall clock. None of that is visible to the sim, and none
// of it can be driven by virtual time — quic-go exposes no clock
// injection. Two consequences shape this file:
//
//  1. The pump must not advance the virtual clock past a delivery
//     until every packet that delivery caused has been sent. If it
//     did, a reply's WriteTo would be stamped with a later virtual
//     time than the delivery that caused it, and the event order
//     (hence the transcript) would depend on goroutine scheduling.
//     The pump therefore waits, after every packet delivery, for
//     quiescence: every virtualConn's inbound queue empty, every
//     transport listen loop blocked in ReadFrom, no WriteTo in
//     flight, and 1ms with no WriteTo at all (that last quiet covers
//     the send-queue goroutine draining and the application goroutine
//     waking up to answer a stream). The clock is frozen during the
//     wait, so every caused packet is stamped with the delivery's
//     virtual time.
//
//  2. Even with (1), a per-packet chronological log cannot be
//     byte-deterministic: a delayed ACK fires on a 25ms wall timer
//     and its WriteTo is stamped with whatever the frozen clock is
//     when it fires; an application Write can land after the pump
//     advanced if its goroutine wakes late; quic-go picks a random
//     Initial destination connection-ID length (8..20 bytes), so
//     packet byte sizes vary run to run. The real tier therefore
//     logs no per-packet lines (Network.SendDatagram is silent) and
//     reports per-edge packet COUNTS, scheduled fault lines, and
//     application outcomes instead. Counts and outcomes depend only
//     on the causal structure of the run, not on wall-clock timing —
//     provided fault injections keep a margin (>= 200ms virtual)
//     from application traffic, so a late application Write cannot
//     land on the other side of a fault boundary. Scenarios in
//     realstack.go obey that margin.
//
// Wall-clock timers the pump cannot see are handled by the phase
// settle: after the queue drains, the pump waits for a full quiet
// window (default 100ms, 500ms when loss is in play so a first PTO
// at 200ms fires inside it) during which any late timer packet is
// drained as a new event. A run ends only when the queue is empty,
// a full quiet window passed, and the scenario's finite application
// work is done — so a retransmit is never cut off mid-flight by the
// pump stopping early.
//
// Approximations, stated plainly (see also realstack.go):
//
//   - Virtual time does not drive quic-go's timers. A virtual clock
//     jump does not age a QUIC connection (its idle timer is wall
//     clock); the jump is observable only at the sim layer.
//   - Packet byte sizes are not reported (random Initial CID length).
//   - Loss-tier transcripts are byte-deterministic only for the
//     single-sender alternating exchange (see RealLossy); concurrent
//     sends from two nodes could interleave their seeded-loss draws
//     differently across runs.
package sim

import (
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// virtualAddr is a node's address on the virtual network
// (10.200.0.0/24, port 4433). It is an address value, never a
// socket: no traffic ever leaves the process.
type virtualAddr struct{ s string }

func (a virtualAddr) Network() string { return "udp" }
func (a virtualAddr) String() string  { return a.s }

type virtualPacket struct {
	data []byte
	src  net.Addr
}

type virtualTimeoutError struct{}

func (virtualTimeoutError) Error() string   { return "i/o timeout" }
func (virtualTimeoutError) Timeout() bool   { return true }
func (virtualTimeoutError) Temporary() bool { return true }

// virtualConn is a net.PacketConn whose packets travel through the
// sim Network. ReadFrom blocks until the pump delivers a packet;
// WriteTo enqueues a sim event (seeded latency/loss/partition apply
// there). It mirrors the memPacketConn deadline contract quic-go's
// Transport.Close relies on: SetReadDeadline wakes a blocked
// ReadFrom so it re-reads the new deadline.
//
// Activity tracking (for the pump's quiescence barrier): reading
// counts goroutines blocked in ReadFrom (quic-go's listen loop);
// writing counts WriteTo calls in flight; lastWrite is the wall
// time the last WriteTo returned. All three are updated on every
// state change, and each change broadcasts on the VirtualNet cond.
type virtualConn struct {
	mu           sync.Mutex
	local        virtualAddr
	vnet         *VirtualNet
	id           string
	inbound      chan virtualPacket
	closed       chan struct{}
	closedFlag   bool
	readDeadline time.Time
	deadlineCh   chan struct{}
	everRead     atomic.Bool
	reading      atomic.Int32
	writing      atomic.Int32
	lastWrite    atomic.Int64 // unixnano
}

func newVirtualConn(vnet *VirtualNet, id, addr string) *virtualConn {
	return &virtualConn{
		local:      virtualAddr{addr},
		vnet:       vnet,
		id:         id,
		inbound:    make(chan virtualPacket, 4096),
		closed:     make(chan struct{}),
		deadlineCh: make(chan struct{}),
	}
}

// deliver hands one packet to the inbound queue (called by the pump
// on the delivery event). src is the sender's virtual address: the
// receiving stack uses it as the packet's source, so it must be the
// sender — stamping the receiver's own address here made every
// node reply to itself (the dials timed out). UDP semantics: drop
// when the buffer is full. The buffer (4096) is sized so a scenario
// never fills it — the pump's barrier keeps the read loops draining
// — and a drop here would be scheduling-dependent, so scenarios
// must not rely on it; it is counted in the edge stats by the
// caller (deliver already counted the packet as Delivered before
// calling here).
func (c *virtualConn) deliver(data []byte, src net.Addr) {
	select {
	case c.inbound <- virtualPacket{data: data, src: src}:
		c.vnet.broadcast()
	default:
		// Buffer full: drop (UDP semantics). Deliberately silent:
		// a full buffer means the scenario outran the pump, which
		// is a scenario bug, not a network event.
	}
}

func (c *virtualConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.everRead.Store(true)
	for {
		c.mu.Lock()
		dl := c.readDeadline
		dch := c.deadlineCh
		c.mu.Unlock()
		var timer *time.Timer
		var tch <-chan time.Time
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: virtualTimeoutError{}}
			}
			timer = time.NewTimer(d)
			tch = timer.C
		}
		c.reading.Add(1)
		c.vnet.broadcast()
		select {
		case pkt := <-c.inbound:
			c.reading.Add(-1)
			if timer != nil {
				timer.Stop()
			}
			c.vnet.broadcast()
			n := copy(p, pkt.data)
			return n, pkt.src, nil
		case <-c.closed:
			c.reading.Add(-1)
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-tch:
			c.reading.Add(-1)
			return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: virtualTimeoutError{}}
		case <-dch:
			c.reading.Add(-1)
			if timer != nil {
				timer.Stop()
			}
			// Deadline changed while blocked: loop to re-read it.
		}
	}
}

func (c *virtualConn) WriteTo(p []byte, dst net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	c.writing.Add(1)
	defer func() {
		c.writing.Add(-1)
		c.lastWrite.Store(time.Now().UnixNano())
		c.vnet.broadcast()
	}()
	dstID, ok := c.vnet.lookupID(dst.String())
	if !ok {
		// Blackhole: no socket at this address. UDP send still
		// succeeds; the packet is simply never answered.
		return len(p), nil
	}
	cp := make([]byte, len(p))
	copy(cp, p)
	c.vnet.Network.SendDatagram(c.id, dstID, cp)
	return len(p), nil
}

func (c *virtualConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closedFlag {
		c.closedFlag = true
		close(c.closed)
	}
	c.vnet.broadcast()
	return nil
}

func (c *virtualConn) LocalAddr() net.Addr { return c.local }
func (c *virtualConn) SetDeadline(t time.Time) error {
	c.setReadDeadline(t)
	return nil
}

func (c *virtualConn) SetReadDeadline(t time.Time) error {
	c.setReadDeadline(t)
	return nil
}

func (c *virtualConn) setReadDeadline(t time.Time) {
	c.mu.Lock()
	c.readDeadline = t
	old := c.deadlineCh
	c.deadlineCh = make(chan struct{})
	c.mu.Unlock()
	close(old)
	c.vnet.broadcast()
}

func (c *virtualConn) SetWriteDeadline(_ time.Time) error { return nil }

// SetReadBuffer / SetWriteBuffer are no-ops: the virtual link has no
// kernel socket buffer to tune (the inbound queue is a fixed 4096
// channel; see deliver). quic-go v0.54.0 calls these through
// wrapConn when a transport starts, and a PacketConn without them
// makes it log "connection doesn't allow setting of receive buffer
// size" to stderr on every `nexus dev --real` run (I5-E2, m7). The
// methods deliberately do NOT expose SyscallConn: there is no fd
// behind the virtual link, and the review explicitly ruled that out
// as a fix for one log line. With these in place setReceiveBuffer /
// setSendBuffer succeed (no SyscallConn to inspect, so the requested
// size is taken as set) and the warning never fires.
func (c *virtualConn) SetReadBuffer(_ int) error  { return nil }
func (c *virtualConn) SetWriteBuffer(_ int) error { return nil }

// VirtualNet is a Network plus one virtual UDP endpoint per node
// and the pump that drives the queue while the real stack runs.
//
// Virtual addresses are 10.200.0.<n>:4433, assigned in node
// creation order (deterministic: the scenario, not the map, fixes
// the order).
type VirtualNet struct {
	*Network
	mu       sync.Mutex
	notify   chan struct{}
	conns    map[string]*virtualConn
	addrToID map[string]string
	nextOct  int
	// appWork counts finite application operations the pump must
	// wait for (dial once, echo once, ping once). Background work
	// (Accept loops, Server.Serve, stream handlers) is not counted:
	// it never completes. The scenario increments before starting
	// an operation and the operation's goroutine decrements when it
	// finishes (success, failure, or its own wall-clock timeout).
	appWork atomic.Int32
}

// NewVirtualNet builds a virtual network driven by seed.
func NewVirtualNet(seed int64) *VirtualNet {
	return &VirtualNet{
		Network:  NewNetwork(seed),
		notify:   make(chan struct{}),
		conns:    map[string]*virtualConn{},
		addrToID: map[string]string{},
		nextOct:  1,
	}
}

// AddVirtualNode registers a node with a virtual UDP endpoint and
// returns the endpoint (to inject as transport.Options.PacketConn).
// The node's min-tier Peers admit every other virtual node: real
// tier admission is the roster store + transport Revoked callback,
// not Node.Peers — but SendDatagram still consults Peers, so the
// mesh must be open here or every real packet would be refused.
func (v *VirtualNet) AddVirtualNode(id string) *virtualConn {
	addr := "10.200.0." + strconv.Itoa(v.nextOct) + ":4433"
	v.nextOct++
	peers := map[string]bool{}
	for other := range v.conns {
		peers[other] = true
	}
	node := &Node{ID: id, Peers: peers}
	v.Network.AddNode(node)
	// Admit the new node on every existing node too.
	v.Network.mu.Lock()
	for _, nd := range v.Network.nodes {
		nd.Peers[id] = true
	}
	v.Network.mu.Unlock()
	vc := newVirtualConn(v, id, addr)
	v.mu.Lock()
	v.conns[id] = vc
	v.addrToID[addr] = id
	v.mu.Unlock()
	v.Network.mu.Lock()
	v.Network.packetConns[id] = vc
	v.Network.mu.Unlock()
	return vc
}

func (v *VirtualNet) lookupID(addr string) (string, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	id, ok := v.addrToID[addr]
	return id, ok
}

// broadcast wakes the pump's barrier waits. Called on every
// activity state change (ReadFrom block/unblock, WriteTo
// start/end, inbound push, deadline change, close). It closes the
// current notify channel and replaces it; waiters select on the
// channel they read, so a broadcast that lands between the read
// and the select still wakes them (it closes the channel they
// hold), and one that lands before the read just costs a poll
// cycle (200us), never a missed wakeup that matters.
func (v *VirtualNet) broadcast() {
	v.mu.Lock()
	close(v.notify)
	v.notify = make(chan struct{})
	v.mu.Unlock()
}

// notifyCh returns the current wakeup channel.
func (v *VirtualNet) notifyCh() chan struct{} {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.notify
}

// waitNotify sleeps until a broadcast or timeout, whichever comes
// first.
func (v *VirtualNet) waitNotify(d time.Duration) {
	select {
	case <-v.notifyCh():
	case <-time.After(d):
	}
}

// BeginAppWork registers one finite application operation; the
// operation's goroutine must call EndAppWork exactly once when it
// finishes.
func (v *VirtualNet) BeginAppWork() { v.appWork.Add(1) }

// EndAppWork unregisters a finished application operation.
func (v *VirtualNet) EndAppWork() { v.appWork.Add(-1) }

// AppWork returns the number of outstanding application operations.
func (v *VirtualNet) AppWork() int { return int(v.appWork.Load()) }

func (v *VirtualNet) lastWriteUnixNano() int64 {
	var last int64
	v.mu.Lock()
	for _, c := range v.conns {
		if w := c.lastWrite.Load(); w > last {
			last = w
		}
	}
	v.mu.Unlock()
	return last
}

// quiescent reports whether every active virtualConn is idle: its
// inbound queue empty, its transport listen loop blocked in
// ReadFrom, and no WriteTo in flight. Conns whose transport never
// started reading (or already closed) are skipped.
func (v *VirtualNet) quiescent() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, c := range v.conns {
		if !c.everRead.Load() {
			continue
		}
		select {
		case <-c.closed:
			continue
		default:
		}
		if len(c.inbound) != 0 {
			return false
		}
		if c.reading.Load() == 0 {
			return false
		}
		if c.writing.Load() != 0 {
			return false
		}
	}
	return true
}

// waitBarrier waits until the stack is quiescent and no WriteTo has
// happened for quietWall (covers the send-queue goroutine draining
// and an application goroutine waking to answer a stream). It
// returns false if maxWall passes first — the caller treats that
// as a stuck stack, not a silent success.
func (v *VirtualNet) waitBarrier(quietWall, maxWall time.Duration) bool {
	deadline := time.Now().Add(maxWall)
	for {
		if time.Now().After(deadline) {
			return false
		}
		if v.quiescent() && time.Since(time.Unix(0, v.lastWriteUnixNano())) >= quietWall {
			return true
		}
		v.waitNotify(200 * time.Microsecond)
	}
}

// waitQuiet waits until no packet has been sent for d wall time,
// draining nothing (it only observes). It returns false as soon as
// a new event is pending — the caller then drains it. True means a
// full quiet window passed with the queue empty.
func (v *VirtualNet) waitQuiet(d time.Duration) bool {
	deadline := time.Now().Add(d)
	for {
		if v.Network.pending() > 0 {
			return false
		}
		if time.Now().After(deadline) {
			return true
		}
		v.waitNotify(5 * time.Millisecond)
	}
}

// Pump runs the event queue to exhaustion with a quiescence barrier
// after every packet delivery, then a phase settle of settleWall
// for wall-clock timer packets (delayed ACKs, PTO retransmits). It
// returns when the queue is empty, a full quiet window passed, and
// no application work is outstanding — or when maxWall passes, in
// which case it returns false (stuck). Callers must treat false as
// a failed run, never as a quiet one.
//
// settleWall: 100ms covers the 25ms delayed ACK in lossless runs;
// use 500ms when loss is in play so a first PTO (200ms, no RTT
// sample yet) fires inside the window. maxWall bounds the whole
// run (scenarios finish in seconds; a longer run is a stuck stack).
func (v *VirtualNet) Pump(settleWall, maxWall time.Duration) bool {
	deadline := time.Now().Add(maxWall)
	for {
		if time.Now().After(deadline) {
			return false
		}
		e, ok := v.Network.popNext()
		if !ok {
			// Queue empty: finish only when no application work
			// is outstanding (a pending dial/echo may still be
			// waiting on a PTO retransmit) and a full quiet
			// window passed (late timer packets drained).
			if v.AppWork() > 0 {
				v.waitNotify(5 * time.Millisecond)
				continue
			}
			if v.waitQuiet(settleWall) {
				return true
			}
			continue // packets arrived during the settle; drain them
		}
		e.fn()
		if e.packet {
			if !v.waitBarrier(time.Millisecond, 10*time.Second) {
				return false
			}
		}
	}
}
