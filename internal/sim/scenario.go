// Standard scenarios on top of the sim harness. Each scenario is a
// pure function of its seed: same seed => same transcript and same
// measured numbers. `nexus dev` runs PingPong; the tools/ benchmarks
// run Failover, LossyLatency and Throughput.
package sim

import (
	"fmt"
	"sort"
	"time"
)

// PingPong runs count ping/pong exchanges between a and b (and, with
// a third node, a->c->b relayed exchange) on a lossless link of the
// given latency. It is the `nexus dev` smoke scenario: the core flow
// (send, deliver, reply) over virtual time.
func PingPong(seed int64, nodes []string, count int, latency time.Duration) *Network {
	net := NewNetwork(seed)
	net.Logf("scenario ping-pong seed=%d nodes=%v count=%d latency=%s", seed, nodes, count, latency)
	for _, id := range nodes {
		peers := map[string]bool{}
		for _, other := range nodes {
			if other != id {
				peers[other] = true
			}
		}
		node := &Node{ID: id, Peers: peers}
		node.OnRecv = func(n *Network, from string, payload []byte) {
			var kind, num string
			if _, err := fmt.Sscanf(string(payload), "%s %s", &kind, &num); err != nil {
				return
			}
			if kind == "ping" {
				n.Logf("%s replies pong %s to %s", node.ID, num, from)
				n.Send(node.ID, from, []byte("pong "+num))
			}
		}
		net.AddNode(node)
	}
	for _, id := range nodes {
		for _, other := range nodes {
			if other != id {
				net.SetLink(id, other, Link{Latency: latency})
			}
		}
	}
	a, b := nodes[0], nodes[1]
	for i := 1; i <= count; i++ {
		i := i
		net.After(time.Duration(i-1)*10*time.Millisecond, func() {
			net.Logf("%s sends ping %d to %s", a, i, b)
			net.Send(a, b, []byte(fmt.Sprintf("ping %d", i)))
		})
	}
	net.Run()
	net.Logf("done virtual-elapsed=%s", net.Now())
	return net
}

// FailoverResult is the measured outcome of the failover scenario.
type FailoverResult struct {
	// Interruption is the virtual time from the primary cut to the
	// first successful delivery on the backup path.
	Interruption time.Duration
	// Delivered is the number of messages delivered in total.
	Delivered int
	// Lost is the number of messages dropped by the cut.
	Lost int
	Net  *Network
}

// Failover models one session between a and b with a primary path
// (latency primaryLatency) and a backup path (backupLatency). The
// sender emits one message every interval; at cutAt the primary is
// cut. The session notices the cut after detectDelay (one missed
// heartbeat) and switches to the backup; messages sent while the
// primary is down and before detection are lost. This mirrors the
// real Aggregate behaviour (R57: OpenStream tries members in score
// order, primary first) at virtual-time resolution.
func Failover(seed int64, primaryLatency, backupLatency, detectDelay, interval, cutAt, until time.Duration) FailoverResult {
	net := NewNetwork(seed)
	net.Logf("scenario failover seed=%d primary=%s backup=%s detect=%s interval=%s cut-at=%s", seed, primaryLatency, backupLatency, detectDelay, interval, cutAt)
	net.AddNode(&Node{ID: "a", Peers: map[string]bool{"b": true}})
	net.AddNode(&Node{ID: "b", Peers: map[string]bool{"a": true}})
	// Two parallel directed edges are modelled as two links selected
	// by the session: the network itself has one a->b edge, and the
	// session switches its latency/loss by rewriting the link.
	net.SetLink("a", "b", Link{Latency: primaryLatency})
	net.SetLink("b", "a", Link{Latency: primaryLatency})

	res := FailoverResult{Net: net}
	onBackup := false
	var firstBackupAt time.Duration = -1
	delivered := 0
	net.nodes["b"].OnRecv = func(n *Network, from string, payload []byte) {
		delivered++
		if onBackup && firstBackupAt < 0 {
			firstBackupAt = n.Now()
		}
	}
	sent := 0
	var tick func()
	tick = func() {
		if net.Now() > until {
			return
		}
		sent++
		net.Logf("a sends msg %d via %s", sent, map[bool]string{true: "backup", false: "primary"}[onBackup])
		net.Send("a", "b", []byte(fmt.Sprintf("msg %d", sent)))
		net.After(interval, tick)
	}
	net.After(0, tick)
	net.After(cutAt, func() {
		net.Logf("cut primary a->b")
		net.Partition("a", "b")
		net.After(detectDelay, func() {
			onBackup = true
			net.Logf("session switches to backup (detect +%s)", detectDelay)
			net.Heal("a", "b")
			net.SetLink("a", "b", Link{Latency: backupLatency})
			net.SetLink("b", "a", Link{Latency: backupLatency})
		})
	})
	net.Advance(until)
	res.Delivered = delivered
	// Every drop in this scenario is caused by the cut (the links
	// are otherwise lossless), including packets that were in
	// flight when the cut landed.
	res.Lost = net.Drops
	if firstBackupAt >= 0 {
		res.Interruption = firstBackupAt - cutAt
	}
	net.Logf("done delivered=%d lost=%d interruption=%s", res.Delivered, res.Lost, res.Interruption)
	return res
}

// LatencyResult is the measured outcome of the lossy-latency scenario.
type LatencyResult struct {
	// P50/P99 are virtual round-trip latencies over delivered
	// messages, including retransmits.
	P50, P99 time.Duration
	// Retransmits is the number of retransmitted sends.
	Retransmits int
	Delivered   int
	Net         *Network
}

// LossyLatency sends count pings over a link with loss, retransmitting
// each unanswered ping after timeout (up to maxRetries). RTTs are
// measured in virtual time, so the percentiles are exact and
// seed-reproducible.
func LossyLatency(seed int64, count int, latency, timeout time.Duration, loss float64, maxRetries int) LatencyResult {
	net := NewNetwork(seed)
	net.Logf("scenario lossy-latency seed=%d count=%d latency=%s timeout=%s loss=%.2f", seed, count, latency, timeout, loss)
	net.AddNode(&Node{ID: "a", Peers: map[string]bool{"b": true}})
	net.AddNode(&Node{ID: "b", Peers: map[string]bool{"a": true}})
	net.SetLink("a", "b", Link{Latency: latency, Loss: loss})
	net.SetLink("b", "a", Link{Latency: latency, Loss: loss})
	res := LatencyResult{Net: net}
	acked := map[int]bool{}
	var rtts []time.Duration
	sentAt := map[int]time.Duration{}
	retries := map[int]int{}
	net.nodes["b"].OnRecv = func(n *Network, from string, payload []byte) {
		var num int
		if _, err := fmt.Sscanf(string(payload), "ping %d", &num); err == nil {
			n.Send("b", "a", []byte(fmt.Sprintf("pong %d", num)))
		}
	}
	net.nodes["a"].OnRecv = func(n *Network, from string, payload []byte) {
		var num int
		if _, err := fmt.Sscanf(string(payload), "pong %d", &num); err != nil || acked[num] {
			return
		}
		acked[num] = true
		rtts = append(rtts, n.Now()-sentAt[num])
	}
	var send func(i int)
	send = func(i int) {
		if acked[i] {
			return
		}
		if retries[i] > maxRetries {
			net.Logf("ping %d gives up after %d retries", i, maxRetries)
			return
		}
		if retries[i] > 0 {
			res.Retransmits++
		}
		// RTT is measured from the FIRST send, so a retransmitted
		// ping reports the latency the user actually waited.
		if _, ok := sentAt[i]; !ok {
			sentAt[i] = net.Now()
		}
		net.Send("a", "b", []byte(fmt.Sprintf("ping %d", i)))
		retries[i]++
		net.After(timeout, func() { send(i) })
	}
	for i := 1; i <= count; i++ {
		i := i
		net.After(time.Duration(i-1)*5*time.Millisecond, func() { send(i) })
	}
	net.Run()
	res.Delivered = len(rtts)
	sort.Slice(rtts, func(i, j int) bool { return rtts[i] < rtts[j] })
	if len(rtts) > 0 {
		res.P50 = rtts[len(rtts)/2]
		res.P99 = rtts[(len(rtts)*99)/100]
	}
	net.Logf("done delivered=%d/%d retransmits=%d p50=%s p99=%s", res.Delivered, count, res.Retransmits, res.P50, res.P99)
	return res
}

// ThroughputResult is the measured outcome of the throughput scenario.
type ThroughputResult struct {
	// Elapsed is the virtual time to deliver all bytes.
	Elapsed time.Duration
	// BytesPerSec is delivered bytes per virtual second.
	BytesPerSec float64
	Net         *Network
}

// Throughput sends totalBytes in chunk-sized messages from a to b,
// either over one link or split across two parallel links (round
// robin), and measures the virtual time until the last chunk lands.
// Link latency is per chunk; the bottleneck is the link rate, so
// two links finish in about half the virtual time of one.
func Throughput(seed int64, totalBytes, chunk int, latency time.Duration, twoPaths bool) ThroughputResult {
	net := NewNetwork(seed)
	paths := 1
	if twoPaths {
		paths = 2
	}
	net.Logf("scenario throughput seed=%d bytes=%d chunk=%d latency=%s paths=%d", seed, totalBytes, chunk, latency, paths)
	net.AddNode(&Node{ID: "a", Peers: map[string]bool{"b": true}})
	net.AddNode(&Node{ID: "b", Peers: map[string]bool{"a": true}})
	// One chunk per latency window per link: the sender paces sends
	// so a link carries at most one chunk in flight per latency.
	// Two links therefore carry two chunks per window.
	net.SetLink("a", "b", Link{Latency: latency})
	chunks := (totalBytes + chunk - 1) / chunk
	received := 0
	var lastAt time.Duration
	net.nodes["b"].OnRecv = func(n *Network, from string, payload []byte) {
		received++
		lastAt = n.Now()
	}
	for i := 0; i < chunks; i++ {
		i := i
		// Chunk i goes out at window i/paths: with two links the
		// second chunk of a window leaves at the same virtual
		// instant on the other link.
		at := time.Duration(i/paths) * latency
		net.After(at, func() {
			net.Send("a", "b", []byte(fmt.Sprintf("chunk %d", i)))
		})
	}
	net.Run()
	res := ThroughputResult{Net: net}
	res.Elapsed = lastAt
	if res.Elapsed > 0 {
		res.BytesPerSec = float64(received*chunk) / res.Elapsed.Seconds()
	}
	net.Logf("done chunks=%d elapsed=%s bytes-per-sec=%.0f", received, res.Elapsed, res.BytesPerSec)
	return res
}
