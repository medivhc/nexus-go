package sim

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestDeterminism is the R26 core property: the same seed twice
// produces a byte-identical transcript, and a different seed
// produces a different one (the seeded loss draws diverge).
func TestDeterminism(t *testing.T) {
	a := PingPong(42, []string{"a", "b"}, 5, 10*time.Millisecond)
	b := PingPong(42, []string{"a", "b"}, 5, 10*time.Millisecond)
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatalf("same seed gave different transcripts:\n%s\n--- vs ---\n%s", a.Bytes(), b.Bytes())
	}
	// A lossy run must diverge across seeds: with 20% loss over
	// 50 pings the draw sequences differ (verified by running;
	// this is a fixed-seed assertion, not a flaky one).
	x := LossyLatency(7, 50, 10*time.Millisecond, 100*time.Millisecond, 0.2, 3)
	y := LossyLatency(8, 50, 10*time.Millisecond, 100*time.Millisecond, 0.2, 3)
	if bytes.Equal(x.Net.Bytes(), y.Net.Bytes()) {
		t.Fatalf("different seeds gave identical lossy transcripts")
	}
}

// TestFailoverInterruption pins the R61 failover number: cut at
// 100ms, detection after 50ms, backup latency 40ms, sends every
// 10ms — the first backup delivery lands at 190ms, so the
// interruption is exactly 90ms of virtual time.
func TestFailoverInterruption(t *testing.T) {
	res := Failover(1, 10*time.Millisecond, 40*time.Millisecond, 50*time.Millisecond, 10*time.Millisecond, 100*time.Millisecond, 500*time.Millisecond)
	if res.Interruption != 90*time.Millisecond {
		t.Fatalf("interruption = %s, want 90ms (transcript:\n%s)", res.Interruption, res.Net.Bytes())
	}
	if res.Lost == 0 {
		t.Fatalf("lost = 0, want >0 (the cut must drop sends)")
	}
	if res.Delivered == 0 {
		t.Fatalf("delivered = 0, want >0 (backup must carry traffic)")
	}
}

// TestPartitionAndHeal replays a network partition: sends drop
// while partitioned, then resume after the heal — the same seed
// replays the same drops.
func TestPartitionAndHeal(t *testing.T) {
	run := func() []byte {
		net := NewNetwork(3)
		net.AddNode(&Node{ID: "a", Peers: map[string]bool{"b": true}})
		net.AddNode(&Node{ID: "b", Peers: map[string]bool{"a": true}, OnRecv: func(n *Network, from string, p []byte) {
			n.Send("b", "a", []byte("pong"))
		}})
		net.SetLink("a", "b", Link{Latency: 5 * time.Millisecond})
		net.SetLink("b", "a", Link{Latency: 5 * time.Millisecond})
		for i := 1; i <= 4; i++ {
			i := i
			net.After(time.Duration(i)*20*time.Millisecond, func() {
				net.Send("a", "b", []byte(fmt.Sprintf("ping %d", i)))
			})
		}
		net.After(45*time.Millisecond, func() { net.Partition("a", "b") })
		net.After(90*time.Millisecond, func() { net.Heal("a", "b") })
		net.Run()
		return net.Bytes()
	}
	a, b := run(), run()
	if !bytes.Equal(a, b) {
		t.Fatalf("partition replay diverged:\n%s\n--- vs ---\n%s", a, b)
	}
	if !strings.Contains(string(a), "drop a->b: link down") {
		t.Fatalf("no partition drop recorded:\n%s", a)
	}
	if !strings.Contains(string(a), "heal a<->b") {
		t.Fatalf("no heal recorded:\n%s", a)
	}
}

// TestRelayDown replays a relay going down: traffic forwarded via
// the relay drops, while the direct leg still delivers.
func TestRelayDown(t *testing.T) {
	net := NewNetwork(5)
	net.AddNode(&Node{ID: "a", Peers: map[string]bool{"r": true, "b": true}})
	net.AddNode(&Node{ID: "b", Peers: map[string]bool{"a": true, "r": true}})
	relay := &Node{ID: "r", Peers: map[string]bool{"a": true, "b": true}}
	relay.OnRecv = func(n *Network, from string, p []byte) {
		// Relay forwards a->b.
		n.Send("r", "b", p)
	}
	net.AddNode(relay)
	for _, pair := range [][2]string{{"a", "r"}, {"r", "a"}, {"r", "b"}, {"b", "r"}, {"a", "b"}, {"b", "a"}} {
		// 2ms legs: the pre-cut relayed packet (sent at 0) is
		// forwarded and delivered by 4ms, before the relay dies
		// at 10ms; a 5ms leg would still be in flight at the cut
		// and correctly drop.
		net.SetLink(pair[0], pair[1], Link{Latency: 2 * time.Millisecond})
	}
	delivered := 0
	net.nodes["b"].OnRecv = func(n *Network, from string, p []byte) { delivered++ }
	net.After(0, func() { net.Send("a", "r", []byte("via-relay")) })
	net.After(10*time.Millisecond, func() { net.DownNode("r") })
	net.After(20*time.Millisecond, func() { net.Send("a", "r", []byte("via-relay-2")) })
	net.After(30*time.Millisecond, func() { net.Send("a", "b", []byte("direct")) })
	net.Run()
	if delivered != 2 {
		t.Fatalf("delivered = %d, want 2 (one via relay before the cut, one direct after); transcript:\n%s", delivered, net.Bytes())
	}
	if !strings.Contains(string(net.Bytes()), "node-down r") {
		t.Fatalf("no node-down recorded:\n%s", net.Bytes())
	}
}

// TestRosterChange replays a roster change / revocation: after the
// peer is removed, its packets are refused at admission.
func TestRosterChange(t *testing.T) {
	net := NewNetwork(9)
	net.AddNode(&Node{ID: "a", Peers: map[string]bool{"b": true}})
	net.AddNode(&Node{ID: "b", Peers: map[string]bool{"a": true}})
	net.SetLink("a", "b", Link{Latency: 5 * time.Millisecond})
	admitted := 0
	net.nodes["b"].OnRecv = func(n *Network, from string, p []byte) { admitted++ }
	net.After(0, func() { net.Send("a", "b", []byte("before")) })
	net.After(10*time.Millisecond, func() { net.RemovePeer("b", "a") })
	net.After(20*time.Millisecond, func() { net.Send("a", "b", []byte("after")) })
	net.Run()
	if admitted != 1 {
		t.Fatalf("admitted = %d, want 1 (only the pre-revocation packet); transcript:\n%s", admitted, net.Bytes())
	}
	if !strings.Contains(string(net.Bytes()), "not-admitted (roster)") {
		t.Fatalf("no admission refusal recorded:\n%s", net.Bytes())
	}
}

// TestClockJump replays a clock jump: a timer due at +30s fires at
// its own due time (not at the jump target), and virtual time ends
// at the jump target. The jump itself is deterministic.
func TestClockJump(t *testing.T) {
	net := NewNetwork(11)
	net.AddNode(&Node{ID: "a", Peers: map[string]bool{}})
	firedAt := time.Duration(-1)
	net.After(30*time.Second, func() {
		firedAt = net.Now()
		net.Logf("session-expired timer fired")
	})
	net.Advance(time.Hour)
	if firedAt != 30*time.Second {
		t.Fatalf("timer fired at %s, want 30s (transcript:\n%s)", firedAt, net.Bytes())
	}
	if net.Now() != time.Hour {
		t.Fatalf("now = %s, want 1h", net.Now())
	}
	if !strings.Contains(string(net.Bytes()), "t=+030000ms session-expired timer fired") {
		t.Fatalf("timer line missing or mis-stamped:\n%s", net.Bytes())
	}
}

// TestThroughputTwoPaths replays the R61 throughput leg: two
// parallel links finish the same bytes in about half the virtual
// time of one link.
func TestThroughputTwoPaths(t *testing.T) {
	one := Throughput(2, 100*1024, 1024, 10*time.Millisecond, false)
	two := Throughput(2, 100*1024, 1024, 10*time.Millisecond, true)
	if two.Elapsed*2 > one.Elapsed+10*time.Millisecond {
		t.Fatalf("two-path elapsed = %s, want ~= half of one-path %s", two.Elapsed, one.Elapsed)
	}
	if two.BytesPerSec < one.BytesPerSec*1.8 {
		t.Fatalf("two-path %.0f B/s, want >= 1.8x one-path %.0f B/s", two.BytesPerSec, one.BytesPerSec)
	}
}
