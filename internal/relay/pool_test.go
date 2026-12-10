package relay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/transport"
)

// relayNet is a three-node fake network: requester, two relays (relay1
// down, relay2 up), and a target with an echo endpoint. All nodes share
// one root and full rosters.
type relayNet struct {
	hub       *fakeHub
	root      identity.RootKey
	requester *fakeTransport
	relay2    *fakeTransport
	target    *fakeTransport
	devs      map[string]core.Device
	cancel    context.CancelFunc
}

func setupRelayNet(t *testing.T) *relayNet {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	hub := newFakeHub()
	root := newRootKey(t)

	mk := func(addr string) (*fakeTransport, core.Device) {
		tr := newFakeTransport(t, hub)
		d := core.Device{
			PeerID:   tr.self,
			Name:     core.NodeID("node-" + addr[len(addr)-2:]),
			Addrs:    []netip.AddrPort{mustAddr(addr)},
			Caps:     map[string]string{"relay": "1"},
			Version:  Version,
			LastSeen: time.Now(),
			Online:   true,
		}
		return tr, d
	}
	requesterTr, requesterDev := mk("127.0.0.1:14450")
	relay1Tr, relay1Dev := mk("127.0.0.1:14451") // never listens: "down"
	relay2Tr, relay2Dev := mk("127.0.0.1:14452")
	targetTr, targetDev := mk("127.0.0.1:14453")
	targetDev.Caps = map[string]string{} // target is not a relay

	all := []core.Device{requesterDev, relay1Dev, relay2Dev, targetDev}
	// rosterStore keeps only the public key in the store; signing uses the full root.
	relay2Store := rosterStore(t, relay2Tr.self, relay2Tr.priv, root, all...)
	targetStore := rosterStore(t, targetTr.self, targetTr.priv, root, all...)
	_ = relay1Tr // relay1 has no listener and no server: it is down.

	if err := relay2Tr.Listen(mustAddr("127.0.0.1:14452")); err != nil {
		t.Fatal(err)
	}
	if err := targetTr.Listen(mustAddr("127.0.0.1:14453")); err != nil {
		t.Fatal(err)
	}
	relay2Srv := &Server{Transport: relay2Tr, Store: relay2Store, Self: relay2Tr.self}
	targetSrv := &Server{Transport: targetTr, Store: targetStore, Self: targetTr.self, Endpoint: echoEndpoint{}}
	go func() { _ = relay2Srv.Serve(ctx) }()
	go func() { _ = targetSrv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = relay2Tr.Close()
		_ = targetTr.Close()
	})
	return &relayNet{
		hub: hub, root: root,
		requester: requesterTr, relay2: relay2Tr, target: targetTr,
		devs: map[string]core.Device{
			"requester": requesterDev, "relay1": relay1Dev,
			"relay2": relay2Dev, "target": targetDev,
		},
		cancel: cancel,
	}
}

func (n *relayNet) pool(t *testing.T) *PoolImpl {
	t.Helper()
	// rosterStore keeps only the public key in the store; signing uses the full root.
	store := rosterStore(t, n.requester.self, n.requester.priv, n.root,
		n.devs["requester"], n.devs["relay1"], n.devs["relay2"], n.devs["target"])
	return NewPool(n.requester, store, n.requester.self)
}

func TestCandidatesFromRoster(t *testing.T) {
	n := setupRelayNet(t)
	pool := n.pool(t)
	cands := pool.Candidates(n.devs["target"].PeerID)
	if len(cands) != 2 {
		t.Fatalf("candidates = %d, want 2 (relay1 + relay2)", len(cands))
	}
	for _, c := range cands {
		if c.Peer != n.devs["relay1"].PeerID && c.Peer != n.devs["relay2"].PeerID {
			t.Fatalf("unexpected candidate %x", c.Peer)
		}
	}
	// The target itself and the requester are never candidates.
	for _, c := range cands {
		if c.Peer == n.devs["target"].PeerID || c.Peer == n.requester.self {
			t.Fatalf("self/target listed as candidate: %x", c.Peer)
		}
	}
}

func TestProbeMeasuresRTT(t *testing.T) {
	n := setupRelayNet(t)
	pool := n.pool(t)
	cands := pool.Candidates(n.devs["target"].PeerID)
	var up RelayCandidate
	for _, c := range cands {
		if c.Peer == n.devs["relay2"].PeerID {
			up = c
		}
	}
	rtt, err := pool.Probe(up)
	if err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if rtt <= 0 || rtt > probeTimeout {
		t.Fatalf("probe RTT out of range: %v", rtt)
	}
	if _, err := pool.Probe(RelayCandidate{Peer: n.devs["relay1"].PeerID}); err == nil {
		t.Fatal("expected probe of address-less candidate to fail")
	}
}

// TestStartProbingFillsCache (I5-E, route B): the background
// prober sweeps the pool on start, so ListRelays shows a real RTT
// for the up relay and "never probed" for the down one — without
// any dial ever made by a caller. Before the prober, nothing in
// production called Probe, so the cache stayed empty forever and
// the network page showed "未探测" for every relay.
func TestStartProbingFillsCache(t *testing.T) {
	n := setupRelayNet(t)
	pool := n.pool(t)
	// Baseline: no probe has run yet — both candidates unprobed.
	for _, c := range pool.Candidates(n.devs["target"].PeerID) {
		if c.RTT != 0 {
			t.Fatalf("candidate %x has RTT %v before any probe", c.Peer, c.RTT)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pool.StartProbing(ctx)
	// The first sweep runs at once; the fake dial is instant, so
	// the cache fills within a second. Poll: the sweep is async.
	deadline := time.Now().Add(5 * time.Second)
	for {
		cands := pool.Candidates(n.devs["target"].PeerID)
		var up, down RelayCandidate
		for _, c := range cands {
			if c.Peer == n.devs["relay2"].PeerID {
				up = c
			}
			if c.Peer == n.devs["relay1"].PeerID {
				down = c
			}
		}
		if up.RTT > 0 && !up.LastProbe.IsZero() {
			if down.RTT != 0 {
				t.Fatalf("down relay1 shows RTT %v, want 0 (never probed)", down.RTT)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("prober did not fill the cache within 5s: up=%+v down=%+v", up, down)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDialViaFailoverToSecondRelay(t *testing.T) {
	n := setupRelayNet(t)
	pool := n.pool(t)
	target := n.devs["target"].PeerID

	// Direct DialVia to the down relay fails.
	if _, err := pool.DialVia(n.devs["relay1"].PeerID, target); err == nil {
		t.Fatal("expected DialVia to down relay1 to fail")
	}

	// Failover tries relay1, then relay2, and returns a working conn.
	conn, won, err := pool.DialViaAny(context.Background(), target)
	if err != nil {
		t.Fatalf("DialViaAny failed: %v", err)
	}
	defer conn.Close()
	if won.Peer != n.devs["relay2"].PeerID {
		t.Fatalf("failover picked %x, want relay2 %x", won.Peer, n.devs["relay2"].PeerID)
	}
	if paths := conn.Paths(); len(paths) != 1 || paths[0].Via != core.PathRelay || paths[0].Relay != n.devs["relay2"].PeerID {
		t.Fatalf("relayed conn paths wrong: %+v", paths)
	}

	// Bytes round-trip through relay2 to the target echo endpoint.
	stream, err := conn.OpenStream(transport.StreamControl)
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer stream.Close()
	if _, err := stream.Write([]byte("hello-relay")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 64)
	nr, err := stream.Read(buf)
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf[:nr]) != "hello-relay" {
		t.Fatalf("echo = %q, want %q", buf[:nr], "hello-relay")
	}

	// A relayed conn carries exactly one logical stream in I1.
	if _, err := conn.OpenStream(transport.StreamControl); err != ErrRelaySingleStream {
		t.Fatalf("second OpenStream err = %v, want ErrRelaySingleStream", err)
	}
	if _, err := conn.AcceptStream(context.Background()); err != ErrRelayNoAccept {
		t.Fatalf("AcceptStream err = %v, want ErrRelayNoAccept", err)
	}
}

func TestDialViaUnknownRelayRefused(t *testing.T) {
	n := setupRelayNet(t)
	pool := n.pool(t)
	unknown, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.DialVia(unknown, n.devs["target"].PeerID); err == nil {
		t.Fatal("expected DialVia via unknown relay to fail")
	} else if !strings.Contains(err.Error(), "not in the roster") {
		t.Fatalf("error should mention roster, got: %v", err)
	}
	if _, _, err := pool.DialViaAny(context.Background(), unknown); err == nil {
		t.Fatal("expected DialViaAny to unknown target to fail")
	}
}

// TestFrameStreamSkipsEmptyFrames (m6): empty-payload RelayFrames carry
// no bytes and must be skipped internally — a Read must return the next
// non-empty payload, never (0, nil), so callers cannot spin on empty
// reads.
func TestFrameStreamSkipsEmptyFrames(t *testing.T) {
	target, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		defer client.Close()
		_ = WriteFrame(client, &nexusv1.RelayFrame{TargetPeerId: append([]byte(nil), target[:]...), Payload: nil})
		_ = WriteFrame(client, &nexusv1.RelayFrame{TargetPeerId: append([]byte(nil), target[:]...), Payload: []byte{}})
		_ = WriteFrame(client, &nexusv1.RelayFrame{TargetPeerId: append([]byte(nil), target[:]...), Payload: []byte("hi")})
	}()
	fs := newFrameStream(server, target)
	buf := make([]byte, 64)
	done := make(chan struct{})
	var n int
	var readErr error
	go func() {
		defer close(done)
		n, readErr = fs.Read(buf)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("frameStream.Read did not return within 2s (spinning on empty frames?)")
	}
	if readErr != nil {
		t.Fatalf("Read: %v", readErr)
	}
	if n == 0 {
		t.Fatal("Read returned (0, nil): empty frames are not being skipped")
	}
	if string(buf[:n]) != "hi" {
		t.Fatalf("Read = %q, want %q", buf[:n], "hi")
	}
}

// TestRelayConnOpenStreamConcurrent (N9): the single-stream flag is an
// atomic CAS, so concurrent OpenStream calls hand out the stream
// exactly once — the second caller never sees the stream, even under
// -race. (The flag was already atomic in the baseline; this test is
// the regression proof that a bare bool never comes back.)
func TestRelayConnOpenStreamConcurrent(t *testing.T) {
	n := setupRelayNet(t)
	pool := n.pool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pool.DialViaAddr(ctx, mustAddr("127.0.0.1:14452"), n.devs["target"].PeerID)
	if err != nil {
		t.Fatalf("dial via relay: %v", err)
	}
	defer conn.Close()
	const callers = 16
	var wg sync.WaitGroup
	var okCount, errCount atomic.Int32
	var mu sync.Mutex
	var unexpected []error
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := conn.OpenStream(transport.StreamControl)
			if err != nil {
				if !errors.Is(err, ErrRelaySingleStream) {
					mu.Lock()
					unexpected = append(unexpected, err)
					mu.Unlock()
				}
				errCount.Add(1)
				return
			}
			okCount.Add(1)
			_ = s.Close()
		}()
	}
	wg.Wait()
	if len(unexpected) > 0 {
		t.Fatalf("unexpected OpenStream errors: %v", unexpected)
	}
	if okCount.Load() != 1 {
		t.Fatalf("OpenStream succeeded %d times, want exactly 1", okCount.Load())
	}
	if errCount.Load() != callers-1 {
		t.Fatalf("OpenStream failed %d times, want %d", errCount.Load(), callers-1)
	}
}
