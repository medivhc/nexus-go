package transport

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/quic-go/quic-go"
)

// stubConn implements Conn for Aggregate selection tests. It cannot return
// a real Stream (that needs a live QUIC connection), so successful opens
// return (nil, nil): these tests verify selection and failover order, not
// stream I/O — stream I/O is covered by the quic tests.
type stubConn struct {
	paths   []core.Path
	openErr error
	opened  []StreamKind
}

func (s *stubConn) OpenStream(kind StreamKind) (Stream, error) {
	s.opened = append(s.opened, kind)
	if s.openErr != nil {
		return nil, s.openErr
	}
	return nil, nil
}

func (s *stubConn) AcceptStream(_ context.Context) (Stream, error) {
	return nil, errors.New("stub: AcceptStream unused")
}

func (s *stubConn) RemotePeerID() core.PeerID { return core.PeerID{} }

func (s *stubConn) SendDatagram([]byte) error { return nil }

func (s *stubConn) ReceiveDatagram(_ context.Context) ([]byte, error) {
	return nil, errors.New("stub: ReceiveDatagram unused")
}

func (s *stubConn) Paths() []core.Path { return s.paths }

func (s *stubConn) ConnectionState() quic.ConnectionState { return quic.ConnectionState{} }

func (s *stubConn) Close() error { return nil }

func stubPath(id string, via core.PathVia, rtt time.Duration, loss float64, metered bool) core.Path {
	p := core.Path{ID: id, Via: via, RTT: rtt, Loss: loss, Metered: metered}
	p.Score = ScorePath(p)
	return p
}

func TestScorePath(t *testing.T) {
	cases := []struct {
		name string
		path core.Path
		want float64
	}{
		{"fast direct", core.Path{Via: core.PathDirect, RTT: 20 * time.Millisecond}, 90},
		{"slow direct capped", core.Path{Via: core.PathDirect, RTT: 300 * time.Millisecond}, 50},
		{"unmeasured", core.Path{Via: core.PathDirect}, 85},
		{"loss 10%", core.Path{Via: core.PathDirect, RTT: 20 * time.Millisecond, Loss: 0.1}, 70},
		{"loss 50% clamps", core.Path{Via: core.PathDirect, RTT: 20 * time.Millisecond, Loss: 0.5}, 0},
		{"metered", core.Path{Via: core.PathDirect, RTT: 20 * time.Millisecond, Metered: true}, 65},
		{"relay penalty", core.Path{Via: core.PathRelay, RTT: 20 * time.Millisecond}, 80},
		{"transit penalty", core.Path{Via: core.PathTransit, RTT: 20 * time.Millisecond}, 75},
		{"metered relay", core.Path{Via: core.PathRelay, RTT: 20 * time.Millisecond, Metered: true}, 55},
	}
	for _, tc := range cases {
		if got := ScorePath(tc.path); got != tc.want {
			t.Errorf("%s: ScorePath = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestAggregatePrimaryAndFailover(t *testing.T) {
	agg := NewAggregate()
	fast := &stubConn{paths: []core.Path{stubPath("fast", core.PathDirect, 20*time.Millisecond, 0, false)}}
	slow := &stubConn{paths: []core.Path{stubPath("slow", core.PathDirect, 120*time.Millisecond, 0, false)}}
	metered := &stubConn{paths: []core.Path{stubPath("metered", core.PathDirect, 10*time.Millisecond, 0, true)}}
	if _, err := agg.Add(slow, AddOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := agg.Add(metered, AddOptions{Metered: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := agg.Add(fast, AddOptions{}); err != nil {
		t.Fatal(err)
	}
	if agg.Len() != 3 {
		t.Fatalf("Len = %d, want 3", agg.Len())
	}
	// Primary is the fast unmetered path (score 90), not the metered
	// 10ms path (score 65) nor the slow one (score 40).
	conn, path, ok := agg.Primary()
	if !ok || conn != Conn(fast) || path.ID != "fast" {
		t.Fatalf("Primary = %v (ok=%v), want fast", path, ok)
	}
	// OpenStream goes to primary.
	if _, err := agg.OpenStream(StreamControl); err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	if len(fast.opened) != 1 || fast.opened[0] != StreamControl {
		t.Fatalf("fast opened = %v, want one control open", fast.opened)
	}
	// Primary fails -> failover to the next-best (metered), not slow.
	fast.openErr = errors.New("boom")
	slow.opened, metered.opened = nil, nil
	if _, err := agg.OpenStream(StreamTerminal); err != nil {
		t.Fatalf("OpenStream with failing primary: %v", err)
	}
	if len(metered.opened) != 1 {
		t.Fatalf("failover did not reach metered (opened=%v slow=%v)", metered.opened, slow.opened)
	}
	// All fail -> error.
	metered.openErr = errors.New("boom")
	slow.openErr = errors.New("boom")
	if _, err := agg.OpenStream(StreamControl); err == nil {
		t.Fatal("OpenStream succeeded with all members failing")
	}
}

func TestAggregateRedundantAndBulk(t *testing.T) {
	agg := NewAggregate()
	a := &stubConn{paths: []core.Path{stubPath("a", core.PathDirect, 20*time.Millisecond, 0, false)}} // 90
	b := &stubConn{paths: []core.Path{stubPath("b", core.PathDirect, 40*time.Millisecond, 0, false)}} // 80
	c := &stubConn{paths: []core.Path{stubPath("c", core.PathRelay, 20*time.Millisecond, 0, false)}}  // 80
	for _, s := range []*stubConn{a, b, c} {
		if _, err := agg.Add(s, AddOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	streams, err := agg.OpenStreamRedundant(StreamTerminal)
	if err != nil {
		t.Fatalf("OpenStreamRedundant: %v", err)
	}
	if len(streams) != 3 {
		t.Fatalf("redundant streams = %d, want 3", len(streams))
	}
	for _, s := range []*stubConn{a, b, c} {
		if len(s.opened) != 1 || s.opened[0] != StreamTerminal {
			t.Fatalf("member opened = %v, want one terminal open", s.opened)
		}
	}
	// Bulk split: scores 90/80/80 (sum 250) over 1000 bytes.
	shares := agg.BulkShares(1000)
	if len(shares) != 3 {
		t.Fatalf("shares = %d, want 3", len(shares))
	}
	var total int64
	for _, sh := range shares {
		total += sh.Bytes
	}
	if total != 1000 {
		t.Fatalf("shares sum = %d, want 1000", total)
	}
	if shares[0].PathID != "a" || shares[0].Bytes < shares[1].Bytes {
		t.Fatalf("best member should get the largest share: %+v", shares)
	}
	// Zero-score members get nothing.
	agg2 := NewAggregate()
	good := &stubConn{paths: []core.Path{stubPath("good", core.PathDirect, 20*time.Millisecond, 0, false)}}
	dead := &stubConn{paths: []core.Path{stubPath("dead", core.PathDirect, 20*time.Millisecond, 0.6, false)}} // score 0
	if _, err := agg2.Add(good, AddOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := agg2.Add(dead, AddOptions{}); err != nil {
		t.Fatal(err)
	}
	shares = agg2.BulkShares(100)
	if len(shares) != 2 || shares[0].Bytes != 100 || shares[1].Bytes != 0 {
		t.Fatalf("zero-score split wrong: %+v", shares)
	}
}

func TestAggregateAddRemoveErrors(t *testing.T) {
	agg := NewAggregate()
	if _, err := agg.Add(nil, AddOptions{}); err == nil {
		t.Fatal("Add(nil) succeeded")
	}
	empty := &stubConn{paths: nil}
	if _, err := agg.Add(empty, AddOptions{}); err == nil {
		t.Fatal("Add(conn with no paths) succeeded")
	}
	a := &stubConn{paths: []core.Path{stubPath("a", core.PathDirect, 20*time.Millisecond, 0, false)}}
	id, err := agg.Add(a, AddOptions{})
	if err != nil || id != "a" {
		t.Fatalf("Add = %q, %v", id, err)
	}
	dup := &stubConn{paths: []core.Path{stubPath("a", core.PathDirect, 30*time.Millisecond, 0, false)}}
	if _, err := agg.Add(dup, AddOptions{}); err == nil {
		t.Fatal("duplicate path ID accepted")
	}
	if !agg.Remove("a") || agg.Remove("a") {
		t.Fatal("Remove should succeed once, then report absent")
	}
	if agg.Len() != 0 {
		t.Fatalf("Len = %d after remove, want 0", agg.Len())
	}
	if _, _, ok := agg.Primary(); ok {
		t.Fatal("Primary on empty aggregate")
	}
	if _, err := agg.OpenStream(StreamControl); err == nil {
		t.Fatal("OpenStream on empty aggregate succeeded")
	}
	if len(agg.Paths()) != 0 {
		t.Fatal("Paths on empty aggregate non-empty")
	}
	if len(agg.BulkShares(100)) != 0 {
		t.Fatal("BulkShares on empty aggregate non-empty")
	}
}

func TestAggregateWithRealConns(t *testing.T) {
	// Two genuine client-side QUIC conns to the same peer (two mem
	// pairs, two server transports sharing one server identity)
	// aggregate into two paths.
	srvCreds := newTestCredentials(t)
	cliCreds := newTestCredentials(t)
	accepted := make(chan Conn, 2)
	var conns []Conn
	for i, port := range []int{4242, 4243} {
		srvPC, cliPC := newMemPair(
			"10.0.0.1:"+strconv.Itoa(port),
			"10.0.0.2:"+strconv.Itoa(5000+i),
		)
		server, err := New(Options{Credentials: srvCreds, PacketConn: srvPC})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		client, err := New(Options{Credentials: cliCreds, PacketConn: cliPC})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		addr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), uint16(port))
		if err := server.Listen(addr); err != nil {
			t.Fatalf("server listen: %v", err)
		}
		go func(srv *quicTransport) {
			ctx, cancel := testCtx(t, 10*time.Second)
			defer cancel()
			c, err := srv.Accept(ctx)
			if err == nil {
				accepted <- c
			}
		}(server)
		ctx, cancel := testCtx(t, 10*time.Second)
		defer cancel()
		c, err := client.Dial(ctx, srvCreds.peer, []netip.AddrPort{addr})
		if err != nil {
			t.Fatalf("dial %d: %v", port, err)
		}
		defer c.Close()
		conns = append(conns, c)
	}
	// Keep the server-side conns open until the test ends (closing them
	// would tear down the client conns too).
	for range 2 {
		select {
		case c := <-accepted:
			defer c.Close()
		case <-time.After(10 * time.Second):
			t.Fatal("server accept timed out")
		}
	}
	agg := NewAggregate()
	for _, c := range conns {
		if _, err := agg.Add(c, AddOptions{}); err != nil {
			t.Fatalf("aggregate add: %v", err)
		}
	}
	paths := agg.Paths()
	if len(paths) != 2 {
		t.Fatalf("aggregate paths = %d, want 2", len(paths))
	}
	for _, p := range paths {
		if p.Via != core.PathDirect || p.Score <= 0 {
			t.Fatalf("bad aggregated path: %+v", p)
		}
	}
	if _, _, ok := agg.Primary(); !ok {
		t.Fatal("no primary with 2 members")
	}
}

// TestAggregateSurvivesPrimaryDisconnect is the fault-injection
// evidence for "single path disconnect" (I4-TASK §4, m6 track): the
// primary member is removed mid-session and the Aggregate keeps
// serving streams on the remaining path — the session (the Aggregate)
// does not drop with the path.
func TestAggregateSurvivesPrimaryDisconnect(t *testing.T) {
	agg := NewAggregate()
	fast := &stubConn{paths: []core.Path{stubPath("fast", core.PathDirect, 20*time.Millisecond, 0, false)}}
	slow := &stubConn{paths: []core.Path{stubPath("slow", core.PathDirect, 120*time.Millisecond, 0, false)}}
	if _, err := agg.Add(fast, AddOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := agg.Add(slow, AddOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := agg.OpenStream(StreamControl); err != nil {
		t.Fatalf("open before disconnect: %v", err)
	}
	if len(fast.opened) != 1 {
		t.Fatalf("primary did not serve before disconnect (opened=%v)", fast.opened)
	}
	// The path dies: remove the primary member (the caller closes the
	// underlying Conn; removal itself does not close it).
	if !agg.Remove("fast") {
		t.Fatal("Remove(fast) reported absent")
	}
	_ = fast.Close()
	// The session survives: the next stream goes to the remaining path.
	if _, err := agg.OpenStream(StreamTerminal); err != nil {
		t.Fatalf("open after primary disconnect: %v", err)
	}
	if len(slow.opened) != 1 || slow.opened[0] != StreamTerminal {
		t.Fatalf("slow opened = %v, want one terminal open after failover", slow.opened)
	}
	if len(fast.opened) != 1 {
		t.Fatalf("dead primary was used after removal (opened=%v)", fast.opened)
	}
}
