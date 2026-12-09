package control

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/routing"
)

// fakePathsTransport is a relay.Transport that answers every dial after
// a fixed delay. It never fails: a failed direct dial is covered by
// relay.ListPaths omitting the row, which the relay package tests own.
type fakePathsTransport struct {
	delay     time.Duration
	dialCalls int
}

func (f *fakePathsTransport) Dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (relay.Conn, error) {
	f.dialCalls++
	select {
	case <-time.After(f.delay):
		return fakeProbeConn{}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (f *fakePathsTransport) Listen(addr netip.AddrPort) error { return nil }

func (f *fakePathsTransport) Accept(ctx context.Context) (relay.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (f *fakePathsTransport) Close() error { return nil }

// testPathsFixture builds a RoutingService wired for P1/P2 over a
// manager store whose roster holds self (xc-pc-linux), one plain
// target (nu-sh-1217) and one relay-capable device (racknerd-1e8245e).
type testPathsFixture struct {
	client nexusv1connect.RoutingServiceClient
	tr     *fakePathsTransport
	pool   *relay.PoolImpl
	self   core.PeerID
	target core.PeerID
	relay  core.PeerID
}

func testPathsFixtureSetup(t *testing.T) *testPathsFixture {
	t.Helper()
	dir := t.TempDir()
	s, err := identity.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	root, err := s.InitAsManager()
	if err != nil {
		t.Fatal(err)
	}
	self, _ := s.Self()
	add := func(id core.PeerID, name string, addr string, caps core.CapabilitySet, online bool) {
		t.Helper()
		dev := core.Device{
			PeerID:   id,
			Name:     core.NodeID(name),
			Addrs:    []netip.AddrPort{netip.MustParseAddrPort(addr)},
			Caps:     caps,
			Version:  "0.1.0",
			LastSeen: time.Now(),
			Online:   online,
		}
		sig, err := identity.SignDevice(root, dev)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.AddDevice(dev, sig); err != nil {
			t.Fatal(err)
		}
	}
	add(self, "xc-pc-linux", "10.144.144.4:4433", core.CapabilitySet{"relay": "1"}, true)
	target, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	add(target, "nu-sh-1217", "10.144.144.66:4433", core.CapabilitySet{"relay": "0"}, true)
	relayPeer, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	add(relayPeer, "racknerd-1e8245e", "10.144.144.1:4433", core.CapabilitySet{"relay": "1"}, true)

	e := routing.NewEngine(dir, s, self, nil)
	tr := &fakePathsTransport{delay: 5 * time.Millisecond}
	pool := relay.NewPool(tr, s, self)
	svc := NewRoutingService(e).WithPaths(tr, pool, s)
	mux := http.NewServeMux()
	routePath, routeHandler := nexusv1connect.NewRoutingServiceHandler(svc)
	mux.Handle(routePath, routeHandler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &testPathsFixture{
		client: nexusv1connect.NewRoutingServiceClient(srv.Client(), srv.URL),
		tr:     tr,
		pool:   pool,
		self:   self,
		target: target,
		relay:  relayPeer,
	}
}

// TestListPathsSinglePeer: one target gets a measured direct row and
// one unprobed relay row from the probe cache; the response declares
// local-view-only.
func TestListPathsSinglePeer(t *testing.T) {
	f := testPathsFixtureSetup(t)
	ctx := context.Background()
	resp, err := f.client.ListPaths(ctx, connect.NewRequest(&nexusv1.ListPathsRequest{PeerId: f.target[:]}))
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Msg.GetLocalViewOnly() {
		t.Fatal("local_view_only = false, want true")
	}
	paths := resp.Msg.GetPaths()
	if len(paths) != 2 {
		t.Fatalf("ListPaths = %d paths, want 2 (direct + relay)", len(paths))
	}
	var direct, relayRow *nexusv1.Path
	for _, p := range paths {
		switch p.GetVia() {
		case "direct":
			direct = p
		case "relay":
			relayRow = p
		}
	}
	if direct == nil || relayRow == nil {
		t.Fatalf("paths = %v, want one direct and one relay row", paths)
	}
	if direct.GetRttMs() < 1 {
		t.Fatalf("direct rtt_ms = %d, want >= 1 (measured dial)", direct.GetRttMs())
	}
	if len(direct.GetRelay()) != 0 {
		t.Fatalf("direct relay = %x, want empty", direct.GetRelay())
	}
	if string(relayRow.GetRelay()) != string(f.relay[:]) {
		t.Fatalf("relay row relay = %x, want %x", relayRow.GetRelay(), f.relay)
	}
	// Unprobed relay: RTT 0 means "never probed", never "0ms".
	if relayRow.GetRttMs() != 0 {
		t.Fatalf("relay rtt_ms = %d, want 0 (unprobed)", relayRow.GetRttMs())
	}
	if f.tr.dialCalls != 1 {
		t.Fatalf("dial calls = %d, want 1 (direct row only, no relay re-probe)", f.tr.dialCalls)
	}
}

// TestListPathsAllPeers: an empty peer_id lists every roster device
// except self (target: direct + relay; relay device itself: direct
// only, since the pool excludes the peer from its own candidates).
func TestListPathsAllPeers(t *testing.T) {
	f := testPathsFixtureSetup(t)
	ctx := context.Background()
	resp, err := f.client.ListPaths(ctx, connect.NewRequest(&nexusv1.ListPathsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Msg.GetPaths()) != 3 {
		t.Fatalf("ListPaths(all) = %d paths, want 3", len(resp.Msg.GetPaths()))
	}
	for _, p := range resp.Msg.GetPaths() {
		if string(p.GetRelay()) == string(f.self[:]) {
			t.Fatalf("path %v routes via self, want self excluded", p)
		}
	}
}

// TestListPathsUnknownPeer: a peer outside the roster is
// InvalidArgument, not an empty list.
func TestListPathsUnknownPeer(t *testing.T) {
	f := testPathsFixtureSetup(t)
	ctx := context.Background()
	unknown, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.client.ListPaths(ctx, connect.NewRequest(&nexusv1.ListPathsRequest{PeerId: unknown[:]}))
	if err == nil || connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("ListPaths(unknown) = %v, want CodeInvalidArgument", err)
	}
	_, err = f.client.ListPaths(ctx, connect.NewRequest(&nexusv1.ListPathsRequest{PeerId: []byte{1, 2, 3}}))
	if err == nil || connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("ListPaths(short peer_id) = %v, want CodeInvalidArgument", err)
	}
}

// TestListRelays: the pool card lists the relay-capable device with
// its roster online bit and unprobed 0/0; after a probe the cached RTT
// and probe time appear.
func TestListRelays(t *testing.T) {
	f := testPathsFixtureSetup(t)
	ctx := context.Background()
	resp, err := f.client.ListRelays(ctx, connect.NewRequest(&nexusv1.ListRelaysRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	relays := resp.Msg.GetRelays()
	if len(relays) != 1 {
		t.Fatalf("ListRelays = %d relays, want 1", len(relays))
	}
	r := relays[0]
	if string(r.GetPeerId()) != string(f.relay[:]) {
		t.Fatalf("relay peer_id = %x, want %x", r.GetPeerId(), f.relay)
	}
	if len(r.GetAddrs()) != 1 || r.GetAddrs()[0] != "10.144.144.1:4433" {
		t.Fatalf("relay addrs = %v, want [10.144.144.1:4433]", r.GetAddrs())
	}
	if !r.GetOnline() {
		t.Fatal("relay online = false, want true (roster bit)")
	}
	if r.GetLastRttMs() != 0 || r.GetLastProbeUnix() != 0 {
		t.Fatalf("unprobed relay reports rtt %d / unix %d, want 0/0", r.GetLastRttMs(), r.GetLastProbeUnix())
	}

	// Seed the probe cache through the pool, then re-read.
	cands := f.pool.Candidates(f.target)
	if len(cands) != 1 {
		t.Fatalf("Candidates = %d, want 1", len(cands))
	}
	before := time.Now().Unix()
	if _, err := f.pool.Probe(cands[0]); err != nil {
		t.Fatalf("Probe: %v", err)
	}
	resp, err = f.client.ListRelays(ctx, connect.NewRequest(&nexusv1.ListRelaysRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	r = resp.Msg.GetRelays()[0]
	if r.GetLastRttMs() < 1 {
		t.Fatalf("probed relay last_rtt_ms = %d, want >= 1", r.GetLastRttMs())
	}
	if r.GetLastProbeUnix() < before {
		t.Fatalf("probed relay last_probe_unix = %d, want >= %d", r.GetLastProbeUnix(), before)
	}
}

// TestListPathsUnwired: without WithPaths both methods honestly
// answer Unimplemented instead of touching a nil transport/pool.
func TestListPathsUnwired(t *testing.T) {
	e := testEngine(t)
	mux := http.NewServeMux()
	routePath, routeHandler := nexusv1connect.NewRoutingServiceHandler(NewRoutingService(e))
	mux.Handle(routePath, routeHandler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	client := nexusv1connect.NewRoutingServiceClient(srv.Client(), srv.URL)
	ctx := context.Background()
	_, err := client.ListPaths(ctx, connect.NewRequest(&nexusv1.ListPathsRequest{}))
	if err == nil || connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("ListPaths unwired = %v, want CodeUnimplemented", err)
	}
	_, err = client.ListRelays(ctx, connect.NewRequest(&nexusv1.ListRelaysRequest{}))
	if err == nil || connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("ListRelays unwired = %v, want CodeUnimplemented", err)
	}
}
