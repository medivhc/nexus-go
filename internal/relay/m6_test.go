package relay

// I4 m6-multipath tests: R126 connection config, R130 NAT/rendezvous,
// R131 LAN gating, R132 transit, R133 reachability, P1/P2 probe cache
// and path listing, HTTP-over-relay (legacy 18).

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/transport"
)

// --- R126 ---

func TestConnectionConfigSignVerify(t *testing.T) {
	root := newRootKey(t)
	cfg := ConnectionConfig{Version: 3, TransitAllowed: true, MaxHops: 2}
	sig, err := SignConnectionConfig(root, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyConnectionConfig(root.Public, cfg, sig); err != nil {
		t.Fatalf("verify own signature: %v", err)
	}
	// Tamper: one field changed must fail verification.
	tampered := cfg
	tampered.MaxHops = 1
	if err := VerifyConnectionConfig(root.Public, tampered, sig); err == nil {
		t.Fatal("tampered config verified, want failure")
	}
	// Another root must fail.
	other := newRootKey(t)
	if err := VerifyConnectionConfig(other.Public, cfg, sig); err == nil {
		t.Fatal("config verified under a different root, want failure")
	}
	// Non-managing device cannot sign.
	if _, err := SignConnectionConfig(identity.RootKey{Public: root.Public}, cfg); err == nil {
		t.Fatal("sign without private key succeeded, want ErrNotManagingDevice")
	}
}

func TestPoolApplyConnectionConfig(t *testing.T) {
	n := setupRelayNet(t)
	pool := n.pool(t)
	root := n.root
	// Version 1, allowlist = relay2 only: relay1 must drop out.
	cfg := ConnectionConfig{Version: 1, Relays: []core.PeerID{n.devs["relay2"].PeerID}, TransitAllowed: true}
	sig, err := SignConnectionConfig(root, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.ApplyConnectionConfig(SignedConnectionConfig{Config: cfg, Signature: sig}); err != nil {
		t.Fatalf("apply v1: %v", err)
	}
	cands := pool.Candidates(n.devs["target"].PeerID)
	if len(cands) != 1 || cands[0].Peer != n.devs["relay2"].PeerID {
		t.Fatalf("candidates after allowlist = %v, want relay2 only", cands)
	}
	// Stale version refused: the old policy stays.
	stale := ConnectionConfig{Version: 1, TransitAllowed: false}
	staleSig, err := SignConnectionConfig(root, stale)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.ApplyConnectionConfig(SignedConnectionConfig{Config: stale, Signature: staleSig}); err == nil {
		t.Fatal("stale version applied, want refusal")
	}
	if got := pool.ConnectionConfig().TransitAllowed; !got {
		t.Fatal("stale config overwrote the live policy")
	}
	// Bad signature refused.
	bad := SignedConnectionConfig{Config: ConnectionConfig{Version: 2, TransitAllowed: true}, Signature: make([]byte, ed25519.SignatureSize)}
	if err := pool.ApplyConnectionConfig(bad); err == nil {
		t.Fatal("bad signature applied, want refusal")
	}
	// TransitAllowed=false (newer version) refuses DialTransit.
	cfg2 := ConnectionConfig{Version: 2, TransitAllowed: false}
	sig2, err := SignConnectionConfig(root, cfg2)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.ApplyConnectionConfig(SignedConnectionConfig{Config: cfg2, Signature: sig2}); err != nil {
		t.Fatalf("apply v2: %v", err)
	}
	if _, err := pool.DialTransit(context.Background(), []core.PeerID{n.devs["relay2"].PeerID}, n.devs["target"].PeerID); err == nil {
		t.Fatal("DialTransit succeeded with transit disabled, want refusal")
	}
}

// --- R133 ---

func TestReachabilityStoreClockJump(t *testing.T) {
	now := time.Now()
	store := NewReachabilityStore()
	store.Now = func() time.Time { return now }
	adv := ReachabilityAdvert{
		Peer:  mustPeerID(t),
		Addrs: []netip.AddrPort{mustAddr("10.0.0.9:4433")},
		Via:   "direct",
		At:    now,
	}
	store.Record(adv)
	if _, ok := store.Get(adv.Peer); !ok {
		t.Fatal("advert missing immediately after record")
	}
	// Clock jumps past the TTL: the advert must expire, not linger.
	now = now.Add(ReachabilityTTL + time.Minute)
	if _, ok := store.Get(adv.Peer); ok {
		t.Fatal("advert survived a clock jump past TTL, want expiry")
	}
	// JSON round-trip (the op 0x06 wire form).
	raw, err := json.Marshal(adv)
	if err != nil {
		t.Fatal(err)
	}
	var back ReachabilityAdvert
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("unmarshal advert: %v", err)
	}
	if back.Peer != adv.Peer || len(back.Addrs) != 1 || back.Addrs[0] != adv.Addrs[0] || back.Via != adv.Via {
		t.Fatalf("advert round-trip mismatch: %+v vs %+v", back, adv)
	}
}

// --- R131 ---

func TestLANRegistryGating(t *testing.T) {
	var log testLogger
	reg := &LANRegistry{Logger: &log}
	peer := mustPeerID(t)
	reg.Learn(peer, []netip.AddrPort{mustAddr("192.168.1.50:4433"), mustAddr("203.0.113.7:4433")})
	// Same /24 requester sees the LAN candidate; the public address
	// was dropped at Learn time and is never offered.
	got := reg.CandidatesFor(mustAddr("192.168.1.99:4433").Addr())
	if len(got) != 1 || len(got[0].Addrs) != 1 || got[0].Addrs[0] != mustAddr("192.168.1.50:4433") {
		t.Fatalf("local requester candidates = %v, want the 192.168.1.50 row", got)
	}
	// Another subnet (let alone another network) gets nothing — and
	// the refusal is logged, so a leak is auditable.
	got = reg.CandidatesFor(mustAddr("10.9.9.9:4433").Addr())
	if len(got) != 0 {
		t.Fatalf("non-local requester got candidates %v, want none (LAN leak)", got)
	}
	if !strings.Contains(log.String(), "withheld") {
		t.Fatalf("no 'withheld' log line; log was:\n%s", log.String())
	}
	if !strings.Contains(log.String(), "shared") {
		t.Fatalf("no 'shared' log line; log was:\n%s", log.String())
	}
}

func TestIsLANAddr(t *testing.T) {
	cases := map[string]bool{
		"192.168.1.1": true,
		"10.0.0.5":    true,
		"172.16.0.9":  true,
		"169.254.1.2": true,
		"203.0.113.7": false,
		"8.8.8.8":     false,
		"127.0.0.1":   false, // loopback is not a LAN candidate
		"::1":         false,
		"fd00::1":     true,
		"2001:db8::1": false,
	}
	for s, want := range cases {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatal(err)
		}
		if got := IsLANAddr(addr); got != want {
			t.Errorf("IsLANAddr(%s) = %v, want %v", s, got, want)
		}
	}
}

func TestLANPacketRoundTrip(t *testing.T) {
	self := mustPeerID(t)
	probe := LANProbePacket(self)
	peer, _, isReply, err := ParseLANPacket(probe)
	if err != nil || isReply || peer != self {
		t.Fatalf("probe parse = (%x, reply=%v, err=%v), want self, not a reply", peer, isReply, err)
	}
	reply := LANReplyPacket(self, mustAddr("192.168.1.50:4433"))
	peer, addr, isReply, err := ParseLANPacket(reply)
	if err != nil || !isReply || peer != self || addr != mustAddr("192.168.1.50:4433") {
		t.Fatalf("reply parse = (%x, %v, reply=%v, err=%v)", peer, addr, isReply, err)
	}
	if _, _, _, err := ParseLANPacket([]byte("not a lan packet")); err == nil {
		t.Fatal("garbage packet parsed, want error")
	}
}

// --- R130 ---

func TestClassifyNAT(t *testing.T) {
	local := mustAddr("192.168.1.10:5000")
	cases := []struct {
		name       string
		obs1, obs2 netip.AddrPort
		want       NATType
	}{
		{"open", local, mustAddr("192.168.1.10:5000"), NATOpen},
		{"cone same port", mustAddr("203.0.113.1:6000"), mustAddr("203.0.113.1:6000"), NATCone},
		{"symmetric differs", mustAddr("203.0.113.1:6000"), mustAddr("203.0.113.1:6001"), NATSymmetric},
		{"single probe", mustAddr("203.0.113.1:6000"), netip.AddrPort{}, NATUnknown},
	}
	for _, tc := range cases {
		if got := ClassifyNAT(tc.obs1, local, tc.obs2); got != tc.want {
			t.Errorf("%s: ClassifyNAT = %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestRendezvousRegistryExpiry(t *testing.T) {
	reg := NewRendezvousRegistry()
	reg.TTL = 50 * time.Millisecond
	peer := mustPeerID(t)
	reg.Register(peer, []netip.AddrPort{mustAddr("203.0.113.1:6000")})
	if _, ok := reg.Lookup(peer); !ok {
		t.Fatal("registered candidates missing immediately")
	}
	time.Sleep(80 * time.Millisecond)
	if _, ok := reg.Lookup(peer); ok {
		t.Fatal("expired rendezvous entry still handed out")
	}
	if _, ok := reg.Lookup(mustPeerID(t)); ok {
		t.Fatal("unknown peer got candidates")
	}
}

// --- P1/P2 ---

func TestProbeCacheAndRelayStatus(t *testing.T) {
	n := setupRelayNet(t)
	pool := n.pool(t)
	cands := pool.Candidates(n.devs["target"].PeerID)
	var up RelayCandidate
	for _, c := range cands {
		if c.Peer == n.devs["relay2"].PeerID {
			up = c
		}
	}
	if _, ok := pool.ProbeCached(up); ok {
		t.Fatal("ProbeCached hit before any probe")
	}
	rtt, err := pool.Probe(up)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if rtt <= 0 {
		t.Fatalf("Probe RTT = %v, want > 0", rtt)
	}
	if cached, ok := pool.ProbeCached(up); !ok || cached != rtt {
		t.Fatalf("ProbeCached = (%v, %v), want (%v, true)", cached, ok, rtt)
	}
	// RelayStatus carries the cached result on the candidate.
	status := pool.RelayStatus(n.devs["target"].PeerID)
	found := false
	for _, c := range status {
		if c.Peer == up.Peer {
			found = true
			if c.RTT != rtt || c.LastProbe.IsZero() {
				t.Fatalf("RelayStatus row = RTT %v at %v, want %v and a timestamp", c.RTT, c.LastProbe, rtt)
			}
		}
	}
	if !found {
		t.Fatal("RelayStatus lost the probed candidate")
	}
	// Clock jump past the TTL: the cache must go stale.
	pool.now = func() time.Time { return time.Now().Add(probeCacheTTL + time.Minute) }
	if _, ok := pool.ProbeCached(up); ok {
		t.Fatal("ProbeCached hit after clock jump past TTL, want stale")
	}
}

func TestListPathsLocalView(t *testing.T) {
	n := setupRelayNet(t)
	pool := n.pool(t)
	store := rosterStore(t, n.requester.self, n.requester.priv, n.root,
		n.devs["requester"], n.devs["relay1"], n.devs["relay2"], n.devs["target"])
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	paths, err := ListPaths(ctx, n.requester, pool, store, n.devs["target"].PeerID)
	if err != nil {
		t.Fatalf("ListPaths: %v", err)
	}
	// Direct row: the fake transport dials the target fine.
	// Relay rows: relay1 (down, unprobed) + relay2 (up, unprobed).
	// Both are listed — unprobed means RTT 0, not absent.
	var direct, relay int
	for _, p := range paths {
		switch p.Via {
		case core.PathDirect:
			direct++
			if p.RTT <= 0 {
				t.Errorf("direct row RTT = %v, want measured", p.RTT)
			}
		case core.PathRelay:
			relay++
		}
	}
	if direct != 1 {
		t.Fatalf("direct rows = %d, want 1; paths = %v", direct, paths)
	}
	if relay != 2 {
		t.Fatalf("relay rows = %d, want 2 (relay1 unprobed + relay2 unprobed); paths = %v", relay, paths)
	}
	// Sorted best-first by score.
	for i := 1; i < len(paths); i++ {
		if paths[i].Score > paths[i-1].Score {
			t.Fatalf("paths not sorted by score: %v", paths)
		}
	}
	// Unknown peer errors; ListRelays is the same data as RelayStatus.
	if _, err := ListPaths(ctx, n.requester, pool, store, mustPeerID(t)); err == nil {
		t.Fatal("ListPaths for an unknown peer succeeded, want error")
	}
	if got := ListRelays(pool, n.devs["target"].PeerID); len(got) != 2 {
		t.Fatalf("ListRelays = %d rows, want 2", len(got))
	}
}

// --- R132 transit + HTTP-over-relay (legacy 18) ---

// transitNet is a four-node fake network: requester -> relay1 ->
// relay2 -> target. relay1 and relay2 both run Servers with the
// default (control) endpoint; the target echoes.
type transitNet struct {
	hub       *fakeHub
	root      identity.RootKey
	requester *fakeTransport
	relay1    *fakeTransport
	relay2    *fakeTransport
	target    *fakeTransport
	devs      map[string]core.Device
	cancel    context.CancelFunc
}

func setupTransitNet(t *testing.T) *transitNet {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	hub := newFakeHub()
	root := newRootKey(t)
	mk := func(addr, name string) (*fakeTransport, core.Device) {
		tr := newFakeTransport(t, hub)
		d := core.Device{
			PeerID:   tr.self,
			Name:     core.NodeID(name),
			Addrs:    []netip.AddrPort{mustAddr(addr)},
			Caps:     map[string]string{"relay": "1"},
			Version:  Version,
			LastSeen: time.Now(),
			Online:   true,
		}
		return tr, d
	}
	requesterTr, requesterDev := mk("127.0.0.1:14550", "requester")
	relay1Tr, relay1Dev := mk("127.0.0.1:14551", "relay1")
	relay2Tr, relay2Dev := mk("127.0.0.1:14552", "relay2")
	targetTr, targetDev := mk("127.0.0.1:14553", "target")
	targetDev.Caps = map[string]string{}
	all := []core.Device{requesterDev, relay1Dev, relay2Dev, targetDev}
	if err := relay1Tr.Listen(mustAddr("127.0.0.1:14551")); err != nil {
		t.Fatal(err)
	}
	if err := relay2Tr.Listen(mustAddr("127.0.0.1:14552")); err != nil {
		t.Fatal(err)
	}
	if err := targetTr.Listen(mustAddr("127.0.0.1:14553")); err != nil {
		t.Fatal(err)
	}
	relay1Srv := &Server{Transport: relay1Tr, Store: rosterStore(t, relay1Tr.self, relay1Tr.priv, root, all...), Self: relay1Tr.self}
	relay2Srv := &Server{Transport: relay2Tr, Store: rosterStore(t, relay2Tr.self, relay2Tr.priv, root, all...), Self: relay2Tr.self}
	targetSrv := &Server{Transport: targetTr, Store: rosterStore(t, targetTr.self, targetTr.priv, root, all...), Self: targetTr.self, Endpoint: echoEndpoint{}}
	go func() { _ = relay1Srv.Serve(ctx) }()
	go func() { _ = relay2Srv.Serve(ctx) }()
	go func() { _ = targetSrv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = relay1Tr.Close()
		_ = relay2Tr.Close()
		_ = targetTr.Close()
	})
	return &transitNet{
		hub: hub, root: root,
		requester: requesterTr, relay1: relay1Tr, relay2: relay2Tr, target: targetTr,
		devs: map[string]core.Device{
			"requester": requesterDev, "relay1": relay1Dev,
			"relay2": relay2Dev, "target": targetDev,
		},
		cancel: cancel,
	}
}

func (n *transitNet) pool(t *testing.T) *PoolImpl {
	t.Helper()
	store := rosterStore(t, n.requester.self, n.requester.priv, n.root,
		n.devs["requester"], n.devs["relay1"], n.devs["relay2"], n.devs["target"])
	return NewPool(n.requester, store, n.requester.self)
}

func TestDialTransitTwoHops(t *testing.T) {
	n := setupTransitNet(t)
	pool := n.pool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := pool.DialTransit(ctx, []core.PeerID{n.devs["relay1"].PeerID, n.devs["relay2"].PeerID}, n.devs["target"].PeerID)
	if err != nil {
		t.Fatalf("DialTransit (2 hops): %v", err)
	}
	defer conn.Close()
	st, err := conn.OpenStream(transport.StreamTerminal)
	if err != nil {
		t.Fatalf("open stream over transit conn: %v", err)
	}
	defer st.Close()
	setReadDeadline(st, time.Now().Add(5*time.Second))
	setWriteDeadline(st, time.Now().Add(5*time.Second))
	if _, err := st.Write([]byte("transit-echo")); err != nil {
		t.Fatalf("write over transit: %v", err)
	}
	buf := make([]byte, len("transit-echo"))
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatalf("read echo over transit: %v", err)
	}
	if string(buf) != "transit-echo" {
		t.Fatalf("echo = %q, want %q", buf, "transit-echo")
	}
}

func TestDialTransitRespectsMaxHops(t *testing.T) {
	n := setupTransitNet(t)
	pool := n.pool(t)
	cfg := ConnectionConfig{Version: 1, TransitAllowed: true, MaxHops: 1}
	sig, err := SignConnectionConfig(n.root, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.ApplyConnectionConfig(SignedConnectionConfig{Config: cfg, Signature: sig}); err != nil {
		t.Fatalf("apply max-hops-1 config: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := pool.DialTransit(ctx, []core.PeerID{n.devs["relay1"].PeerID, n.devs["relay2"].PeerID}, n.devs["target"].PeerID); err == nil {
		t.Fatal("2-hop transit succeeded with max-hops 1, want refusal")
	}
}

// TestHTTPOverRelay (legacy 18): a Connect/HTTP exchange rides a
// relayed 0x01 stream. The target runs ControlHTTP; the requester
// dials via the relay and writes an HTTP method line. The old code
// rejected the method byte as an unknown op.
func TestHTTPOverRelay(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hub := newFakeHub()
	root := newRootKey(t)
	mk := func(addr, name string) (*fakeTransport, core.Device) {
		tr := newFakeTransport(t, hub)
		d := core.Device{
			PeerID:   tr.self,
			Name:     core.NodeID(name),
			Addrs:    []netip.AddrPort{mustAddr(addr)},
			Caps:     map[string]string{"relay": "1"},
			Version:  Version,
			LastSeen: time.Now(),
			Online:   true,
		}
		return tr, d
	}
	requesterTr, requesterDev := mk("127.0.0.1:14650", "requester")
	relayTr, relayDev := mk("127.0.0.1:14652", "relay")
	targetTr, targetDev := mk("127.0.0.1:14653", "target")
	targetDev.Caps = map[string]string{}
	all := []core.Device{requesterDev, relayDev, targetDev}
	if err := relayTr.Listen(mustAddr("127.0.0.1:14652")); err != nil {
		t.Fatal(err)
	}
	if err := targetTr.Listen(mustAddr("127.0.0.1:14653")); err != nil {
		t.Fatal(err)
	}
	seen := make(chan []byte, 1)
	relaySrv := &Server{Transport: relayTr, Store: rosterStore(t, relayTr.self, relayTr.priv, root, all...), Self: relayTr.self}
	targetSrv := &Server{
		Transport: targetTr,
		Store:     rosterStore(t, targetTr.self, targetTr.priv, root, all...),
		Self:      targetTr.self,
		ControlHTTP: func(stream Stream) {
			buf := make([]byte, 5)
			_, _ = io.ReadFull(stream, buf)
			seen <- buf
		},
	}
	go func() { _ = relaySrv.Serve(ctx) }()
	go func() { _ = targetSrv.Serve(ctx) }()
	t.Cleanup(func() {
		_ = relayTr.Close()
		_ = targetTr.Close()
	})
	pool := NewPool(requesterTr, rosterStore(t, requesterTr.self, requesterTr.priv, root, all...), requesterTr.self)
	conn, err := pool.DialVia(relayDev.PeerID, targetDev.PeerID)
	if err != nil {
		t.Fatalf("DialVia: %v", err)
	}
	defer conn.Close()
	st, err := conn.OpenStream(transport.StreamControl)
	if err != nil {
		t.Fatalf("open control stream over relay: %v", err)
	}
	defer st.Close()
	if err := WriteKind(st, byte(transport.StreamControl)); err != nil {
		t.Fatal(err)
	}
	// Raw HTTP bytes, as the M3 Connect bridge writes them.
	if _, err := st.Write([]byte("POST /")); err != nil {
		t.Fatalf("write HTTP over relay: %v", err)
	}
	select {
	case got := <-seen:
		if string(got) != "POST " {
			t.Fatalf("ControlHTTP read %q, want %q", got, "POST ")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ControlHTTP never received the relayed HTTP exchange")
	}
}

// --- R130/R133 end-to-end over the fake network ---

// addrConn is a fakeConn that also exposes transport-level addresses,
// as the real connAdapter does (the NAT probe reads them from here).
type addrConn struct {
	*fakeConn
	remoteAddr net.Addr
	localAddr  net.Addr
}

func (c *addrConn) RemoteAddr() net.Addr { return c.remoteAddr }
func (c *addrConn) LocalAddr() net.Addr  { return c.localAddr }

func TestNATProbeDirect(t *testing.T) {
	self, priv := mustSelf(t)
	root := newRootKey(t)
	clientPeer := mustPeerID(t)
	store := rosterStore(t, self, priv, root,
		core.Device{PeerID: self, Name: "self", Version: Version, LastSeen: time.Now(), Online: true},
		core.Device{PeerID: clientPeer, Name: "client", Version: Version, LastSeen: time.Now(), Online: true},
	)
	srv := &Server{Store: store, Self: self}
	serverConn := &addrConn{fakeConn: newFakeConn(self, clientPeer), remoteAddr: net.TCPAddrFromAddrPort(mustAddr("203.0.113.9:61000")), localAddr: net.TCPAddrFromAddrPort(mustAddr("10.0.0.1:4433"))}
	serverEnd, clientEnd := net.Pipe()
	defer serverEnd.Close()
	defer clientEnd.Close()
	go srv.handleStream(context.Background(), serverConn, &fakeStream{Conn: serverEnd})
	if _, err := clientEnd.Write([]byte{byte(transport.StreamControl), controlOpNATProbe}); err != nil {
		t.Fatal(err)
	}
	// The reply is one status frame: [0x00 ok][observed addr].
	_ = clientEnd.SetReadDeadline(time.Now().Add(2 * time.Second))
	body, err := ReadStatusFrame(clientEnd)
	if err != nil {
		t.Fatalf("read nat probe reply: %v", err)
	}
	if string(body) != "203.0.113.9:61000" {
		t.Fatalf("nat probe reply = %q, want the observed address", body)
	}
}

func TestRendezvousExchangeEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hub := newFakeHub()
	root := newRootKey(t)
	mk := func(addr, name string) (*fakeTransport, core.Device) {
		tr := newFakeTransport(t, hub)
		d := core.Device{
			PeerID:   tr.self,
			Name:     core.NodeID(name),
			Addrs:    []netip.AddrPort{mustAddr(addr)},
			Caps:     map[string]string{"relay": "1"},
			Version:  Version,
			LastSeen: time.Now(),
			Online:   true,
		}
		return tr, d
	}
	mgrTr, mgrDev := mk("127.0.0.1:14750", "manager")
	aTr, aDev := mk("127.0.0.1:14751", "a")
	bTr, bDev := mk("127.0.0.1:14752", "b")
	all := []core.Device{mgrDev, aDev, bDev}
	if err := mgrTr.Listen(mustAddr("127.0.0.1:14750")); err != nil {
		t.Fatal(err)
	}
	mgrSrv := &Server{Transport: mgrTr, Store: rosterStore(t, mgrTr.self, mgrTr.priv, root, all...), Self: mgrTr.self}
	go func() { _ = mgrSrv.Serve(ctx) }()
	t.Cleanup(func() { _ = mgrTr.Close() })

	aAddrs := []netip.AddrPort{mustAddr("203.0.113.11:5001")}
	bAddrs := []netip.AddrPort{mustAddr("203.0.113.12:5002")}
	// A asks for B before B registered: empty, not an error.
	got, err := RendezvousExchange(ctx, aTr, mgrDev.PeerID, mgrDev.Addrs, bDev.PeerID, aAddrs)
	if err != nil {
		t.Fatalf("exchange before B registered: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("exchange before B registered = %v, want empty", got)
	}
	// B registers; A asks again and learns B's candidates.
	if _, err := RendezvousExchange(ctx, bTr, mgrDev.PeerID, mgrDev.Addrs, aDev.PeerID, bAddrs); err != nil {
		t.Fatalf("B registers: %v", err)
	}
	got, err = RendezvousExchange(ctx, aTr, mgrDev.PeerID, mgrDev.Addrs, bDev.PeerID, aAddrs)
	if err != nil {
		t.Fatalf("exchange after B registered: %v", err)
	}
	if len(got) != 1 || got[0] != bAddrs[0] {
		t.Fatalf("A learned %v, want %v", got, bAddrs)
	}
	// A non-member cannot use the rendezvous: a stranger's exchange
	// is refused.
	strangerTr := newFakeTransport(t, hub)
	if _, err := RendezvousExchange(ctx, strangerTr, mgrDev.PeerID, mgrDev.Addrs, bDev.PeerID, aAddrs); err == nil {
		t.Fatal("stranger rendezvous succeeded, want refusal")
	}
}

func TestPublishReachabilityEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hub := newFakeHub()
	root := newRootKey(t)
	mk := func(addr, name string) (*fakeTransport, core.Device) {
		tr := newFakeTransport(t, hub)
		d := core.Device{
			PeerID:   tr.self,
			Name:     core.NodeID(name),
			Addrs:    []netip.AddrPort{mustAddr(addr)},
			Caps:     map[string]string{"relay": "1"},
			Version:  Version,
			LastSeen: time.Now(),
			Online:   true,
		}
		return tr, d
	}
	mgrTr, mgrDev := mk("127.0.0.1:14850", "manager")
	aTr, aDev := mk("127.0.0.1:14851", "a")
	all := []core.Device{mgrDev, aDev}
	if err := mgrTr.Listen(mustAddr("127.0.0.1:14850")); err != nil {
		t.Fatal(err)
	}
	mgrSrv := &Server{Transport: mgrTr, Store: rosterStore(t, mgrTr.self, mgrTr.priv, root, all...), Self: mgrTr.self}
	go func() { _ = mgrSrv.Serve(ctx) }()
	t.Cleanup(func() { _ = mgrTr.Close() })

	adv := ReachabilityAdvert{Peer: aDev.PeerID, Addrs: []netip.AddrPort{mustAddr("203.0.113.11:5001")}, Via: "direct", At: time.Now()}
	if err := PublishReachability(ctx, aTr, mgrDev.PeerID, mgrDev.Addrs, adv); err != nil {
		t.Fatalf("PublishReachability: %v", err)
	}
	got, ok := mgrSrv.Reachability.Get(aDev.PeerID)
	if !ok {
		t.Fatal("manager has no advert after publish")
	}
	if len(got.Addrs) != 1 || got.Addrs[0] != adv.Addrs[0] || got.Via != "direct" {
		t.Fatalf("stored advert = %+v, want %+v", got, adv)
	}
	// An advert claiming to be someone else is refused: the peer is
	// taken from the authenticated connection, never the payload.
	other := mustPeerID(t)
	bad := ReachabilityAdvert{Peer: other, Addrs: []netip.AddrPort{mustAddr("203.0.113.99:5009")}, Via: "direct", At: time.Now()}
	if err := PublishReachability(ctx, aTr, mgrDev.PeerID, mgrDev.Addrs, bad); err == nil {
		t.Fatal("spoofed advert accepted, want refusal")
	}
	if _, ok := mgrSrv.Reachability.Get(other); ok {
		t.Fatal("spoofed advert was recorded")
	}
}
