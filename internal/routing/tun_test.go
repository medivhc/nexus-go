package routing

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/platform/tun"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/transport"
)

// --- address derivation ---

func TestTUNAddressFor(t *testing.T) {
	// Pinned vectors: the derivation is a stable part of the
	// design (peers compute each other's addresses from the
	// roster), so a change must be deliberate, not accidental.
	if got := TUNAddressFor(core.PeerID{}); got.String() != "100.102.104.122" {
		t.Errorf("TUNAddressFor(zero) = %s, want 100.102.104.122", got)
	}
	var ones core.PeerID
	for i := range ones {
		ones[i] = 1
	}
	if got := TUNAddressFor(ones); got.String() != "100.114.205.110" {
		t.Errorf("TUNAddressFor(ones) = %s, want 100.114.205.110", got)
	}
	// Deterministic, inside the TUN network, and distinct across
	// a roster-sized set (birthday bound: 100 nodes in a 22-bit
	// space collide with ~0.1% probability; a test collision
	// would be a real bug, not bad luck, at this sample size).
	seen := map[netip.Addr]bool{}
	for i := 0; i < 100; i++ {
		var id core.PeerID
		binary.BigEndian.PutUint32(id[:4], uint32(i+1))
		a := TUNAddressFor(id)
		if !TUNNetwork.Contains(a) {
			t.Errorf("TUNAddressFor(%d) = %s, outside %s", i, a, TUNNetwork)
		}
		if TUNAddressFor(id) != a {
			t.Errorf("TUNAddressFor(%d) is not deterministic", i)
		}
		if seen[a] {
			t.Errorf("TUNAddressFor collision at %s", a)
		}
		seen[a] = true
	}
}

// --- frame codec ---

func TestTUNFrameCodec(t *testing.T) {
	src := netip.MustParseAddrPort("100.102.104.122:1234")
	dst := netip.MustParseAddrPort("100.114.205.110:53")
	frame := encodeTUNFrame(src, dst, []byte("hello"))
	s, d, payload, err := decodeTUNFrame(frame)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if s != src || d != dst || string(payload) != "hello" {
		t.Errorf("round-trip = %s->%s %q, want %s->%s hello", s, d, payload, src, dst)
	}
	for _, bad := range [][]byte{
		{},
		{0x4E},
		{0x4E, 1, 1, 2, 3}, // short
		append([]byte{0x00, 1}, make([]byte, 12)...), // bad magic
		append([]byte{0x4E, 2}, make([]byte, 12)...), // bad version
	} {
		if _, _, _, err := decodeTUNFrame(bad); err == nil {
			t.Errorf("decode(%d bytes) accepted, want an error", len(bad))
		}
	}
}

// --- packet codec ---

func validUDPChecksum(src, dst netip.Addr, seg []byte) bool {
	// Recompute the checksum over the segment with its checksum
	// field zeroed, then compare.
	tmp := append([]byte(nil), seg...)
	tmp[6], tmp[7] = 0, 0
	return udpChecksum(src, dst, tmp) == binary.BigEndian.Uint16(seg[6:8])
}

func TestPacketCodecRoundTrip(t *testing.T) {
	src := netip.MustParseAddrPort("100.102.104.122:1234")
	dst := netip.MustParseAddrPort("8.8.8.8:53")
	pkt := buildIPv4UDP(src, dst, []byte("dns-query"))
	s, d, payload, err := parseIPv4UDP(pkt)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if s != src || d != dst || string(payload) != "dns-query" {
		t.Errorf("round-trip = %s->%s %q, want %s->%s dns-query", s, d, payload, src, dst)
	}
	// The built packet carries a valid UDP checksum (not zero).
	ihl := int(pkt[0]&0x0f) * 4
	if !validUDPChecksum(src.Addr(), dst.Addr(), pkt[ihl:]) {
		t.Error("built packet has an invalid UDP checksum")
	}
}

func TestPacketParseDrops(t *testing.T) {
	src := netip.MustParseAddrPort("100.102.104.122:1234")
	dst := netip.MustParseAddrPort("8.8.8.8:53")
	good := buildIPv4UDP(src, dst, []byte("x"))
	cases := []struct {
		name string
		mut  func([]byte) []byte
		want error
	}{
		{"short", func(b []byte) []byte { return b[:10] }, errParseShort},
		{"non-ipv4", func(b []byte) []byte { c := append([]byte(nil), b...); c[0] = 0x60; return c }, errParseNonIPv4},
		{"non-udp", func(b []byte) []byte {
			c := append([]byte(nil), b...)
			c[9] = 6
			c[10], c[11] = 0, 0
			binary.BigEndian.PutUint16(c[10:12], ipv4Checksum(c[:20]))
			return c
		}, errParseNonUDP},
		{"fragment", func(b []byte) []byte {
			c := append([]byte(nil), b...)
			c[6] |= 0x20
			c[10], c[11] = 0, 0
			binary.BigEndian.PutUint16(c[10:12], ipv4Checksum(c[:20]))
			return c
		}, errParseFragment},
		{"bad-checksum", func(b []byte) []byte { c := append([]byte(nil), b...); c[12] ^= 0xff; return c }, errParseBadChecksum},
	}
	for _, tc := range cases {
		if _, _, _, err := parseIPv4UDP(tc.mut(good)); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
}

// --- Explain ---

func TestExplainTUN(t *testing.T) {
	nu := testDevice(t, "nu-sh-1217", "10.144.144.66:4433")
	store, self, _ := testStore(t, "xc-pc-linux", nu)
	e := NewEngine(t.TempDir(), store, self, nil)
	peerAddr := TUNAddressFor(nu.PeerID)
	ex, err := e.Explain(peerAddr.String())
	if err != nil {
		t.Fatalf("Explain peer TUN addr: %v", err)
	}
	if ex.Via != "direct" {
		t.Errorf("Explain peer TUN addr Via = %q, want direct", ex.Via)
	}
	if !strings.Contains(ex.Reason, "nu-sh-1217") || !strings.Contains(ex.Reason, "TUN") {
		t.Errorf("Explain peer TUN addr Reason = %q, want it to name the device and TUN", ex.Reason)
	}
	ex, err = e.Explain(TUNAddressFor(self).String())
	if err != nil {
		t.Fatalf("Explain self TUN addr: %v", err)
	}
	if ex.Via != "direct" || !strings.Contains(ex.Reason, "this device") {
		t.Errorf("Explain self TUN addr = %+v, want direct/this device", ex)
	}
	ex, err = e.Explain("100.64.99.99")
	if err != nil {
		t.Fatalf("Explain unowned TUN addr: %v", err)
	}
	if ex.Via != "blocked" {
		t.Errorf("Explain unowned TUN addr Via = %q, want blocked", ex.Via)
	}
	// A public IP literal is untouched by the TUN branch.
	ex, err = e.Explain("8.8.8.8")
	if err != nil {
		t.Fatalf("Explain public IP: %v", err)
	}
	if ex.Via != "direct" || strings.Contains(ex.Reason, "TUN") {
		t.Errorf("Explain public IP = %+v, want plain direct exit", ex)
	}
	// A 4-in-6 literal (::ffff:100.64.x.y) is the same address as
	// its 4-byte form (m-2, I5 wave B review): the TUN branch
	// must Unmap before comparing, or the peer/self cases above
	// would fall through to blocked.
	ex, err = e.Explain("::ffff:" + peerAddr.String())
	if err != nil {
		t.Fatalf("Explain peer TUN addr 4-in-6: %v", err)
	}
	if ex.Via != "direct" || !strings.Contains(ex.Reason, "nu-sh-1217") {
		t.Errorf("Explain peer TUN addr 4-in-6 = %+v, want direct/nu-sh-1217", ex)
	}
	ex, err = e.Explain("::ffff:" + TUNAddressFor(self).String())
	if err != nil {
		t.Fatalf("Explain self TUN addr 4-in-6: %v", err)
	}
	if ex.Via != "direct" || !strings.Contains(ex.Reason, "this device") {
		t.Errorf("Explain self TUN addr 4-in-6 = %+v, want direct/this device", ex)
	}
	ex, err = e.Explain("::ffff:100.64.99.99")
	if err != nil {
		t.Fatalf("Explain unowned TUN addr 4-in-6: %v", err)
	}
	if ex.Via != "blocked" {
		t.Errorf("Explain unowned TUN addr 4-in-6 Via = %q, want blocked", ex.Via)
	}
}

// --- manager with a fake device ---

// fakeTUNDevice is an in-memory TUN device for the forwarding
// tests: packets the test feeds arrive on Read; packets the
// manager writes are collected on written. No privilege needed.
type fakeTUNDevice struct {
	name    string
	mtu     int
	address netip.Prefix
	feed    chan []byte
	written chan []byte
	closed  chan struct{}
}

func newFakeTUNDevice(name string, addr netip.Prefix) *fakeTUNDevice {
	return &fakeTUNDevice{
		name: name, mtu: TUNMTU, address: addr,
		feed: make(chan []byte, 16), written: make(chan []byte, 16),
		closed: make(chan struct{}),
	}
}

func (f *fakeTUNDevice) Read(p []byte) (int, error) {
	select {
	case pkt := <-f.feed:
		return copy(p, pkt), nil
	case <-f.closed:
		return 0, errors.New("tun: fake device closed")
	}
}

func (f *fakeTUNDevice) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	select {
	case f.written <- cp:
		return len(p), nil
	case <-f.closed:
		return 0, errors.New("tun: fake device closed")
	}
}

func (f *fakeTUNDevice) Close() error {
	select {
	case <-f.closed:
	default:
		close(f.closed)
	}
	return nil
}

func (f *fakeTUNDevice) Name() string          { return f.name }
func (f *fakeTUNDevice) MTU() int              { return f.mtu }
func (f *fakeTUNDevice) Address() netip.Prefix { return f.address }

// fakeMeshConn is a relay.Conn that records sent datagrams and
// refuses streams. It is what the manager's mesh leg dials in
// tests.
type fakeMeshConn struct {
	peer core.PeerID
	sent chan []byte
}

func (c *fakeMeshConn) OpenStream(kind transport.StreamKind) (relay.Stream, error) {
	return nil, errors.New("fakeMeshConn: no streams")
}
func (c *fakeMeshConn) AcceptStream(ctx context.Context) (relay.Stream, error) {
	return nil, errors.New("fakeMeshConn: no streams")
}
func (c *fakeMeshConn) PeerID() (core.PeerID, error) { return c.peer, nil }
func (c *fakeMeshConn) Paths() []core.Path           { return nil }
func (c *fakeMeshConn) SendDatagram(p []byte) error {
	cp := append([]byte(nil), p...)
	select {
	case c.sent <- cp:
		return nil
	default:
		return errors.New("fakeMeshConn: send buffer full")
	}
}
func (c *fakeMeshConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return nil, errors.New("fakeMeshConn: no inbound datagrams")
}
func (c *fakeMeshConn) Close() error { return nil }

// fakeMeshDialer dials the same fake conn for every peer.
type fakeMeshDialer struct {
	conn *fakeMeshConn
	err  error
}

func (d *fakeMeshDialer) Dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (relay.Conn, error) {
	if d.err != nil {
		return nil, d.err
	}
	return d.conn, nil
}
func (d *fakeMeshDialer) DialViaAny(ctx context.Context, target core.PeerID) (relay.Conn, relay.RelayCandidate, error) {
	return nil, relay.RelayCandidate{}, errors.New("fakeMeshDialer: no relay path")
}

// testTUNManager builds an engine + manager with a fake device.
// The engine's Dialer is the fake mesh dialer (conn may be nil
// when the test does not need the mesh leg).
func testTUNManager(t *testing.T, dialer Dialer) (*TUNManager, *fakeTUNDevice, core.PeerID, core.Device) {
	t.Helper()
	nu := testDevice(t, "nu-sh-1217", "10.144.144.66:4433")
	store, self, _ := testStore(t, "xc-pc-linux", nu)
	e := NewEngine(t.TempDir(), store, self, dialer)
	m := NewTUNManager(e, TUNConfig{})
	dev := newFakeTUNDevice(TUNInterfaceName, netip.PrefixFrom(TUNAddressFor(self), TUNNetwork.Bits()))
	m.open = func(tun.Config) (tun.Device, error) { return dev, nil }
	if err := m.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { m.Stop() })
	return m, dev, self, nu
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestManagerEgress: a UDP packet read from the TUN device to a
// public address is forwarded out a real UDP socket, and the reply
// is injected back into the TUN device — the egress leg, end to
// end, without privilege.
func TestManagerEgress(t *testing.T) {
	// The sandbox blocks UDP loopback (see udpLoopbackOK): the
	// echo reply never arrives, so the test would time out on
	// the environment, not the code. It runs on CI and real
	// machines; xc is where it must run green.
	if !udpLoopbackOK() {
		t.Skip("UDP loopback unavailable in this environment (sandbox blocks UDP)")
	}
	// Local UDP echo server on loopback.
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], addr)
		}
	}()
	echoPort := echo.LocalAddr().(*net.UDPAddr).Port

	m, dev, self, _ := testTUNManager(t, nil)
	selfAP := netip.AddrPortFrom(TUNAddressFor(self), 54321)
	dstAP := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(echoPort))
	dev.feed <- buildIPv4UDP(selfAP, dstAP, []byte("ping-egress"))
	waitFor(t, "injected reply", func() bool { return m.Stats().PacketsInjected > 0 })
	select {
	case pkt := <-dev.written:
		s, d, payload, err := parseIPv4UDP(pkt)
		if err != nil {
			t.Fatalf("injected packet: %v", err)
		}
		if s != dstAP || d != selfAP || string(payload) != "ping-egress" {
			t.Errorf("injected = %s->%s %q, want %s->%s ping-egress", s, d, payload, dstAP, selfAP)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no packet injected into the TUN device")
	}
	if st := m.Stats(); st.ForwardedEgress != 1 || st.PacketsRead != 1 {
		t.Errorf("stats = %+v, want 1 read + 1 egress forward", st)
	}
}

// TestManagerMesh: a UDP packet to a peer's TUN address leaves as
// one QUIC datagram frame with the right endpoints and payload.
func TestManagerMesh(t *testing.T) {
	conn := &fakeMeshConn{sent: make(chan []byte, 4)}
	m, dev, self, nu := testTUNManager(t, &fakeMeshDialer{conn: conn})
	conn.peer = nu.PeerID
	selfAP := netip.AddrPortFrom(TUNAddressFor(self), 54321)
	dstAP := netip.AddrPortFrom(TUNAddressFor(nu.PeerID), 9999)
	dev.feed <- buildIPv4UDP(selfAP, dstAP, []byte("ping-mesh"))
	select {
	case frame := <-conn.sent:
		s, d, payload, err := decodeTUNFrame(frame)
		if err != nil {
			t.Fatalf("frame: %v", err)
		}
		if s != selfAP || d != dstAP || string(payload) != "ping-mesh" {
			t.Errorf("frame = %s->%s %q, want %s->%s ping-mesh", s, d, payload, selfAP, dstAP)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no datagram sent for the mesh packet")
	}
	// Stats are incremented by the manager goroutine after the
	// datagram send returns, so a single read here races the
	// increments: receiving the frame unblocks this goroutine
	// before forwardMesh runs its two Add(1)s (reproduced as
	// {ForwardedMesh:0 DatagramsSent:0} and {1,0} under
	// -race -count=100). Poll like the other TUN tests do.
	waitFor(t, "mesh forward stats", func() bool {
		st := m.Stats()
		return st.ForwardedMesh == 1 && st.DatagramsSent == 1
	})
}

// TestManagerMeshNoPeer: a TUN-network destination with no roster
// device is dropped and counted, not sent anywhere.
func TestManagerMeshNoPeer(t *testing.T) {
	conn := &fakeMeshConn{sent: make(chan []byte, 4)}
	m, dev, self, _ := testTUNManager(t, &fakeMeshDialer{conn: conn})
	selfAP := netip.AddrPortFrom(TUNAddressFor(self), 54321)
	dstAP := netip.AddrPortFrom(netip.MustParseAddr("100.64.99.99"), 9999)
	dev.feed <- buildIPv4UDP(selfAP, dstAP, []byte("nobody"))
	waitFor(t, "drop counted", func() bool { return m.Stats().DropNoPeer > 0 })
	select {
	case f := <-conn.sent:
		t.Fatalf("datagram sent for an unowned address: %v", f)
	default:
	}
}

// TestManagerHandleDatagram covers the inbound leg: a frame from a
// roster member addressed to us is injected into the TUN device;
// one from a stranger is refused; one for a third peer is refused
// as transit.
func TestManagerHandleDatagram(t *testing.T) {
	conn := &fakeMeshConn{sent: make(chan []byte, 4)}
	m, dev, self, nu := testTUNManager(t, &fakeMeshDialer{conn: conn})
	ctx := context.Background()
	peerAP := netip.AddrPortFrom(TUNAddressFor(nu.PeerID), 9999)
	selfAP := netip.AddrPortFrom(TUNAddressFor(self), 7777)

	// Member -> us: injected.
	m.HandleDatagram(ctx, nu.PeerID, encodeTUNFrame(peerAP, selfAP, []byte("hello-local")))
	select {
	case pkt := <-dev.written:
		s, d, payload, err := parseIPv4UDP(pkt)
		if err != nil {
			t.Fatalf("injected packet: %v", err)
		}
		if s != peerAP || d != selfAP || string(payload) != "hello-local" {
			t.Errorf("injected = %s->%s %q, want %s->%s hello-local", s, d, payload, peerAP, selfAP)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("member datagram not injected")
	}

	// Stranger -> us: refused.
	var stranger core.PeerID
	for i := range stranger {
		stranger[i] = 0xAA
	}
	m.HandleDatagram(ctx, stranger, encodeTUNFrame(peerAP, selfAP, []byte("nope")))
	waitFor(t, "not-member drop", func() bool { return m.Stats().DropNotMember > 0 })

	// Member -> third peer's TUN address: no transit.
	third := netip.AddrPortFrom(netip.MustParseAddr("100.64.55.55"), 1)
	m.HandleDatagram(ctx, nu.PeerID, encodeTUNFrame(peerAP, third, []byte("transit")))
	waitFor(t, "no-transit drop", func() bool { return m.Stats().DropNoTransit > 0 })

	// Garbage frame: counted, not injected.
	m.HandleDatagram(ctx, nu.PeerID, []byte("garbage"))
	waitFor(t, "bad-frame drop", func() bool { return m.Stats().DropBadFrame > 0 })

	if st := m.Stats(); st.DatagramsRecv != 4 || st.PacketsInjected != 1 {
		t.Errorf("stats = %+v, want 4 datagrams received + 1 injected", st)
	}
}

// TestManagerHandleDatagramEgress: a frame from a peer to a public
// address exits through this node, and the reply goes back to the
// peer as a datagram — the R91 "full node as exit" leg.
func TestManagerHandleDatagramEgress(t *testing.T) {
	// Same sandbox gate as TestManagerEgress: the echo reply
	// needs UDP loopback.
	if !udpLoopbackOK() {
		t.Skip("UDP loopback unavailable in this environment (sandbox blocks UDP)")
	}
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], addr)
		}
	}()
	echoPort := echo.LocalAddr().(*net.UDPAddr).Port

	conn := &fakeMeshConn{sent: make(chan []byte, 4)}
	m, _, self, nu := testTUNManager(t, &fakeMeshDialer{conn: conn})
	_ = self
	peerAP := netip.AddrPortFrom(TUNAddressFor(nu.PeerID), 9999)
	dstAP := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(echoPort))
	m.HandleDatagram(context.Background(), nu.PeerID, encodeTUNFrame(peerAP, dstAP, []byte("via-exit")))
	select {
	case frame := <-conn.sent:
		s, d, payload, err := decodeTUNFrame(frame)
		if err != nil {
			t.Fatalf("reply frame: %v", err)
		}
		if s != dstAP || d != peerAP || string(payload) != "via-exit" {
			t.Errorf("reply frame = %s->%s %q, want %s->%s via-exit", s, d, payload, dstAP, peerAP)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no reply datagram to the peer")
	}
}

// TestManagerOversize: a mesh-bound payload over the datagram cap
// is dropped and counted, never truncated.
func TestManagerOversize(t *testing.T) {
	conn := &fakeMeshConn{sent: make(chan []byte, 4)}
	m, dev, self, nu := testTUNManager(t, &fakeMeshDialer{conn: conn})
	selfAP := netip.AddrPortFrom(TUNAddressFor(self), 54321)
	dstAP := netip.AddrPortFrom(TUNAddressFor(nu.PeerID), 9999)
	big := make([]byte, maxMeshPayload+1)
	dev.feed <- buildIPv4UDP(selfAP, dstAP, big)
	waitFor(t, "oversize drop", func() bool { return m.Stats().DropOversize > 0 })
	select {
	case f := <-conn.sent:
		t.Fatalf("oversize datagram sent: %d bytes", len(f))
	default:
	}
}

// countingStore wraps a Store and counts roster reads, so the
// admission cache can be proven to be consulted (n-2, I5 wave B
// review: m-1 had code-level coverage plus TestManagerHandleDatagram
// only, with no assertion that the cache is ever read).
type countingStore struct {
	identity.Store
	rosterReads  int
	revokedReads int
}

func (s *countingStore) Roster() ([]core.Device, error) {
	s.rosterReads++
	return s.Store.Roster()
}

func (s *countingStore) IsRevoked(peer core.PeerID) bool {
	s.revokedReads++
	return s.Store.(interface{ IsRevoked(core.PeerID) bool }).IsRevoked(peer)
}

// TestIsAdmittedCachesStoreReads (n-2): the first isAdmitted call
// for a peer reads the roster once (membership + revocation); later
// calls within the TTL read nothing. A stranger costs one more
// roster read (membership) but no revocation read (short-circuit).
func TestIsAdmittedCachesStoreReads(t *testing.T) {
	nu := testDevice(t, "nu-sh-1217", "10.144.144.66:4433")
	raw, self, _ := testStore(t, "xc-pc-linux", nu)
	cs := &countingStore{Store: raw}
	e := NewEngine(t.TempDir(), cs, self, &fakeMeshDialer{})
	m := NewTUNManager(e, TUNConfig{})
	dev := newFakeTUNDevice(TUNInterfaceName, netip.PrefixFrom(TUNAddressFor(self), TUNNetwork.Bits()))
	m.open = func(tun.Config) (tun.Device, error) { return dev, nil }
	if err := m.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { m.Stop() })

	if !m.isAdmitted(nu.PeerID) {
		t.Fatalf("isAdmitted(member) = false")
	}
	if cs.rosterReads != 1 || cs.revokedReads != 1 {
		t.Fatalf("after 1st call: rosterReads=%d revokedReads=%d, want 1/1", cs.rosterReads, cs.revokedReads)
	}
	for i := 0; i < 5; i++ {
		if !m.isAdmitted(nu.PeerID) {
			t.Fatalf("isAdmitted(member) #%d = false", i+2)
		}
	}
	if cs.rosterReads != 1 || cs.revokedReads != 1 {
		t.Fatalf("after 6 calls: rosterReads=%d revokedReads=%d, want still 1/1 (cache)", cs.rosterReads, cs.revokedReads)
	}
	var stranger core.PeerID
	for i := range stranger {
		stranger[i] = 0xAA
	}
	if m.isAdmitted(stranger) {
		t.Fatalf("isAdmitted(stranger) = true")
	}
	if cs.rosterReads != 2 || cs.revokedReads != 1 {
		t.Fatalf("after stranger: rosterReads=%d revokedReads=%d, want 2/1", cs.rosterReads, cs.revokedReads)
	}
}
