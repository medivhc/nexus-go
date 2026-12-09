package transport

// Tests run entirely in-process: the sandbox blocks UDP (even loopback),
// so real sockets are unusable here. memPacketConn is an in-memory
// net.PacketConn pair with UDP semantics (datagram delivery, drop when
// full); quic-go only needs the PacketConn interface, which the /tmp
// spike verified end to end (dial + stream + datagram). Real-network
// validation (xc<->NU, incl. relay forwarding) is I1 acceptance on real
// machines, not these tests.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/observe"
	"github.com/quic-go/quic-go"
)

// --- in-memory PacketConn ---

type memAddr struct{ s string }

func (a memAddr) Network() string { return "udp" }
func (a memAddr) String() string  { return a.s }

type memPacket struct {
	data []byte
	src  net.Addr
}

type memPacketConn struct {
	mu           sync.Mutex
	local        memAddr
	peer         *memPacketConn
	inbound      chan memPacket
	closed       chan struct{}
	closedFlag   bool
	readDeadline time.Time
	// deadlineCh is closed (and replaced) on every SetReadDeadline so a
	// ReadFrom blocked with an old deadline wakes up and re-reads the
	// new one — the same contract a real UDPConn provides, which
	// quic-go's Transport.Close relies on (it sets a now-deadline and
	// waits for the listen loop to exit).
	deadlineCh chan struct{}
}

func newMemPair(a, b string) (*memPacketConn, *memPacketConn) {
	ca := &memPacketConn{local: memAddr{a}, inbound: make(chan memPacket, 1024), closed: make(chan struct{}), deadlineCh: make(chan struct{})}
	cb := &memPacketConn{local: memAddr{b}, inbound: make(chan memPacket, 1024), closed: make(chan struct{}), deadlineCh: make(chan struct{})}
	ca.peer = cb
	cb.peer = ca
	return ca, cb
}

type memTimeoutError struct{}

func (memTimeoutError) Error() string   { return "i/o timeout" }
func (memTimeoutError) Timeout() bool   { return true }
func (memTimeoutError) Temporary() bool { return true }

func (c *memPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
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
				return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: memTimeoutError{}}
			}
			timer = time.NewTimer(d)
			tch = timer.C
		}
		select {
		case pkt := <-c.inbound:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, pkt.data)
			return n, pkt.src, nil
		case <-c.closed:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-tch:
			return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: memTimeoutError{}}
		case <-dch:
			// Deadline changed while blocked: stop the stale timer
			// and loop to re-read the new deadline.
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (c *memPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	peer := c.peer
	if peer == nil {
		return 0, &net.OpError{Op: "write", Net: "udp", Err: errors.New("no route to host")}
	}
	select {
	case <-peer.closed:
		return 0, &net.OpError{Op: "write", Net: "udp", Err: net.ErrClosed}
	default:
	}
	cp := make([]byte, len(p))
	copy(cp, p)
	select {
	case peer.inbound <- memPacket{data: cp, src: c.local}:
		return len(p), nil
	default:
		// UDP semantics: drop when the buffer is full.
		return len(p), nil
	}
}

func (c *memPacketConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closedFlag {
		c.closedFlag = true
		close(c.closed)
	}
	return nil
}

func (c *memPacketConn) LocalAddr() net.Addr { return c.local }
func (c *memPacketConn) SetDeadline(t time.Time) error {
	c.setReadDeadline(t)
	return nil
}

func (c *memPacketConn) SetReadDeadline(t time.Time) error {
	c.setReadDeadline(t)
	return nil
}

// setReadDeadline records the deadline and wakes any blocked ReadFrom so
// it re-reads the new value (mirrors a real UDPConn, where SetReadDeadline
// interrupts a blocked Read).
func (c *memPacketConn) setReadDeadline(t time.Time) {
	c.mu.Lock()
	c.readDeadline = t
	old := c.deadlineCh
	c.deadlineCh = make(chan struct{})
	c.mu.Unlock()
	close(old)
}
func (c *memPacketConn) SetWriteDeadline(_ time.Time) error { return nil }

// --- routed in-memory network (per-address delivery) ---
//
// memPacketConn delivers to a fixed peer regardless of the destination
// address, so it cannot model a blackhole address: packets to ANY
// address reach the peer. routedMemConn delivers by destination address
// through a shared network; an unregistered address silently drops
// packets, like a blackhole / unreachable host (UDP send still reports
// success — there is no reply to wait for).

type memNetwork struct {
	mu    sync.Mutex
	conns map[string]*routedMemConn
}

func newMemNetwork() *memNetwork {
	return &memNetwork{conns: map[string]*routedMemConn{}}
}

type routedMemConn struct {
	mu           sync.Mutex
	local        memAddr
	net          *memNetwork
	inbound      chan memPacket
	closed       chan struct{}
	closedFlag   bool
	readDeadline time.Time
	deadlineCh   chan struct{}
}

func (n *memNetwork) newConn(addr string) *routedMemConn {
	c := &routedMemConn{
		local:      memAddr{addr},
		net:        n,
		inbound:    make(chan memPacket, 1024),
		closed:     make(chan struct{}),
		deadlineCh: make(chan struct{}),
	}
	n.mu.Lock()
	n.conns[addr] = c
	n.mu.Unlock()
	return c
}

func (c *routedMemConn) ReadFrom(p []byte) (int, net.Addr, error) {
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
				return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: memTimeoutError{}}
			}
			timer = time.NewTimer(d)
			tch = timer.C
		}
		select {
		case pkt := <-c.inbound:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, pkt.data)
			return n, pkt.src, nil
		case <-c.closed:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-tch:
			return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: memTimeoutError{}}
		case <-dch:
			if timer != nil {
				timer.Stop()
			}
		}
	}
}

func (c *routedMemConn) WriteTo(p []byte, dst net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	c.net.mu.Lock()
	peer, ok := c.net.conns[dst.String()]
	c.net.mu.Unlock()
	if !ok {
		// Blackhole: no socket at this address. UDP send still
		// succeeds; the packets are simply never answered.
		return len(p), nil
	}
	select {
	case <-peer.closed:
		return 0, &net.OpError{Op: "write", Net: "udp", Err: net.ErrClosed}
	default:
	}
	cp := make([]byte, len(p))
	copy(cp, p)
	select {
	case peer.inbound <- memPacket{data: cp, src: c.local}:
		return len(p), nil
	default:
		// UDP semantics: drop when the buffer is full.
		return len(p), nil
	}
}

func (c *routedMemConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closedFlag {
		c.closedFlag = true
		close(c.closed)
	}
	return nil
}

func (c *routedMemConn) LocalAddr() net.Addr { return c.local }
func (c *routedMemConn) SetDeadline(t time.Time) error {
	c.setReadDeadline(t)
	return nil
}

func (c *routedMemConn) SetReadDeadline(t time.Time) error {
	c.setReadDeadline(t)
	return nil
}

func (c *routedMemConn) setReadDeadline(t time.Time) {
	c.mu.Lock()
	c.readDeadline = t
	old := c.deadlineCh
	c.deadlineCh = make(chan struct{})
	c.mu.Unlock()
	close(old)
}

func (c *routedMemConn) SetWriteDeadline(_ time.Time) error { return nil }

// --- test credentials (ed25519 identity + self-signed cert) ---

// testCredentials implements identity.Credentials for tests. The SAN
// carries the hex PeerID (as M2 will write it); verification uses the
// public-key binding only, per D4.
type testCredentials struct {
	cert tls.Certificate
	peer core.PeerID
	priv ed25519.PrivateKey
}

func newTestCredentials(t *testing.T) *testCredentials {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	var id core.PeerID
	copy(id[:], pub)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "nexus-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{hex.EncodeToString(pub)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return &testCredentials{
		cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf},
		peer: id,
		priv: priv,
	}
}

func (c *testCredentials) Certificate() (tls.Certificate, error) { return c.cert, nil }

func (c *testCredentials) PeerIDFromCertificate(cert *x509.Certificate) (core.PeerID, error) {
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return core.PeerID{}, errors.New("test creds: certificate key is not ed25519")
	}
	var id core.PeerID
	copy(id[:], pub)
	return id, nil
}

// --- helpers ---

func testCtx(t *testing.T, d time.Duration) (context.Context, context.CancelFunc) {
	t.Helper()
	return context.WithTimeout(context.Background(), d)
}

// twoNodes returns a listening server transport and a client transport
// connected over a mem pair, with the server Accept running in the
// background. Callers close both transports.
func twoNodes(t *testing.T, serverOpts, clientOpts Options) (*quicTransport, *quicTransport, *quicConn, *quicConn) {
	t.Helper()
	srvPC, cliPC := newMemPair("10.0.0.1:4242", "10.0.0.2:5000")
	srvCreds := newTestCredentials(t)
	cliCreds := newTestCredentials(t)
	if serverOpts.Credentials == nil {
		serverOpts.Credentials = srvCreds
	}
	if clientOpts.Credentials == nil {
		clientOpts.Credentials = cliCreds
	}
	serverOpts.PacketConn = srvPC
	clientOpts.PacketConn = cliPC
	server, err := New(serverOpts)
	if err != nil {
		t.Fatalf("new server transport: %v", err)
	}
	client, err := New(clientOpts)
	if err != nil {
		t.Fatalf("new client transport: %v", err)
	}
	if err := server.Listen(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 4242)); err != nil {
		t.Fatalf("server listen: %v", err)
	}
	accepted := make(chan Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		ctx, cancel := testCtx(t, 10*time.Second)
		defer cancel()
		c, err := server.Accept(ctx)
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- c
	}()
	ctx, cancel := testCtx(t, 10*time.Second)
	defer cancel()
	dialed, err := client.Dial(ctx, srvCreds.peer, []netip.AddrPort{
		netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 4242),
	})
	if err != nil {
		t.Fatalf("client dial: %v", err)
	}
	select {
	case err := <-acceptErr:
		t.Fatalf("server accept: %v", err)
		return nil, nil, nil, nil
	case c := <-accepted:
		return server, client, c.(*quicConn), dialed.(*quicConn)
	case <-time.After(10 * time.Second):
		t.Fatal("server accept timed out")
		return nil, nil, nil, nil
	}
}

// --- tests ---

func TestDialListenAcceptHandshake(t *testing.T) {
	server, client, srvConn, cliConn := twoNodes(t,
		Options{Version: "0.1.0", DeviceName: "server-node"},
		Options{Version: "0.1.0", DeviceName: "client-node"},
	)
	defer server.Close()
	defer client.Close()
	defer srvConn.Close()
	defer cliConn.Close()

	// Peer identities come from the TLS certificates, never the payload.
	if srvConn.RemotePeerID() != cliConn.LocalPeerID() {
		t.Fatalf("server remote peer %x != client local %x", srvConn.RemotePeerID(), cliConn.LocalPeerID())
	}
	if cliConn.RemotePeerID() != srvConn.LocalPeerID() {
		t.Fatalf("client remote peer %x != server local %x", cliConn.RemotePeerID(), srvConn.LocalPeerID())
	}
	// Capability exchange (G02): both sides see the defaults.
	for name, conn := range map[string]*quicConn{"server": srvConn, "client": cliConn} {
		caps := conn.PeerCaps()
		if caps["multipath"] != "app-agg-1" {
			t.Fatalf("%s: peer multipath cap = %q, want app-agg-1", name, caps["multipath"])
		}
		if caps["datagram"] != "1" {
			t.Fatalf("%s: peer datagram cap = %q, want 1", name, caps["datagram"])
		}
		if caps["files"] != "0" {
			t.Fatalf("%s: peer files cap = %q, want 0", name, caps["files"])
		}
		if !conn.PeerSupports("multipath") || !conn.PeerSupports("datagram") {
			t.Fatalf("%s: PeerSupports(multipath/datagram) false", name)
		}
		if conn.PeerSupports("files") {
			t.Fatalf("%s: PeerSupports(files) true, want false (explicit downgrade)", name)
		}
		if conn.PeerVersion() != "0.1.0" {
			t.Fatalf("%s: peer version = %q, want 0.1.0", name, conn.PeerVersion())
		}
	}
	if srvConn.PeerDeviceName() != "client-node" {
		t.Fatalf("server saw device name %q, want client-node", srvConn.PeerDeviceName())
	}
	if cliConn.PeerDeviceName() != "server-node" {
		t.Fatalf("client saw device name %q, want server-node", cliConn.PeerDeviceName())
	}
	// Paths: one direct path each, handshake RTT seeded, score in range.
	for name, conn := range map[string]*quicConn{"server": srvConn, "client": cliConn} {
		paths := conn.Paths()
		if len(paths) != 1 {
			t.Fatalf("%s: %d paths, want 1", name, len(paths))
		}
		p := paths[0]
		if p.Via != core.PathDirect {
			t.Fatalf("%s: via = %v, want direct", name, p.Via)
		}
		if p.RTT <= 0 {
			t.Fatalf("%s: RTT not seeded (%v)", name, p.RTT)
		}
		if p.Score <= 0 || p.Score > 100 {
			t.Fatalf("%s: score %v out of (0,100]", name, p.Score)
		}
	}
	// Datagrams are negotiated both ways.
	if !cliConn.ConnectionState().SupportsDatagrams || !srvConn.ConnectionState().SupportsDatagrams {
		t.Fatal("datagram support not negotiated")
	}
	if cliConn.ConnectionState().TLS.NegotiatedProtocol != ALPN {
		t.Fatalf("ALPN = %q, want %q", cliConn.ConnectionState().TLS.NegotiatedProtocol, ALPN)
	}
}

func TestSingleSocketDialAndListen(t *testing.T) {
	// One transport both listens and dials over its single socket (the
	// daemon's normal shape): A<->B over one mem pair, both directions.
	aPC, bPC := newMemPair("10.0.0.1:4242", "10.0.0.2:4242")
	aCreds, bCreds := newTestCredentials(t), newTestCredentials(t)
	a, err := New(Options{Credentials: aCreds, PacketConn: aPC})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := New(Options{Credentials: bCreds, PacketConn: bPC})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	addrA := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 4242)
	addrB := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 2}), 4242)
	if err := a.Listen(addrA); err != nil {
		t.Fatalf("A listen: %v", err)
	}
	if err := b.Listen(addrB); err != nil {
		t.Fatalf("B listen: %v", err)
	}
	// A dials B; B accepts.
	bAccepted := make(chan Conn, 1)
	go func() {
		ctx, cancel := testCtx(t, 10*time.Second)
		defer cancel()
		c, err := b.Accept(ctx)
		if err == nil {
			bAccepted <- c
		}
	}()
	ctx, cancel := testCtx(t, 10*time.Second)
	defer cancel()
	ab, err := a.Dial(ctx, bCreds.peer, []netip.AddrPort{addrB})
	if err != nil {
		t.Fatalf("A dial B: %v", err)
	}
	defer ab.Close()
	select {
	case c := <-bAccepted:
		defer c.Close()
		if c.(*quicConn).RemotePeerID() != aCreds.peer {
			t.Fatalf("B accepted wrong peer %x", c.(*quicConn).RemotePeerID())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("B accept timed out")
	}
	// B dials A over the same socket it already listens on.
	aAccepted := make(chan Conn, 1)
	go func() {
		ctx, cancel := testCtx(t, 10*time.Second)
		defer cancel()
		c, err := a.Accept(ctx)
		if err == nil {
			aAccepted <- c
		}
	}()
	ctx2, cancel2 := testCtx(t, 10*time.Second)
	defer cancel2()
	ba, err := b.Dial(ctx2, aCreds.peer, []netip.AddrPort{addrA})
	if err != nil {
		t.Fatalf("B dial A: %v", err)
	}
	defer ba.Close()
	select {
	case c := <-aAccepted:
		defer c.Close()
		if c.(*quicConn).RemotePeerID() != bCreds.peer {
			t.Fatalf("A accepted wrong peer %x", c.(*quicConn).RemotePeerID())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("A accept timed out")
	}
}

func TestStreamKindRoundTrip(t *testing.T) {
	server, client, srvConn, cliConn := twoNodes(t, Options{}, Options{})
	defer server.Close()
	defer client.Close()
	defer srvConn.Close()
	defer cliConn.Close()

	st, err := cliConn.OpenStream(StreamTerminal)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer st.Close()
	// The caller writes the kind byte as the stream's first byte
	// (M6-aligned convention): OpenStream does not write it.
	if _, err := st.Write([]byte{byte(StreamTerminal)}); err != nil {
		t.Fatalf("write kind: %v", err)
	}
	if _, err := st.Write([]byte("hello-terminal\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	ctx, cancel := testCtx(t, 5*time.Second)
	defer cancel()
	srvSt, err := srvConn.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("accept stream: %v", err)
	}
	defer srvSt.Close()
	// The caller reads the first byte to dispatch: AcceptStream returns
	// the stream with the kind byte still to read.
	var kb [1]byte
	if _, err := io.ReadFull(srvSt, kb[:]); err != nil {
		t.Fatalf("read kind: %v", err)
	}
	if StreamKind(kb[0]) != StreamTerminal {
		t.Fatalf("accepted kind = 0x%02x, want terminal (0x02)", kb[0])
	}
	buf := make([]byte, 64)
	n, err := srvSt.Read(buf)
	if err != nil && err != io.EOF {
		t.Fatalf("server read: %v", err)
	}
	if string(buf[:n]) != "hello-terminal\n" {
		t.Fatalf("server got %q", buf[:n])
	}
	if _, err := srvSt.Write([]byte("echo:hello-terminal\n")); err != nil {
		t.Fatalf("server write: %v", err)
	}
	n, err = st.Read(buf)
	if err != nil && err != io.EOF {
		t.Fatalf("client read: %v", err)
	}
	if string(buf[:n]) != "echo:hello-terminal\n" {
		t.Fatalf("client got %q", buf[:n])
	}
}

func TestDatagramRoundTrip(t *testing.T) {
	server, client, srvConn, cliConn := twoNodes(t, Options{}, Options{})
	defer server.Close()
	defer client.Close()
	defer srvConn.Close()
	defer cliConn.Close()

	if err := cliConn.SendDatagram([]byte("dg-hello")); err != nil {
		t.Fatalf("send datagram: %v", err)
	}
	ctx, cancel := testCtx(t, 5*time.Second)
	defer cancel()
	dg, err := srvConn.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatalf("receive datagram: %v", err)
	}
	if string(dg) != "dg-hello" {
		t.Fatalf("server got datagram %q", dg)
	}
	if err := srvConn.SendDatagram([]byte("dg-back")); err != nil {
		t.Fatalf("server send datagram: %v", err)
	}
	dg, err = cliConn.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatalf("client receive datagram: %v", err)
	}
	if string(dg) != "dg-back" {
		t.Fatalf("client got datagram %q", dg)
	}
}

func TestWrongPeerIDRejected(t *testing.T) {
	srvPC, cliPC := newMemPair("10.0.0.1:4242", "10.0.0.2:5000")
	srvCreds := newTestCredentials(t)
	cliCreds := newTestCredentials(t)
	otherCreds := newTestCredentials(t) // the peer the client expects (not the server)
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
	if err := server.Listen(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 4242)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := testCtx(t, 10*time.Second)
	defer cancel()
	_, err = client.Dial(ctx, otherCreds.peer, []netip.AddrPort{
		netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 4242),
	})
	if err == nil {
		t.Fatal("dial succeeded against a server whose certificate PeerID differs from the expected peer")
	}
	if !strings.Contains(err.Error(), "PeerID") {
		t.Fatalf("error %v does not mention PeerID binding", err)
	}
}

func TestRevokedPeerHandshakeRejected(t *testing.T) {
	// I4, legacy 5: a server whose Revoked callback names the client
	// refuses the QUIC handshake itself — no TLS session, no accepted
	// connection. Before this fix the handshake completed and only
	// stream service was withheld (handleConn), so a dial-only probe
	// (the doctor's peer-dial check) could not tell a revoked peer
	// from a reachable one.
	srvPC, cliPC := newMemPair("10.0.0.1:4242", "10.0.0.2:5000")
	srvCreds := newTestCredentials(t)
	cliCreds := newTestCredentials(t)
	server, err := New(Options{Credentials: srvCreds, PacketConn: srvPC,
		Revoked: func(p core.PeerID) bool { return p == cliCreds.peer }})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := New(Options{Credentials: cliCreds, PacketConn: cliPC})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := server.Listen(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 4242)); err != nil {
		t.Fatal(err)
	}
	accepted := make(chan Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		ctx, cancel := testCtx(t, 10*time.Second)
		defer cancel()
		c, err := server.Accept(ctx)
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- c
	}()
	ctx, cancel := testCtx(t, 10*time.Second)
	defer cancel()
	_, err = client.Dial(ctx, srvCreds.peer, []netip.AddrPort{
		netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 4242),
	})
	if err == nil {
		t.Fatal("dial succeeded against a server that revoked the client")
	}
	// NOTE: the error the dialer sees cannot name the revocation —
	// TLS alerts carry no reason string, so the peer only learns
	// its certificate was refused ("bad certificate"). The
	// revocation-naming error is the dial-side fail-fast
	// (TestDialRefusesLocallyRevokedPeer), which fires whenever the
	// dialer's own store knows the revocation — the doctor's case.
	// What this test proves is the enforcement: the handshake fails
	// and the server accepts nothing.
	if !strings.Contains(err.Error(), "handshake") {
		t.Fatalf("dial error %v does not look like a handshake failure", err)
	}
	// The server must not have accepted a connection from the
	// revoked peer: the handshake failed before Accept could return
	// one. Either the accept reports the refused handshake, or
	// nothing arrives at all.
	select {
	case c := <-accepted:
		c.Close()
		t.Fatal("server accepted a connection from a revoked peer")
	case <-acceptErr:
	case <-time.After(2 * time.Second):
	}
}

// TestRevokedCallbackFalseAllowsHandshake: a Revoked callback that
// returns false for the peer must not disturb a normal handshake —
// the callback is an enforcement hook, not a second membership check.
func TestRevokedCallbackFalseAllowsHandshake(t *testing.T) {
	srvPC, cliPC := newMemPair("10.0.0.1:4242", "10.0.0.2:5000")
	srvCreds := newTestCredentials(t)
	cliCreds := newTestCredentials(t)
	server, err := New(Options{Credentials: srvCreds, PacketConn: srvPC,
		Revoked: func(p core.PeerID) bool { return false }})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := New(Options{Credentials: cliCreds, PacketConn: cliPC})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := server.Listen(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 4242)); err != nil {
		t.Fatal(err)
	}
	accepted := make(chan Conn, 1)
	go func() {
		ctx, cancel := testCtx(t, 10*time.Second)
		defer cancel()
		c, err := server.Accept(ctx)
		if err == nil {
			accepted <- c
		}
	}()
	ctx, cancel := testCtx(t, 10*time.Second)
	defer cancel()
	conn, err := client.Dial(ctx, srvCreds.peer, []netip.AddrPort{
		netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 4242),
	})
	if err != nil {
		t.Fatalf("dial with a false Revoked callback: %v", err)
	}
	defer conn.Close()
	select {
	case c := <-accepted:
		c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("server did not accept the connection")
	}
}

// TestDialRefusesLocallyRevokedPeer: the dial side fails fast — before
// any network attempt — when the expected peer is locally revoked. No
// server is listening at all here: without the fail-fast the dial
// would fail with "all addresses failed", with it the error names the
// revocation.
func TestDialRefusesLocallyRevokedPeer(t *testing.T) {
	_, cliPC := newMemPair("10.0.0.1:4242", "10.0.0.2:5000")
	cliCreds := newTestCredentials(t)
	srvCreds := newTestCredentials(t)
	client, err := New(Options{Credentials: cliCreds, PacketConn: cliPC,
		Revoked: func(p core.PeerID) bool { return p == srvCreds.peer }})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := testCtx(t, 10*time.Second)
	defer cancel()
	_, err = client.Dial(ctx, srvCreds.peer, []netip.AddrPort{
		netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 4242),
	})
	if err == nil {
		t.Fatal("dial succeeded against a locally revoked peer")
	}
	if !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("dial error %v does not mention revocation", err)
	}
	if strings.Contains(err.Error(), "all 1 addresses failed") {
		t.Fatalf("dial error %v looks like a network failure, not the fail-fast", err)
	}
}

func TestDialZeroPeerIDLearnsPeer(t *testing.T) {
	// Join mode (M6): the dialer does not know the manager's PeerID yet.
	// A zero PeerID accepts any ed25519 certificate and the actual peer
	// is learned from it.
	srvPC, cliPC := newMemPair("10.0.0.1:4242", "10.0.0.2:5000")
	srvCreds := newTestCredentials(t)
	cliCreds := newTestCredentials(t)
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
	if err := server.Listen(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 4242)); err != nil {
		t.Fatal(err)
	}
	accepted := make(chan Conn, 1)
	go func() {
		ctx, cancel := testCtx(t, 10*time.Second)
		defer cancel()
		c, err := server.Accept(ctx)
		if err == nil {
			accepted <- c
		}
	}()
	ctx, cancel := testCtx(t, 10*time.Second)
	defer cancel()
	conn, err := client.Dial(ctx, core.PeerID{}, []netip.AddrPort{
		netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 4242),
	})
	if err != nil {
		t.Fatalf("zero-peer dial: %v", err)
	}
	defer conn.Close()
	if conn.(*quicConn).RemotePeerID() != srvCreds.peer {
		t.Fatalf("learned peer %x, want server %x", conn.(*quicConn).RemotePeerID(), srvCreds.peer)
	}
	// The server side still authenticated the client's certificate.
	select {
	case c := <-accepted:
		defer c.Close()
		if c.(*quicConn).RemotePeerID() != cliCreds.peer {
			t.Fatalf("server saw peer %x, want client %x", c.(*quicConn).RemotePeerID(), cliCreds.peer)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server accept timed out")
	}
}

func TestServerRejectsNonEd25519Client(t *testing.T) {
	// TLS 1.3 asymmetry (verified by experiment 2026-12-09): the client
	// considers its handshake complete when it sees the server Finished,
	// which precedes server-side validation of the CLIENT certificate.
	// The server's VerifyPeerCertificate DOES fire and reject (the
	// callback was observed returning an error), but a raw Dial may still
	// report success — the server then destroys the connection. So assert
	// the effective property: the server never yields the connection to
	// the application, and the client's connection is killed promptly.
	srvPC, cliPC := newMemPair("10.0.0.1:4242", "10.0.0.2:5000")
	srvCreds := newTestCredentials(t)
	server, err := New(Options{Credentials: srvCreds, PacketConn: srvPC})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := server.Listen(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 4242)); err != nil {
		t.Fatal(err)
	}
	accepted := make(chan Conn, 1)
	go func() {
		ctx, cancel := testCtx(t, 8*time.Second)
		defer cancel()
		c, err := server.Accept(ctx)
		if err == nil {
			accepted <- c
		}
	}()
	rsaCert := testRSACert(t)
	cliTr := &quic.Transport{Conn: cliPC}
	defer cliTr.Close()
	cliTLS := &tls.Config{
		Certificates:       []tls.Certificate{rsaCert},
		NextProtos:         []string{ALPN},
		InsecureSkipVerify: true,
	}
	ctx, cancel := testCtx(t, 10*time.Second)
	defer cancel()
	qc, err := cliTr.Dial(ctx, srvPC.LocalAddr(), cliTLS, &quic.Config{EnableDatagrams: true})
	if err == nil {
		// Dial may report success (TLS 1.3 asymmetry); the server must
		// have killed the connection promptly afterwards.
		select {
		case <-qc.Context().Done():
			// expected: server destroyed the conn after rejecting the cert
		case <-time.After(5 * time.Second):
			t.Fatal("server did not kill the connection to a non-ed25519 client")
		}
	}
	// And the server must never yield the connection to the application.
	select {
	case c := <-accepted:
		t.Fatalf("server yielded a connection to a non-ed25519 client: %x", c.(*quicConn).RemotePeerID())
	case <-time.After(3 * time.Second):
		// expected: Accept never yields it
	}
}

// testRSACert builds a self-signed RSA certificate (no ed25519 PeerID).
func testRSACert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "rsa-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create RSA certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse RSA certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func TestDialAllAddressesFail(t *testing.T) {
	cliPC, _ := newMemPair("10.0.0.2:5000", "10.0.0.9:9999")
	cliCreds := newTestCredentials(t)
	otherCreds := newTestCredentials(t)
	client, err := New(Options{Credentials: cliCreds, PacketConn: cliPC})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	// No listener anywhere: both addresses must be attempted and both
	// failures reported.
	addrs := []netip.AddrPort{
		netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 4242),
		netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 3}), 4243),
	}
	ctx, cancel := testCtx(t, 5*time.Second)
	defer cancel()
	_, err = client.Dial(ctx, otherCreds.peer, addrs)
	if err == nil {
		t.Fatal("dial succeeded with no listener")
	}
	for _, ap := range addrs {
		if !strings.Contains(err.Error(), ap.String()) {
			t.Fatalf("error %v does not list attempted address %s", err, ap)
		}
	}
}

func TestHandshakeTimeout(t *testing.T) {
	// Server accepts the QUIC connection but never runs the app-level
	// handshake: the client's Handshake exchange must time out instead of
	// hanging. Raw quic listener on the server side.
	srvPC, cliPC := newMemPair("10.0.0.1:4242", "10.0.0.2:5000")
	srvCreds := newTestCredentials(t)
	cliCreds := newTestCredentials(t)
	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{mustCert(t, srvCreds)},
		NextProtos:   []string{ALPN},
		ClientAuth:   tls.RequireAnyClientCert,
		// InsecureSkipVerify: the raw server must actually COMPLETE the
		// QUIC handshake (a real M1 server sets this too — chain
		// verification is replaced by the PeerID binding). Without it
		// the self-signed client cert fails chain verification and the
		// scenario under test (QUIC up, app handshake silent) never
		// happens.
		InsecureSkipVerify: true,
	}
	srvTr := &quic.Transport{Conn: srvPC}
	ln, err := srvTr.Listen(serverTLS, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatalf("raw listen: %v", err)
	}
	defer ln.Close()
	defer srvTr.Close()
	accepted := make(chan *quic.Conn, 1)
	go func() {
		c, err := ln.Accept(context.Background())
		if err == nil {
			accepted <- c
		}
	}()
	client, err := New(Options{
		Credentials:      cliCreds,
		PacketConn:       cliPC,
		HandshakeTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := testCtx(t, 10*time.Second)
	defer cancel()
	_, err = client.Dial(ctx, srvCreds.peer, []netip.AddrPort{
		netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 4242),
	})
	if err == nil {
		t.Fatal("dial succeeded without a handshake reply")
	}
	if !strings.Contains(err.Error(), "handshake") {
		t.Fatalf("error %v does not mention handshake", err)
	}
	select {
	case c := <-accepted:
		c.CloseWithError(0, "test done")
	case <-time.After(5 * time.Second):
		t.Fatal("raw server never accepted the connection")
	}
}

func TestZeroRTTDefaultOff(t *testing.T) {
	creds := newTestCredentials(t)
	tr, err := New(Options{Credentials: creds})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	if tr.quicConfig().Allow0RTT {
		t.Fatal("0-RTT is on by default; it must be off")
	}
	tr2, err := New(Options{Credentials: creds, Allow0RTT: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tr2.Close()
	if !tr2.quicConfig().Allow0RTT {
		t.Fatal("Allow0RTT=true did not enable the 0-RTT switch")
	}
	if !tr.quicConfig().EnableDatagrams {
		t.Fatal("datagrams must always be enabled")
	}
}

func TestFrameCodec(t *testing.T) {
	hs := &nexusv1.Handshake{
		Caps:       map[string]string{"multipath": "app-agg-1", "files": "0"},
		Version:    "0.1.0",
		DeviceName: "codec-node",
	}
	// Round-trip through a pipe.
	pr, pw := io.Pipe()
	go func() {
		_ = writeFrame(pw, hs)
		_ = pw.Close()
	}()
	var got nexusv1.Handshake
	if err := readFrame(pr, &got, maxFrameSize); err != nil {
		t.Fatalf("read frame: %v", err)
	}
	if got.GetVersion() != "0.1.0" || got.GetDeviceName() != "codec-node" || got.GetCaps()["multipath"] != "app-agg-1" {
		t.Fatalf("round-trip mismatch: %+v", &got)
	}
	// Oversize frame rejected.
	oversize := make([]byte, maxFrameSize+1)
	for i := range oversize {
		oversize[i] = 'x'
	}
	big := &nexusv1.Handshake{Version: string(oversize)}
	pr2, pw2 := io.Pipe()
	go func() {
		_ = writeFrame(pw2, big)
		_ = pw2.Close()
	}()
	var got2 nexusv1.Handshake
	if err := readFrame(pr2, &got2, maxFrameSize); err == nil {
		t.Fatal("oversize frame was accepted")
	}
}

func TestCustomCapsDowngrade(t *testing.T) {
	// A peer advertising files=1 is seen as supporting files; the
	// default peer (files=0) is not. Capability absence is a downgrade,
	// never silent support.
	server, client, srvConn, cliConn := twoNodes(t,
		Options{LocalCaps: core.CapabilitySet{"multipath": "app-agg-1", "datagram": "1", "files": "1"}},
		Options{},
	)
	defer server.Close()
	defer client.Close()
	defer srvConn.Close()
	defer cliConn.Close()
	if !cliConn.PeerSupports("files") {
		t.Fatal("client should see server supporting files=1")
	}
	if v, ok := cliConn.PeerCapVersion("files"); !ok || v != "1" {
		t.Fatalf("client files cap = %q (ok=%v), want 1", v, ok)
	}
	if _, ok := srvConn.PeerCapVersion("nonexistent-cap"); ok {
		t.Fatal("server saw a capability the client never advertised")
	}
}

func mustCert(t *testing.T, c *testCredentials) tls.Certificate {
	t.Helper()
	cert, err := c.Certificate()
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	return cert
}

func TestDialParallelSkipsBlackhole(t *testing.T) {
	// Regression (review m2 + acceptance m2): sequential dial with a
	// fair-share budget gave the first of 8 addresses 375ms of a 3s
	// budget — less than one QUIC+app handshake over a relay path —
	// and xc→NU burned 764ms on two unreachable addresses before the
	// mesh path (~13ms) was tried. Parallel dial must answer in one
	// handshake time no matter how many blackholes precede the
	// reachable address.
	//
	// The blackhole needs the routed network: a plain mem pair delivers
	// packets to its peer whatever the destination address, so a
	// "blackhole" address would still reach the server.
	network := newMemNetwork()
	srvPC := network.newConn("10.0.0.1:4242")
	cliPC := network.newConn("10.0.0.2:5000")
	srvCreds := newTestCredentials(t)
	cliCreds := newTestCredentials(t)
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
	serverAddr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 4242)
	if err := server.Listen(serverAddr); err != nil {
		t.Fatal(err)
	}
	accepted := make(chan Conn, 1)
	go func() {
		ctx, cancel := testCtx(t, 10*time.Second)
		defer cancel()
		c, err := server.Accept(ctx)
		if err == nil {
			accepted <- c
		}
	}()
	blackhole := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 9}), 9999)
	ctx, cancel := testCtx(t, 10*time.Second)
	defer cancel()
	start := time.Now()
	conn, err := client.Dial(ctx, srvCreds.peer, []netip.AddrPort{blackhole, serverAddr})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("dial with blackhole first address: %v", err)
	}
	defer conn.Close()
	if conn.(*quicConn).RemotePeerID() != srvCreds.peer {
		t.Fatalf("dialed peer %x, want server %x", conn.(*quicConn).RemotePeerID(), srvCreds.peer)
	}
	// Sequential dial would burn the whole 10s context (or 5s
	// fair-share slice) on the blackhole before trying the server;
	// parallel dial answers in one handshake time. 3s leaves ample
	// headroom for -race / loaded CI.
	if elapsed > 3*time.Second {
		t.Fatalf("parallel dial took %v, want < 3s (blackhole must not serialize the dial)", elapsed)
	}
	select {
	case c := <-accepted:
		defer c.Close()
		if c.(*quicConn).RemotePeerID() != cliCreds.peer {
			t.Fatalf("server accepted wrong peer %x", c.(*quicConn).RemotePeerID())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server never accepted the connection")
	}
	// No second connection arrives from the blackhole attempt: its
	// packets were dropped, never answered.
	ctx2, cancel2 := testCtx(t, 500*time.Millisecond)
	defer cancel2()
	if _, err := server.Accept(ctx2); err == nil {
		t.Fatal("server accepted a second connection; the blackhole attempt leaked one")
	}
}

type acceptOutcome struct {
	conn Conn
	err  error
}

func TestDialParallelLoserConnClosed(t *testing.T) {
	// Two reachable servers, one dial: the first fully-established
	// connection wins and the loser — which also completed its QUIC
	// + app handshake — must be closed, never leaked.
	//
	// Zero-PeerID (join) dial: both servers carry different PeerIDs,
	// so a dial expecting one of them would fail the other on the
	// TLS binding before any connection could be established.
	network := newMemNetwork()
	aPC := network.newConn("10.0.0.1:4242")
	bPC := network.newConn("10.0.0.3:4243")
	cliPC := network.newConn("10.0.0.2:5000")
	aCreds, bCreds, cliCreds := newTestCredentials(t), newTestCredentials(t), newTestCredentials(t)
	newServer := func(creds *testCredentials, pc *routedMemConn, addr netip.AddrPort) *quicTransport {
		t.Helper()
		srv, err := New(Options{Credentials: creds, PacketConn: pc})
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Listen(addr); err != nil {
			t.Fatal(err)
		}
		return srv
	}
	addrA := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 4242)
	addrB := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 3}), 4243)
	serverA := newServer(aCreds, aPC, addrA)
	defer serverA.Close()
	serverB := newServer(bCreds, bPC, addrB)
	defer serverB.Close()
	acceptA := make(chan acceptOutcome, 1)
	acceptB := make(chan acceptOutcome, 1)
	for _, srv := range []struct {
		tr *quicTransport
		ch chan acceptOutcome
	}{{serverA, acceptA}, {serverB, acceptB}} {
		go func(tr *quicTransport, ch chan acceptOutcome) {
			// Short Accept budget on purpose: a loser the client closes
			// before this server even accepts it never yields a
			// connection, so the outcome only arrives when this ctx
			// expires — and it must expire inside the 5s collection
			// wait below, or the test flakes. The winner's handshake
			// completes in milliseconds on the memory network, so 3s
			// is ample.
			ctx, cancel := testCtx(t, 3*time.Second)
			defer cancel()
			c, err := tr.Accept(ctx)
			ch <- acceptOutcome{conn: c, err: err}
		}(srv.tr, srv.ch)
	}
	client, err := New(Options{Credentials: cliCreds, PacketConn: cliPC})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := testCtx(t, 10*time.Second)
	defer cancel()
	conn, err := client.Dial(ctx, core.PeerID{}, []netip.AddrPort{addrA, addrB})
	if err != nil {
		t.Fatalf("parallel dial to two servers: %v", err)
	}
	defer conn.Close()
	winner := conn.(*quicConn).RemotePeerID()
	if winner != aCreds.peer && winner != bCreds.peer {
		t.Fatalf("dialed peer %x, want one of the two servers", winner)
	}
	// Both servers saw an attempt (each yields a conn, or an Accept
	// error if the client closed the loser before its app handshake
	// finished). Collect both outcomes.
	outcomes := make([]acceptOutcome, 0, 2)
	for _, ch := range []chan acceptOutcome{acceptA, acceptB} {
		select {
		case o := <-ch:
			outcomes = append(outcomes, o)
		case <-time.After(5 * time.Second):
			t.Fatal("a server never reported its accept outcome")
		}
	}
	// Give the loser a moment to be closed, then exactly one
	// server-side connection may still be open — and it must be the
	// winner's side (its local peer is the peer the client dialed).
	time.Sleep(time.Second)
	open := 0
	for _, o := range outcomes {
		if o.conn == nil {
			continue
		}
		defer o.conn.Close()
		select {
		case <-o.conn.(*quicConn).qc.Context().Done():
			// closed: the losing side, as required
		default:
			open++
			if o.conn.(*quicConn).LocalPeerID() != winner {
				t.Fatalf("open server-side conn belongs to %x, want winner %x", o.conn.(*quicConn).LocalPeerID(), winner)
			}
		}
	}
	if open != 1 {
		t.Fatalf("%d server-side connections still open, want exactly 1 (the winner); the loser leaked", open)
	}
	select {
	case <-conn.(*quicConn).qc.Context().Done():
		t.Fatal("winner connection closed")
	default:
	}
}

// TestObserveConnectionEvents (M12): a successful dial/accept pair
// records exactly one outbound "ok" event on the dialer and one
// inbound "ok" event on the listener, both carrying the peer hex and
// a positive handshake RTT; a failed dial records one "failed" event.
func TestObserveConnectionEvents(t *testing.T) {
	srvRec := observe.NewRecorder(nil, 0)
	cliRec := observe.NewRecorder(nil, 0)
	server, client, srvConn, cliConn := twoNodes(t,
		Options{Version: "0.1.0", DeviceName: "server-node", Observe: srvRec},
		Options{Version: "0.1.0", DeviceName: "client-node", Observe: cliRec},
	)
	defer server.Close()
	defer client.Close()
	defer srvConn.Close()
	defer cliConn.Close()

	cliEvents := cliRec.EventsOf("connection")
	if len(cliEvents) != 1 {
		t.Fatalf("client recorded %d connection events, want 1", len(cliEvents))
	}
	cliEv, ok := cliEvents[0].Event.(observe.ConnectionEvent)
	if !ok {
		t.Fatalf("client event is %T, want ConnectionEvent", cliEvents[0].Event)
	}
	if cliEv.Direction != "out" || cliEv.Status != "ok" || cliEv.Kind != "quic-peer" {
		t.Fatalf("client event = %+v, want out/ok/quic-peer", cliEv)
	}
	if cliEv.Peer == "" || cliEv.RTTMs <= 0 || cliEv.RemoteAddr == "" {
		t.Fatalf("client event missing peer/rtt/addr: %+v", cliEv)
	}
	srvEvents := srvRec.EventsOf("connection")
	if len(srvEvents) != 1 {
		t.Fatalf("server recorded %d connection events, want 1", len(srvEvents))
	}
	srvEv := srvEvents[0].Event.(observe.ConnectionEvent)
	if srvEv.Direction != "in" || srvEv.Status != "ok" {
		t.Fatalf("server event = %+v, want in/ok", srvEv)
	}
	cliLocal := cliConn.LocalPeerID()
	srvLocal := srvConn.LocalPeerID()
	if srvEv.Peer != hex.EncodeToString(cliLocal[:]) {
		t.Fatalf("server peer %q != client local %q", srvEv.Peer, cliLocal)
	}
	if cliEv.Peer != hex.EncodeToString(srvLocal[:]) {
		t.Fatalf("client peer %q != server local %q", cliEv.Peer, srvLocal)
	}
}

func TestObserveFailedDial(t *testing.T) {
	cliPC, _ := newMemPair("10.0.0.2:5000", "10.0.0.9:9999")
	cliCreds := newTestCredentials(t)
	otherCreds := newTestCredentials(t)
	rec := observe.NewRecorder(nil, 0)
	client, err := New(Options{Credentials: cliCreds, PacketConn: cliPC, Observe: rec})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := testCtx(t, 5*time.Second)
	defer cancel()
	_, err = client.Dial(ctx, otherCreds.peer, []netip.AddrPort{
		netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 4242),
	})
	if err == nil {
		t.Fatal("dial succeeded with no listener")
	}
	events := rec.EventsOf("connection")
	if len(events) != 1 {
		t.Fatalf("recorded %d connection events, want 1 failed", len(events))
	}
	ev := events[0].Event.(observe.ConnectionEvent)
	if ev.Status != "failed" || ev.Error == "" {
		t.Fatalf("event = %+v, want failed with an error", ev)
	}
	if ev.Peer == "" {
		t.Fatalf("failed event has no peer: %+v", ev)
	}
}

// TestObserveFailedAccept (I5-A4, M-1): a client that completes the QUIC
// handshake and then aborts before the app handshake (a parallel-dial
// loser closed with "dial: superseded") must leave one inbound "failed"
// connection event on the listener, so the accept drain is observable
// in connections.jsonl — the 2026-12-09 storm analysis had to infer it
// from daemon.log lines. The mem pair delivers in order, so the client's
// Finished reaches the server before its CONNECTION_CLOSE: the server
// queues the connection and Accept fails in the app handshake. The test
// waits 100ms after the raw dial so the server's Accept goroutine
// dequeues first (I5-A4b): a CONNECTION_CLOSE that arrives before the
// dequeue makes quic-go drop the queued connection and Accept blocks
// until the context times out instead.
func TestObserveFailedAccept(t *testing.T) {
	srvPC, cliPC := newMemPair("10.0.0.1:4242", "10.0.0.2:5000")
	srvCreds := newTestCredentials(t)
	cliCreds := newTestCredentials(t)
	srvRec := observe.NewRecorder(nil, 0)
	server, err := New(Options{Version: "0.1.0", DeviceName: "server-node", Credentials: srvCreds, PacketConn: srvPC, Observe: srvRec})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := New(Options{Version: "0.1.0", DeviceName: "client-node", Credentials: cliCreds, PacketConn: cliPC})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	srvAddr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 4242)
	cliAddr := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 2}), 5000)
	if err := server.Listen(srvAddr); err != nil {
		t.Fatalf("server listen: %v", err)
	}
	// Bind the client's quic.Transport first (qt is created lazily by
	// Listen/Dial): the raw Dial below needs it, and Listen on the
	// client's own mem address is harmless here.
	if err := client.Listen(cliAddr); err != nil {
		t.Fatalf("client listen: %v", err)
	}
	acceptErr := make(chan error, 1)
	go func() {
		ctx, cancel := testCtx(t, 10*time.Second)
		defer cancel()
		_, err := server.Accept(ctx)
		acceptErr <- err
	}()
	// Raw QUIC dial (no app handshake), then abort like a losing
	// parallel-dial attempt.
	ctx, cancel := testCtx(t, 10*time.Second)
	defer cancel()
	tlsConf, err := client.clientTLSConfig(srvCreds.peer)
	if err != nil {
		t.Fatalf("client TLS config: %v", err)
	}
	qc, err := client.qt.Dial(ctx, net.UDPAddrFromAddrPort(srvAddr), tlsConf, client.quicConfig())
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	// I5-A4b: let the server's Accept goroutine dequeue the connection
	// before aborting it. quic-go drops a queued connection from its
	// accept queue when CONNECTION_CLOSE arrives before Accept dequeues
	// it, so closing immediately after Dial returns — especially under
	// -race, where the server goroutine is scheduled late — leaves
	// ln.Accept blocked until the context times out and records zero
	// events. The dequeue must happen first so the failure surfaces in
	// acceptHandshake, which is the path the observation covers.
	// There is no hook to observe the dequeue itself (it happens inside
	// ln.Accept, before any recorder call), so a short sleep is the
	// only way to order the two sides without touching product code;
	// 100ms is orders of magnitude above goroutine scheduling latency
	// even under -race, and the test still fails loudly (10s ctx
	// timeout, 0 events) if the ordering ever regresses.
	time.Sleep(100 * time.Millisecond)
	_ = qc.CloseWithError(0, "dial: superseded")
	select {
	case err := <-acceptErr:
		if err == nil {
			t.Fatal("server Accept succeeded after the client aborted mid-handshake")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server Accept did not return after the client aborted")
	}
	events := srvRec.EventsOf("connection")
	if len(events) != 1 {
		t.Fatalf("server recorded %d connection events, want 1 failed", len(events))
	}
	ev := events[0].Event.(observe.ConnectionEvent)
	if ev.Direction != "in" || ev.Status != "failed" || ev.Error == "" {
		t.Fatalf("event = %+v, want in/failed with an error", ev)
	}
	if ev.Peer == "" {
		t.Fatalf("failed accept event has no peer: %+v", ev)
	}
}
