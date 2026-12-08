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

func TestDialRelayMarksPath(t *testing.T) {
	// Marking only: the mem pair delivers packets directly (the peer IS
	// the target), so this verifies Via/Relay bookkeeping, not real UDP
	// relay forwarding — that needs real-machine I1 acceptance.
	srvPC, cliPC := newMemPair("10.0.0.1:4242", "10.0.0.2:5000")
	srvCreds := newTestCredentials(t)
	cliCreds := newTestCredentials(t)
	relayCreds := newTestCredentials(t)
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
	conn, err := client.DialRelay(ctx, srvCreds.peer, relayCreds.peer, []netip.AddrPort{
		netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 4242),
	})
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	defer conn.Close()
	paths := conn.Paths()
	if len(paths) != 1 || paths[0].Via != core.PathRelay {
		t.Fatalf("paths = %+v, want one relay path", paths)
	}
	if paths[0].Relay != relayCreds.peer {
		t.Fatalf("relay = %x, want %x", paths[0].Relay, relayCreds.peer)
	}
	select {
	case c := <-accepted:
		defer c.Close()
	case <-time.After(10 * time.Second):
		t.Fatal("server accept timed out")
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

func TestAttemptTimeoutFor(t *testing.T) {
	// Regression (live test 2026-12-09): the dial budget must be split
	// across candidate addresses; one unreachable address must not be
	// able to consume the whole budget and starve the reachable one.
	cases := []struct {
		remaining time.Duration
		left      int
		want      time.Duration
	}{
		{3 * time.Second, 8, 375 * time.Millisecond},
		{3 * time.Second, 1, 3 * time.Second},
		{30 * time.Second, 8, 3750 * time.Millisecond},
		{1 * time.Second, 3, 333333333 * time.Nanosecond},
	}
	for _, tc := range cases {
		if got := attemptTimeoutFor(tc.remaining, tc.left); got != tc.want {
			t.Errorf("attemptTimeoutFor(%v, %d) = %v, want %v", tc.remaining, tc.left, got, tc.want)
		}
	}
}
