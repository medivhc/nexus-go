package routing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/transport"
)

// fakeStreamConn is a relay.Conn over one net.Pipe end. The far end
// is served by a dispatcher (or by a test double) after consuming
// the kind byte, exactly like relay.Server.handleStream does.
type fakeStreamConn struct {
	stream net.Conn
	peer   core.PeerID
	paths  []core.Path
	closed bool
}

func (c *fakeStreamConn) OpenStream(kind transport.StreamKind) (relay.Stream, error) {
	if c.closed {
		return nil, errors.New("fake conn closed")
	}
	return c.stream, nil
}

func (c *fakeStreamConn) AcceptStream(ctx context.Context) (relay.Stream, error) {
	return nil, errors.New("fake conn: no inbound streams")
}

func (c *fakeStreamConn) PeerID() (core.PeerID, error) { return c.peer, nil }
func (c *fakeStreamConn) Paths() []core.Path           { return c.paths }

// Datagrams are not available on the single-pipe fake: the fake
// carries exactly one stream, like a relayed connection (see
// relayConn). Callers must get an explicit error, never silence.
func (c *fakeStreamConn) SendDatagram([]byte) error {
	return errors.New("fake conn: datagrams are not available on this fake connection")
}

func (c *fakeStreamConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return nil, errors.New("fake conn: datagrams are not available on this fake connection")
}
func (c *fakeStreamConn) Close() error {
	c.closed = true
	return c.stream.Close()
}

// fakeDialer fails direct dials (when failDirect) and serves relayed
// dials through dialVia (when set). Each relayed dial spawns the
// far-end handler on a fresh pipe pair.
type fakeDialer struct {
	failDirect bool
	viaErr     error
	// from is the requester identity the far-end handler sees (the
	// dispatcher checks it). Zero means "the dial target" (the old
	// behaviour, kept for callers that do not care).
	from  core.PeerID
	serve func(ctx context.Context, peer core.PeerID, far net.Conn)
	// dialed records every Conn handed out, so tests can assert the
	// client side closed the underlying connection (Mj4).
	dialed []*fakeStreamConn
}

func (f *fakeDialer) Dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (relay.Conn, error) {
	return f.dial(ctx, peer, f.failDirect)
}

func (f *fakeDialer) DialViaAny(ctx context.Context, target core.PeerID) (relay.Conn, relay.RelayCandidate, error) {
	if f.viaErr != nil {
		return nil, relay.RelayCandidate{}, f.viaErr
	}
	c, err := f.dial(ctx, target, false)
	if err != nil {
		return nil, relay.RelayCandidate{}, err
	}
	return c, relay.RelayCandidate{Peer: target}, nil
}

func (f *fakeDialer) dial(ctx context.Context, peer core.PeerID, fail bool) (relay.Conn, error) {
	if fail {
		return nil, errors.New("fake dial: direct unreachable (simulated)")
	}
	near, far := net.Pipe()
	if f.serve != nil {
		origin := f.from
		if origin == (core.PeerID{}) {
			origin = peer
		}
		go func() {
			// Consume the kind byte the client writes first, then
			// hand the stream to the far-end handler. The handler
			// runs with a background context, as in production:
			// the server side lives under the daemon's Serve ctx,
			// NOT under the dialer's (short-lived, cancelled on
			// DialService return) ctx — passing the dial ctx here
			// used to kill the pump the moment DialService
			// returned. The far end is closed when the handler
			// returns, as relay.Server.handleStream does.
			if _, err := relay.ReadKind(far); err != nil {
				far.Close()
				return
			}
			defer far.Close()
			f.serve(context.Background(), origin, far)
		}()
	}
	conn := &fakeStreamConn{
		stream: near,
		peer:   peer,
		paths:  []core.Path{{ID: "fake", Via: core.PathDirect}},
	}
	f.dialed = append(f.dialed, conn)
	return conn, nil
}

// startTCPEcho starts a loopback TCP echo server and returns its port.
func startTCPEcho(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// clientOpenService speaks the client half of the 0x03 wire over
// stream: header frame, then read the status frame. On success the
// caller owns the stream.
func clientOpenService(t *testing.T, stream io.ReadWriter, name string, port int, proto string) {
	t.Helper()
	hdr, err := json.Marshal(serviceHeader{Name: name, Port: port, Proto: proto})
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	if err := relay.WriteRawFrame(stream, hdr); err != nil {
		t.Fatalf("write header: %v", err)
	}
	if _, err := relay.ReadStatusFrame(stream); err != nil {
		t.Fatalf("read status: %v", err)
	}
}

func TestDispatcherTCPEcho(t *testing.T) {
	echoPort := startTCPEcho(t)
	member := testDevice(t, "member-box", "10.144.144.7:4433")
	s, self, _ := testStore(t, "svc-box", member)
	e := NewEngine(s.Dir(), s, self, nil)
	if err := e.Publish(core.Service{Name: "echo.svc-box.internal", Device: "svc-box", Proto: "tcp", Port: echoPort}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	d := &ServiceDispatcher{Engine: e}

	near, far := net.Pipe()
	done := make(chan error, 1)
	go func() {
		d.Handle(context.Background(), member.PeerID, far)
		done <- nil
	}()
	clientOpenService(t, near, "echo.svc-box.internal", echoPort, "tcp")
	if _, err := near.Write([]byte("hello-service")); err != nil {
		t.Fatalf("write to service: %v", err)
	}
	buf := make([]byte, 64)
	_ = near.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := near.Read(buf)
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf[:n]) != "hello-service" {
		t.Fatalf("echo = %q, want hello-service", buf[:n])
	}
	near.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("dispatcher did not return after stream close")
	}
}

func TestDispatcherRefusals(t *testing.T) {
	echoPort := startTCPEcho(t)
	member := testDevice(t, "member-box", "10.144.144.7:4433")
	s, self, _ := testStore(t, "svc-box", member)
	e := NewEngine(s.Dir(), s, self, nil)
	if err := e.Publish(core.Service{Name: "echo.svc-box.internal", Device: "svc-box", Proto: "tcp", Port: echoPort}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	d := &ServiceDispatcher{Engine: e}

	// One refusal case: open a stream, send the header, expect the
	// status frame to carry an error.
	refused := func(t *testing.T, peer core.PeerID, name string, port int, proto, want string) {
		t.Helper()
		near, far := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			d.Handle(context.Background(), peer, far)
		}()
		hdr, _ := json.Marshal(serviceHeader{Name: name, Port: port, Proto: proto})
		_ = near.SetDeadline(time.Now().Add(5 * time.Second))
		if err := relay.WriteRawFrame(near, hdr); err != nil {
			t.Fatalf("write header: %v", err)
		}
		_, err := relay.ReadStatusFrame(near)
		if err == nil {
			t.Fatalf("peer %x / %s: service accepted, want refusal (%s)", peer, name, want)
		}
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal = %v, want it to mention %q", err, want)
		}
		near.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("dispatcher did not return after refusal")
		}
	}

	// Unknown service on a member peer.
	refused(t, member.PeerID, "nope.svc-box.internal", echoPort, "tcp", "not published")
	// Wrong port for a published service.
	refused(t, member.PeerID, "echo.svc-box.internal", echoPort+1, "tcp", "published on port")
	// Wrong proto for a published service.
	refused(t, member.PeerID, "echo.svc-box.internal", echoPort, "udp", "published as tcp")
	// Non-member peer.
	stranger, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	refused(t, stranger, "echo.svc-box.internal", echoPort, "tcp", "not a roster member")
	// Revoked member.
	if err := s.Revoke(member.PeerID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	refused(t, member.PeerID, "echo.svc-box.internal", echoPort, "tcp", "revoked")
}

// fakePacketConn is an in-memory packetConn for the UDP pump: Writes
// land on written (the test reads them), Reads return packets the
// test injects via inject. It lets the UDP pump round-trip in the
// sandbox, where no real UDP reply can be delivered to any socket.
type fakePacketConn struct {
	written  chan []byte
	inject   chan []byte
	closed   chan struct{}
	deadline time.Time
}

func newFakePacketConn() *fakePacketConn {
	return &fakePacketConn{
		written: make(chan []byte, 16),
		inject:  make(chan []byte, 16),
		closed:  make(chan struct{}),
	}
}

func (c *fakePacketConn) Write(p []byte) (int, error) {
	select {
	case c.written <- append([]byte(nil), p...):
		return len(p), nil
	case <-c.closed:
		return 0, io.ErrClosedPipe
	}
}

func (c *fakePacketConn) Read(p []byte) (int, error) {
	select {
	case pkt := <-c.inject:
		return copy(p, pkt), nil
	case <-c.closed:
		return 0, io.ErrClosedPipe
	case <-time.After(500 * time.Millisecond):
		return 0, &fakeTimeoutError{}
	}
}

func (c *fakePacketConn) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return nil
}

func (c *fakePacketConn) SetReadDeadline(t time.Time) error {
	c.deadline = t
	return nil
}

type fakeTimeoutError struct{}

func (e *fakeTimeoutError) Error() string   { return "fake packet conn: read timeout" }
func (e *fakeTimeoutError) Timeout() bool   { return true }
func (e *fakeTimeoutError) Temporary() bool { return true }

// bindUDP binds a real UDP socket on 127.0.0.1:port and keeps it
// open until the test ends. Publish probes for a bound socket
// (legacy 15), so tests that publish a UDP service must hold one —
// the dispatcher itself still uses its fake packet conn.
func bindUDP(t *testing.T, port int) {
	t.Helper()
	pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("listen udp %d: %v", port, err)
	}
	t.Cleanup(func() { pc.Close() })
}

// TestDispatcherUDP drives the UDP pump end to end through the fake
// packet conn: one framed packet in becomes one datagram out, and one
// injected datagram becomes one framed packet back. Packet boundaries
// are preserved both ways.
func TestDispatcherUDP(t *testing.T) {
	member := testDevice(t, "member-box", "10.144.144.7:4433")
	s, self, _ := testStore(t, "svc-box", member)
	e := NewEngine(s.Dir(), s, self, nil)
	bindUDP(t, 9999)
	if err := e.Publish(core.Service{Name: "echo.svc-box.internal", Device: "svc-box", Proto: "udp", Port: 9999}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	udp := newFakePacketConn()
	d := &ServiceDispatcher{Engine: e, DialUDP: func(port int) (packetConn, error) {
		if port != 9999 {
			return nil, fmt.Errorf("fake packet conn: unexpected port %d", port)
		}
		return udp, nil
	}}

	near, far := net.Pipe()
	defer near.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.Handle(context.Background(), member.PeerID, far)
	}()
	clientOpenService(t, near, "echo.svc-box.internal", 9999, "udp")
	_ = near.SetDeadline(time.Now().Add(5 * time.Second))

	// Client -> service: one framed packet becomes one datagram.
	if err := relay.WriteRawFrame(near, []byte("ping-udp")); err != nil {
		t.Fatalf("write packet: %v", err)
	}
	select {
	case got := <-udp.written:
		if string(got) != "ping-udp" {
			t.Fatalf("datagram out = %q, want ping-udp", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no datagram reached the UDP service")
	}
	// Service -> client: one injected datagram becomes one frame.
	udp.inject <- []byte("pong-udp")
	pkt, err := relay.ReadRawFrame(near)
	if err != nil {
		t.Fatalf("read packet: %v", err)
	}
	if string(pkt) != "pong-udp" {
		t.Fatalf("frame back = %q, want pong-udp", pkt)
	}
	near.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("dispatcher did not return after stream close")
	}
}

// TestDispatcherUDPRealSocket proves the frame -> real datagram
// direction with a real UDP listener: a framed packet on the service
// stream is delivered as a datagram to the published port. (The
// reply direction cannot be tested with real sockets in the sandbox:
// loopback UDP replies are never delivered there, verified
// 2026-12-09 — TestDispatcherUDP above covers the return path
// through the fake packet conn.)
func TestDispatcherUDPRealSocket(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port

	member := testDevice(t, "member-box", "10.144.144.7:4433")
	s, self, _ := testStore(t, "svc-box", member)
	e := NewEngine(s.Dir(), s, self, nil)
	if err := e.Publish(core.Service{Name: "echo.svc-box.internal", Device: "svc-box", Proto: "udp", Port: port}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	d := &ServiceDispatcher{Engine: e}

	near, far := net.Pipe()
	defer near.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.Handle(context.Background(), member.PeerID, far)
	}()
	clientOpenService(t, near, "echo.svc-box.internal", port, "udp")
	_ = near.SetDeadline(time.Now().Add(5 * time.Second))
	if err := relay.WriteRawFrame(near, []byte("real-datagram")); err != nil {
		t.Fatalf("write packet: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1024)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("UDP listener got nothing: %v", err)
	}
	if string(buf[:n]) != "real-datagram" {
		t.Fatalf("datagram = %q, want real-datagram", buf[:n])
	}
	near.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("dispatcher did not return after stream close")
	}
}

// TestDialServiceRelayFallback is the memory test for "direct fails,
// service access falls back to relay": the fake dialer refuses every
// direct dial and serves the relayed dial through a dispatcher on
// the far end. Bytes must still flow to the target's local service.
func TestDialServiceRelayFallback(t *testing.T) {
	echoPort := startTCPEcho(t)
	// Two engines sharing one roster: client (a-box) and target
	// (b-box). Each has its own store dir so their service
	// registries are independent — the target is the only one that
	// publishes.
	targetDev := testDevice(t, "b-box", "10.144.144.8:4433")
	targetDev.Caps = core.CapabilitySet{"relay": "1"}
	clientStore, clientSelf, _ := testStore(t, "a-box", targetDev)
	targetStore, targetSelf, _ := testStore(t, "b-box")
	// The target's roster must also know a-box (as a member) or its
	// dispatcher refuses the stream. Rebuild its roster entries:
	// targetStore already has b-box (self); add a-box.
	clientDev := core.Device{PeerID: clientSelf, Name: "a-box", Version: "0.1.0", Addrs: []netip.AddrPort{netip.MustParseAddrPort("10.144.144.9:4433")}}
	_ = targetSelf
	// Sign a-box into the target's roster using the target store's
	// root (each testStore made its own root, so sign with the
	// target store's root).
	targetRoot, err := targetStore.Root()
	if err != nil {
		t.Fatalf("target Root: %v", err)
	}
	sig, err := identity.SignDevice(targetRoot, clientDev)
	if err != nil {
		t.Fatalf("SignDevice a-box: %v", err)
	}
	if err := targetStore.AddDevice(clientDev, sig); err != nil {
		t.Fatalf("AddDevice a-box to target roster: %v", err)
	}

	targetEngine := NewEngine(targetStore.Dir(), targetStore, targetSelf, nil)
	if err := targetEngine.Publish(core.Service{Name: "echo.b-box.internal", Device: "b-box", Proto: "tcp", Port: echoPort}); err != nil {
		t.Fatalf("Publish on target: %v", err)
	}
	targetDispatcher := &ServiceDispatcher{Engine: targetEngine}

	dialer := &fakeDialer{
		failDirect: true, // every direct dial fails: force the relay path
		from:       clientSelf,
		serve: func(ctx context.Context, peer core.PeerID, far net.Conn) {
			targetDispatcher.Handle(ctx, peer, far)
		},
	}
	clientEngine := NewEngine(clientStore.Dir(), clientStore, clientSelf, dialer)
	stream, err := clientEngine.DialService(context.Background(), "echo.b-box.internal", echoPort, "tcp")
	if err != nil {
		t.Fatalf("DialService via relay fallback: %v", err)
	}
	defer stream.Close()
	if _, err := stream.Write([]byte("via-relay")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 64)
	if ds, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = ds.SetReadDeadline(time.Now().Add(5 * time.Second))
	}
	n, err := stream.Read(buf)
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf[:n]) != "via-relay" {
		t.Fatalf("echo = %q, want via-relay", buf[:n])
	}
}

// TestDialServiceUDPCloseClosesConn (Mj4): closing a UDP
// ServiceUDPConn must close the underlying relay connection, like
// the TCP stream conn does. Before the fix, ServiceUDPConn.Close
// closed only the stream and leaked the conn.
func TestDialServiceUDPCloseClosesConn(t *testing.T) {
	targetDev := testDevice(t, "b-box", "10.144.144.8:4433")
	clientStore, clientSelf, _ := testStore(t, "a-box", targetDev)
	targetStore, targetSelf, _ := testStore(t, "b-box")
	clientDev := core.Device{PeerID: clientSelf, Name: "a-box", Version: "0.1.0", Addrs: []netip.AddrPort{netip.MustParseAddrPort("10.144.144.9:4433")}}
	targetRoot, err := targetStore.Root()
	if err != nil {
		t.Fatalf("target Root: %v", err)
	}
	sig, err := identity.SignDevice(targetRoot, clientDev)
	if err != nil {
		t.Fatalf("SignDevice a-box: %v", err)
	}
	if err := targetStore.AddDevice(clientDev, sig); err != nil {
		t.Fatalf("AddDevice a-box to target roster: %v", err)
	}

	targetEngine := NewEngine(targetStore.Dir(), targetStore, targetSelf, nil)
	bindUDP(t, 9999)
	if err := targetEngine.Publish(core.Service{Name: "echo.b-box.internal", Device: "b-box", Proto: "udp", Port: 9999}); err != nil {
		t.Fatalf("Publish on target: %v", err)
	}
	targetDispatcher := &ServiceDispatcher{Engine: targetEngine, DialUDP: func(port int) (packetConn, error) {
		return newFakePacketConn(), nil
	}}

	dialer := &fakeDialer{
		from: clientSelf,
		serve: func(ctx context.Context, peer core.PeerID, far net.Conn) {
			targetDispatcher.Handle(ctx, peer, far)
		},
	}
	clientEngine := NewEngine(clientStore.Dir(), clientStore, clientSelf, dialer)
	conn, err := clientEngine.DialService(context.Background(), "echo.b-box.internal", 9999, "udp")
	if err != nil {
		t.Fatalf("DialService udp: %v", err)
	}
	if len(dialer.dialed) != 1 {
		t.Fatalf("dialed conns = %d, want 1", len(dialer.dialed))
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !dialer.dialed[0].closed {
		t.Fatal("underlying conn was not closed by ServiceUDPConn.Close (conn leak)")
	}
}

// TestDialServiceDirectThenBothFail covers the other two dial
// outcomes: direct success, and direct+relay both failing with an
// error that names both attempts.
func TestDialServiceDirectAndBothFail(t *testing.T) {
	echoPort := startTCPEcho(t)
	targetDev := testDevice(t, "b-box", "10.144.144.8:4433")
	clientStore, clientSelf, _ := testStore(t, "a-box", targetDev)
	targetStore, targetSelf, _ := testStore(t, "b-box")
	targetRoot, err := targetStore.Root()
	if err != nil {
		t.Fatalf("target Root: %v", err)
	}
	clientDev := core.Device{PeerID: clientSelf, Name: "a-box", Version: "0.1.0", Addrs: []netip.AddrPort{netip.MustParseAddrPort("10.144.144.9:4433")}}
	sig, err := identity.SignDevice(targetRoot, clientDev)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	if err := targetStore.AddDevice(clientDev, sig); err != nil {
		t.Fatalf("AddDevice: %v", err)
	}
	targetEngine := NewEngine(targetStore.Dir(), targetStore, targetSelf, nil)
	if err := targetEngine.Publish(core.Service{Name: "echo.b-box.internal", Device: "b-box", Proto: "tcp", Port: echoPort}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	targetDispatcher := &ServiceDispatcher{Engine: targetEngine}

	// Direct succeeds: no relay involved.
	directDialer := &fakeDialer{
		failDirect: false,
		from:       clientSelf,
		serve: func(ctx context.Context, peer core.PeerID, far net.Conn) {
			targetDispatcher.Handle(ctx, peer, far)
		},
	}
	eng := NewEngine(clientStore.Dir(), clientStore, clientSelf, directDialer)
	stream, err := eng.DialService(context.Background(), "echo.b-box.internal", echoPort, "tcp")
	if err != nil {
		t.Fatalf("DialService direct: %v", err)
	}
	_, _ = stream.Write([]byte("direct"))
	buf := make([]byte, 64)
	if ds, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = ds.SetReadDeadline(time.Now().Add(5 * time.Second))
	}
	n, err := stream.Read(buf)
	if err != nil || string(buf[:n]) != "direct" {
		t.Fatalf("direct echo = %q, %v", buf[:n], err)
	}
	stream.Close()

	// Both fail: the error must name both attempts.
	failDialer := &fakeDialer{failDirect: true, viaErr: errors.New("fake relay: no candidates")}
	eng2 := NewEngine(clientStore.Dir(), clientStore, clientSelf, failDialer)
	_, err = eng2.DialService(context.Background(), "echo.b-box.internal", echoPort, "tcp")
	if err == nil {
		t.Fatal("DialService with both paths failing succeeded, want an error")
	}
	if !strings.Contains(err.Error(), "direct failed") || !strings.Contains(err.Error(), "relay fallback failed") {
		t.Errorf("both-fail error = %v, want it to name both attempts", err)
	}
}
