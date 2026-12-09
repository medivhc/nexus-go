package control

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/transport"
)

// TestQUICBridgeListDevices is the M3 acceptance proof at the control
// layer — for a MEMBER peer: a Connect client talks to
// NodeService.ListDevices over a QUIC 0x01 control stream — kind byte
// + raw HTTP/1.1 — dispatched by the real relay.Server (peek: 'P'
// starts an HTTP method, so the stream goes to ControlHTTP with the
// byte pushed back) and served by the same control.Server mux as the
// loopback listener. A second call on the same stream proves HTTP
// keep-alive survives the bridge.
//
// The dialing peer here is the manager itself (self), which is in the
// roster: the HTTP control plane is members-only (B1). The
// non-member case is TestQUICBridgeListDevicesRefusesNonMember below.
func TestQUICBridgeListDevices(t *testing.T) {
	dir := t.TempDir()
	store, self := newManagerStore(t, dir, "mgrnode")

	ctrlSrv := New()
	ctrlSrv.RegisterNode(NewNodeService(store))
	var httpCalls atomic.Int32
	clientConn, relaySrv := newBridgePeer(t, store, self, self, func(s relay.Stream) {
		httpCalls.Add(1)
		ctrlSrv.ServeStream(s)
	}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = relaySrv.Serve(ctx) }()

	stream, err := clientConn.OpenStream(transport.StreamControl)
	if err != nil {
		t.Fatal(err)
	}
	// The kind byte, as a real dialer writes it; the HTTP request
	// follows on the same stream.
	if _, err := stream.Write([]byte{byte(transport.StreamControl)}); err != nil {
		t.Fatal(err)
	}
	client := NewClient("http://quic-stream", &http.Client{Transport: &pipeRoundTripper{conn: stream}})
	for i := 0; i < 2; i++ {
		resp, err := client.Node.ListDevices(ctx, connect.NewRequest(&nexusv1.ListDevicesRequest{}))
		if err != nil {
			t.Fatalf("ListDevices #%d over QUIC: %v", i+1, err)
		}
		if len(resp.Msg.GetDevices()) != 1 || resp.Msg.GetDevices()[0].GetName() != "mgrnode" {
			t.Fatalf("ListDevices #%d = %+v, want one device named mgrnode", i+1, resp.Msg.GetDevices())
		}
	}
	if httpCalls.Load() != 1 {
		t.Fatalf("ControlHTTP called %d times, want 1 (one stream, two calls)", httpCalls.Load())
	}
	_ = stream.Close()
}

// TestQUICBridgeListDevicesRefusesNonMember (B1): a stranger — a fresh
// random PeerID in no roster — gets no control-plane service at all.
// ListDevices must fail and ControlHTTP must never be called: before
// the B1 fix this exact dialer proved the hole by succeeding.
func TestQUICBridgeListDevicesRefusesNonMember(t *testing.T) {
	dir := t.TempDir()
	store, self := newManagerStore(t, dir, "mgrnode")

	ctrlSrv := New()
	ctrlSrv.RegisterNode(NewNodeService(store))
	var httpCalls atomic.Int32
	clientConn, relaySrv := newBridge(t, store, self, func(s relay.Stream) {
		httpCalls.Add(1)
		ctrlSrv.ServeStream(s)
	}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = relaySrv.Serve(ctx) }()

	stream, err := clientConn.OpenStream(transport.StreamControl)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if _, err := stream.Write([]byte{byte(transport.StreamControl)}); err != nil {
		t.Fatal(err)
	}
	client := NewClient("http://quic-stream", &http.Client{Transport: &pipeRoundTripper{conn: stream}})
	if _, err := client.Node.ListDevices(ctx, connect.NewRequest(&nexusv1.ListDevicesRequest{})); err == nil {
		t.Fatal("non-member ListDevices over QUIC succeeded, want a refusal")
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("ControlHTTP called %d times for a non-member, want 0", httpCalls.Load())
	}
}

// TestQUICBridgeRosterNoticeRefusesNonMember (Mn1): a roster-notice
// (op 0x03) from a stranger must not trigger a pull — OnRosterNotice
// stays silent and the stream is closed.
func TestQUICBridgeRosterNoticeRefusesNonMember(t *testing.T) {
	dir := t.TempDir()
	store, self := newManagerStore(t, dir, "mgrnode")

	noticed := make(chan uint64, 1)
	clientConn, relaySrv := newBridge(t, store, self, nil, func(version uint64) { noticed <- version })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = relaySrv.Serve(ctx) }()

	stream, err := clientConn.OpenStream(transport.StreamControl)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	var notice [10]byte
	notice[0] = byte(transport.StreamControl)
	notice[1] = 0x03 // roster-notice op
	binary.BigEndian.PutUint64(notice[2:], 42)
	// The write itself may fail (the server closes the stream
	// without reading once it sees a non-member): either way the
	// notice must not be delivered.
	_, _ = stream.Write(notice[:])
	select {
	case v := <-noticed:
		t.Fatalf("non-member roster notice was delivered (version %d), want a refusal", v)
	case <-time.After(500 * time.Millisecond):
	}
	if err := expectStreamClosed(t, stream); err != nil {
		t.Fatalf("non-member notice stream: %v", err)
	}
}

// TestQUICBridgeOpBytesStillWork: the peek must not disturb the op
// exchanges. A roster-notice (op 0x03) on a 0x01 stream reaches
// OnRosterNotice with its version, and ControlHTTP is never called.
// The sender is the manager itself (a member): a non-member notice
// is refused — see TestQUICBridgeRosterNoticeRefusesNonMember.
func TestQUICBridgeOpBytesStillWork(t *testing.T) {
	dir := t.TempDir()
	store, self := newManagerStore(t, dir, "mgrnode")

	noticed := make(chan uint64, 1)
	var httpCalls atomic.Int32
	clientConn, relaySrv := newBridgePeer(t, store, self, self, func(s relay.Stream) {
		httpCalls.Add(1)
	}, func(version uint64) { noticed <- version })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = relaySrv.Serve(ctx) }()

	stream, err := clientConn.OpenStream(transport.StreamControl)
	if err != nil {
		t.Fatal(err)
	}
	var notice [10]byte
	notice[0] = byte(transport.StreamControl)
	notice[1] = 0x03 // roster-notice op
	binary.BigEndian.PutUint64(notice[2:], 42)
	if _, err := stream.Write(notice[:]); err != nil {
		t.Fatal(err)
	}
	select {
	case v := <-noticed:
		if v != 42 {
			t.Fatalf("notice version = %d, want 42", v)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("roster notice never arrived")
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("ControlHTTP called %d times for an op stream, want 0", httpCalls.Load())
	}
	_ = stream.Close()
}

// TestQUICBridgeDispatchRefusals: an unknown op byte and an HTTP
// stream with no ControlHTTP handler both close the stream instead of
// hanging or panicking — the pre-M3 behaviour for garbage, and an
// explicit error instead of a silent drop when the bridge is unwired.
func TestQUICBridgeDispatchRefusals(t *testing.T) {
	dir := t.TempDir()
	store, self := newManagerStore(t, dir, "mgrnode")

	// Unknown op 0xFF (0x09 is taken now: announce-addrs, I4 m5).
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clientConn, relaySrv := newBridge(t, store, self, nil, nil)
	go func() { _ = relaySrv.Serve(ctx) }()
	stream, err := clientConn.OpenStream(transport.StreamControl)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write([]byte{byte(transport.StreamControl), 0xFF}); err != nil {
		t.Fatal(err)
	}
	if err := expectStreamClosed(t, stream); err != nil {
		t.Fatalf("unknown op: %v", err)
	}

	// HTTP method with ControlHTTP nil.
	clientConn2, relaySrv2 := newBridge(t, store, self, nil, nil)
	go func() { _ = relaySrv2.Serve(ctx) }()
	stream2, err := clientConn2.OpenStream(transport.StreamControl)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream2.Write([]byte{byte(transport.StreamControl), 'P'}); err != nil {
		t.Fatal(err)
	}
	if err := expectStreamClosed(t, stream2); err != nil {
		t.Fatalf("HTTP without handler: %v", err)
	}
}

// expectStreamClosed reads until the server closes the stream (the
// dispatcher defers stream.Close on every return path).
func expectStreamClosed(t *testing.T, stream relay.Stream) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 1)
		_, err := stream.Read(buf)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			return errors.New("stream stayed open and delivered a byte")
		}
		return nil
	case <-time.After(2 * time.Second):
		return errors.New("stream stayed open for 2s")
	}
}

// newBridge builds a relay.Server over one in-memory server connection
// (the daemon's Serve setup, minus the real QUIC transport) and
// returns the dialing end plus the server. The dialing peer is a fresh
// random PeerID in no roster (a stranger); use newBridgePeer for a
// member dialer.
func newBridge(t *testing.T, store *identity.FileStore, self core.PeerID, controlHTTP func(relay.Stream), onNotice func(uint64)) (*memConn, *relay.Server) {
	return newBridgePeer(t, store, self, mustPeerID(t), controlHTTP, onNotice)
}

// newBridgePeer is newBridge with an explicit dialing peer identity.
func newBridgePeer(t *testing.T, store *identity.FileStore, self core.PeerID, clientPeer core.PeerID, controlHTTP func(relay.Stream), onNotice func(uint64)) (*memConn, *relay.Server) {
	t.Helper()
	clientConn, serverConn := newMemConnPair(clientPeer, self)
	srv := &relay.Server{
		Transport:      &memTransport{conn: serverConn},
		Store:          store,
		Verifier:       stubVerifier{},
		Self:           self,
		ControlHTTP:    controlHTTP,
		OnRosterNotice: onNotice,
	}
	return clientConn, srv
}

// mustPeerID returns a fresh random PeerID for the dialing side.
func mustPeerID(t *testing.T) core.PeerID {
	t.Helper()
	id, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// stubVerifier satisfies relay.JoinCodeVerifier without checking
// anything: no join arrives in the bridge tests.
type stubVerifier struct{}

func (stubVerifier) CheckCode(string) error   { return nil }
func (stubVerifier) ConsumeCode(string) error { return nil }

// --- in-memory relay transport/conn/stream (net.Pipe pairs) ---

type memTransport struct {
	conn   relay.Conn
	mu     sync.Mutex
	served bool
}

func (t *memTransport) Dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (relay.Conn, error) {
	return nil, errors.New("memTransport: dial not implemented")
}

func (t *memTransport) Listen(addr netip.AddrPort) error { return nil }

func (t *memTransport) Accept(ctx context.Context) (relay.Conn, error) {
	t.mu.Lock()
	if !t.served {
		t.served = true
		c := t.conn
		t.mu.Unlock()
		return c, nil
	}
	t.mu.Unlock()
	<-ctx.Done()
	return nil, ctx.Err()
}

func (t *memTransport) Close() error { return nil }

type memConn struct {
	peer    core.PeerID
	remote  *memConn
	inCh    chan relay.Stream
	done    chan struct{}
	once    sync.Once
	mu      sync.Mutex
	streams map[relay.Stream]struct{}
}

func newMemConnPair(a, b core.PeerID) (*memConn, *memConn) {
	ca := &memConn{peer: b, inCh: make(chan relay.Stream, 16), done: make(chan struct{}), streams: map[relay.Stream]struct{}{}}
	cb := &memConn{peer: a, inCh: make(chan relay.Stream, 16), done: make(chan struct{}), streams: map[relay.Stream]struct{}{}}
	ca.remote = cb
	cb.remote = ca
	return ca, cb
}

func (c *memConn) track(s relay.Stream) {
	c.mu.Lock()
	c.streams[s] = struct{}{}
	c.mu.Unlock()
}

func (c *memConn) OpenStream(kind transport.StreamKind) (relay.Stream, error) {
	select {
	case <-c.done:
		return nil, errors.New("memConn: closed")
	default:
	}
	a, b := net.Pipe()
	local := &memStream{Conn: a}
	remote := &memStream{Conn: b}
	c.track(local)
	c.remote.track(remote)
	select {
	case c.remote.inCh <- remote:
	case <-c.remote.done:
		a.Close()
		b.Close()
		return nil, errors.New("memConn: remote closed")
	}
	return local, nil
}

func (c *memConn) AcceptStream(ctx context.Context) (relay.Stream, error) {
	select {
	case s := <-c.inCh:
		return s, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, errors.New("memConn: closed")
	}
}

func (c *memConn) PeerID() (core.PeerID, error) { return c.peer, nil }

func (c *memConn) Paths() []core.Path { return nil }

// Datagrams are not available on the memConn fake: it carries
// streams only, like a relayed connection (see relayConn). Callers
// must get an explicit error, never silence.
func (c *memConn) SendDatagram([]byte) error {
	return errors.New("memConn: datagrams are not available on this fake connection")
}

func (c *memConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return nil, errors.New("memConn: datagrams are not available on this fake connection")
}

func (c *memConn) Close() error {
	c.once.Do(func() {
		close(c.done)
		c.mu.Lock()
		for s := range c.streams {
			s.Close()
		}
		c.mu.Unlock()
	})
	return nil
}

// memStream is a net.Conn narrowed to relay.Stream (Read/Write/Close).
type memStream struct{ net.Conn }
