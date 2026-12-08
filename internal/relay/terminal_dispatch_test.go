package relay

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/transport"
)

// TestTerminalStreamDirectDispatch (M4): a direct 0x02 stream reaches
// Server.OnTerminalStream with the authenticated peer.
func TestTerminalStreamDirectDispatch(t *testing.T) {
	hub := newFakeHub()
	srvTr := newFakeTransport(t, hub)
	addr := mustAddr("127.0.0.1:14501")
	if err := srvTr.Listen(addr); err != nil {
		t.Fatal(err)
	}
	root := newRootKey(t)
	store := newMemStore(srvTr.self, srvTr.priv, root)
	got := make(chan core.PeerID, 1)
	srv := &Server{
		Transport: srvTr, Store: store, Self: srvTr.self,
		OnTerminalStream: func(ctx context.Context, peer core.PeerID, s Stream) {
			got <- peer
			_ = s.Close()
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	t.Cleanup(func() { _ = srvTr.Close() })

	clientTr := newFakeTransport(t, hub)
	conn, err := clientTr.Dial(ctx, srvTr.self, []netip.AddrPort{addr})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stream, err := conn.OpenStream(transport.StreamTerminal)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if err := WriteKind(stream, byte(transport.StreamTerminal)); err != nil {
		t.Fatal(err)
	}
	select {
	case peer := <-got:
		if peer != clientTr.self {
			t.Fatalf("hook got peer %x, want client %x", peer, clientTr.self)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("direct 0x02 stream never reached OnTerminalStream")
	}
}

// TestTerminalStreamNoHandler: with no OnTerminalStream wired, a 0x02
// stream is closed (not served, not left hanging).
func TestTerminalStreamNoHandler(t *testing.T) {
	hub := newFakeHub()
	srvTr := newFakeTransport(t, hub)
	addr := mustAddr("127.0.0.1:14502")
	if err := srvTr.Listen(addr); err != nil {
		t.Fatal(err)
	}
	root := newRootKey(t)
	store := newMemStore(srvTr.self, srvTr.priv, root)
	srv := &Server{Transport: srvTr, Store: store, Self: srvTr.self}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx) }()
	t.Cleanup(func() { _ = srvTr.Close() })

	clientTr := newFakeTransport(t, hub)
	conn, err := clientTr.Dial(ctx, srvTr.self, []netip.AddrPort{addr})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stream, err := conn.OpenStream(transport.StreamTerminal)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if err := WriteKind(stream, byte(transport.StreamTerminal)); err != nil {
		t.Fatal(err)
	}
	// The server closes its end; the client's read must end (EOF),
	// not hang.
	_ = stream.(*fakeStream).SetReadDeadline(time.Now().Add(5 * time.Second))
	var one [1]byte
	if _, err := stream.Read(one[:]); err == nil {
		t.Fatal("expected the 0x02 stream to be closed with no handler")
	}
}

// TestTerminalStreamRelayedDispatch (M4): a relayed 0x02 stream
// reaches the same handler through the control relay endpoint, with
// the originator (`from`) as the peer.
func TestTerminalStreamRelayedDispatch(t *testing.T) {
	from := core.PeerID{}
	for i := range from {
		from[i] = 0xAB
	}
	got := make(chan core.PeerID, 1)
	srv := &Server{
		OnTerminalStream: func(ctx context.Context, peer core.PeerID, s Stream) {
			got <- peer
			_ = s.Close()
		},
	}
	ep := &controlRelayEndpoint{server: srv}
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- ep.ServeRelay(ctx, from, s, s) }()
	if _, err := c.Write([]byte{0x02}); err != nil {
		t.Fatal(err)
	}
	// The handler runs first (it sends to got before returning);
	// the endpoint returns nil only after the handler returns.
	select {
	case peer := <-got:
		if peer != from {
			t.Fatalf("hook got peer %x, want originator %x", peer, from)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("relayed 0x02 stream never reached OnTerminalStream")
	}
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("endpoint after a routed 0x02 stream: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("endpoint did not return after the handler closed the stream")
	}
}
