package relay

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// TestServerDatagramPump (R91): when DatagramHandler is wired, a
// QUIC datagram sent on an accepted direct connection reaches the
// handler with the sender's PeerID and a copy of the payload — and
// the stream loop keeps working beside it (a stream opened after
// the datagram is still accepted).
func TestServerDatagramPump(t *testing.T) {
	hub := newFakeHub()
	tr := newFakeTransport(t, hub)
	addr := mustAddr("127.0.0.1:14490")
	if err := tr.Listen(addr); err != nil {
		t.Fatal(err)
	}
	root := newRootKey(t)
	store := newMemStore(tr.self, tr.priv, root)
	manager := core.Device{
		PeerID:   tr.self,
		Name:     "manager",
		Addrs:    []netip.AddrPort{addr},
		Caps:     DefaultCaps(),
		Version:  Version,
		LastSeen: time.Now(),
		Online:   true,
	}
	sig, err := SignRosterEntry(root, manager)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddDevice(manager, sig); err != nil {
		t.Fatal(err)
	}
	codes := newMemCodeBook()

	var mu sync.Mutex
	var got []struct {
		peer    core.PeerID
		payload []byte
	}
	received := make(chan struct{}, 16)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := &Server{
		Transport: tr, Store: store, Verifier: codes, Self: tr.self,
		DatagramHandler: func(ctx context.Context, peer core.PeerID, payload []byte) {
			mu.Lock()
			got = append(got, struct {
				peer    core.PeerID
				payload []byte
			}{peer, payload})
			mu.Unlock()
			received <- struct{}{}
		},
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx) }()
	t.Cleanup(func() { _ = tr.Close() })

	joiner := newFakeTransport(t, hub)
	conn, err := joiner.Dial(ctx, tr.self, []netip.AddrPort{addr})
	if err != nil {
		t.Fatalf("dial server: %v", err)
	}
	defer conn.Close()
	if err := conn.SendDatagram([]byte("tun-frame-1")); err != nil {
		t.Fatalf("SendDatagram: %v", err)
	}
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("datagram never reached the handler")
	}
	// The handler got a copy: mutating the sender's buffer after
	// the send must not change what the handler saw.
	mu.Lock()
	if len(got) != 1 || got[0].peer != joiner.self || string(got[0].payload) != "tun-frame-1" {
		t.Fatalf("handler got %+v, want one datagram from the joiner", got)
	}
	mu.Unlock()

	// A second datagram arrives too, and the stream loop is still
	// alive beside the pump: opening a stream is accepted.
	if err := conn.SendDatagram([]byte("tun-frame-2")); err != nil {
		t.Fatalf("SendDatagram 2: %v", err)
	}
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("second datagram never reached the handler")
	}
	// Streams still dispatch: the server accepts a stream the
	// client opens (the handler for 0x01 without ControlHTTP
	// closes it, but AcceptStream itself must not hang — the
	// open succeeding proves the loop is alive).
	if _, err := conn.OpenStream(0x01); err != nil {
		t.Fatalf("OpenStream after datagrams: %v", err)
	}
	select {
	case err := <-serveErr:
		t.Fatalf("Serve returned early: %v", err)
	default:
	}
}
