package relay

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// TestServeRelayKindReadDeadline (N4): a peer that opens a relayed
// stream and then never sends the kind byte must not hold the endpoint
// goroutine forever. The forwarder clears the establishment read
// deadline before dispatching, so the join endpoint re-arms a fresh
// budget for its first read; the test shrinks that budget and proves
// the read fails promptly instead of hanging.
func TestServeRelayKindReadDeadline(t *testing.T) {
	old := joinReadTimeout
	joinReadTimeout = 200 * time.Millisecond
	t.Cleanup(func() { joinReadTimeout = old })

	// The peer end never writes anything.
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	// The kind read fails before the server is ever consulted, so an
	// empty Server suffices here.
	ep := &controlRelayEndpoint{server: &Server{}}
	done := make(chan error, 1)
	go func() {
		done <- ep.ServeRelay(context.Background(), core.PeerID{}, server, server)
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected ServeRelay to fail on the silent kind read")
		} else if !strings.Contains(err.Error(), "read kind") {
			t.Fatalf("error should mention the kind read, got: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeRelay hung on a silent kind read (no deadline)")
	}
}
