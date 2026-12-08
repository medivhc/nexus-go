package control

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/relay"
)

// fakeProbeConn is a Dialer connection that does nothing but close.
type fakeProbeConn struct{ relay.Conn }

func (fakeProbeConn) Close() error { return nil }

// fakeProbeDialer answers every dial after a fixed delay.
type fakeProbeDialer struct {
	delay     time.Duration
	dialCalls int
}

func (f *fakeProbeDialer) Dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (relay.Conn, error) {
	f.dialCalls++
	select {
	case <-time.After(f.delay):
		return fakeProbeConn{}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (f *fakeProbeDialer) DialViaAny(ctx context.Context, target core.PeerID) (relay.Conn, relay.RelayCandidate, error) {
	return fakeProbeConn{}, relay.RelayCandidate{}, nil
}

// TestExplainRouteMeasuresRTT: the RoutingService ExplainRoute (I3
// decision (a)) returns a measured RTT for a remote device, and 0 for
// a local one — the console's path page reads rtt_ms straight off
// this RPC, with no second probe call.
func TestExplainRouteMeasuresRTT(t *testing.T) {
	e := testEngine(t)
	d := &fakeProbeDialer{delay: 20 * time.Millisecond}
	e.Dialer = d
	_, route := testServer(t, e)

	ctx := context.Background()
	ex, err := route.ExplainRoute(ctx, connect.NewRequest(&nexusv1.ExplainRouteRequest{Dst: "web.nu-sh-1217.internal"}))
	if err != nil {
		t.Fatal(err)
	}
	if ex.Msg.GetVia() != "direct" {
		t.Fatalf("via = %q, want direct", ex.Msg.GetVia())
	}
	if ex.Msg.GetRttMs() < 20 {
		t.Fatalf("rtt_ms = %d, want >= 20 (measured, not 0)", ex.Msg.GetRttMs())
	}
	if d.dialCalls != 1 {
		t.Fatalf("dial calls = %d, want 1", d.dialCalls)
	}

	// Local destination: no dial, RTT 0.
	ex, err = route.ExplainRoute(ctx, connect.NewRequest(&nexusv1.ExplainRouteRequest{Dst: "xc-pc-linux.internal"}))
	if err != nil {
		t.Fatal(err)
	}
	if ex.Msg.GetRttMs() != 0 {
		t.Fatalf("local rtt_ms = %d, want 0", ex.Msg.GetRttMs())
	}
	if d.dialCalls != 1 {
		t.Fatalf("local explain dialled: calls = %d, want still 1", d.dialCalls)
	}
}
