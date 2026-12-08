package relay

import (
	"context"
	"net/netip"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/transport"
)

// AdaptTransport wraps a transport.Transport (the frozen M1 interface) as
// a relay.Transport. The relay package keeps its own narrow Conn/Stream
// interfaces (see stream.go: they exist so tests can fake them, and so
// the relay code never touches quic-go types), and this adapter is the
// single place where the two meet. It is a pure type adaptation: no
// behaviour, no copying of streams, no extra handshake.
//
// transport.Stream already satisfies relay.Stream (Read/Write/Close), so
// streams pass through untouched; only the return types are narrowed.
// PeerID is served by the frozen Conn.RemotePeerID (Step 0 amendment).
func AdaptTransport(t transport.Transport) Transport {
	return &transportAdapter{t: t}
}

type transportAdapter struct {
	t transport.Transport
}

func (a *transportAdapter) Dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (Conn, error) {
	c, err := a.t.Dial(ctx, peer, addrs)
	if err != nil {
		return nil, err
	}
	return &connAdapter{Conn: c}, nil
}

func (a *transportAdapter) Listen(addr netip.AddrPort) error {
	return a.t.Listen(addr)
}

func (a *transportAdapter) Accept(ctx context.Context) (Conn, error) {
	c, err := a.t.Accept(ctx)
	if err != nil {
		return nil, err
	}
	return &connAdapter{Conn: c}, nil
}

func (a *transportAdapter) Close() error {
	return a.t.Close()
}

// connAdapter narrows a transport.Conn to a relay.Conn.
type connAdapter struct {
	transport.Conn
}

func (c *connAdapter) OpenStream(kind transport.StreamKind) (Stream, error) {
	return c.Conn.OpenStream(kind)
}

func (c *connAdapter) AcceptStream(ctx context.Context) (Stream, error) {
	return c.Conn.AcceptStream(ctx)
}

func (c *connAdapter) PeerID() (core.PeerID, error) {
	return c.Conn.RemotePeerID(), nil
}
