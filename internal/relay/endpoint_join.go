package relay

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/transport"
)

// joinRelayEndpoint terminates relay streams addressed to this node that
// carry a join exchange (kind 0x01). It is the manager-side half of
// joining via a relay: without it, a relayed join would dial fine and
// then die at Forwarder.terminate ("no local relay endpoint"), because
// the daemon leaves Endpoint unset in I1.
//
// The payload stream's first byte is the stream kind, written by the
// joiner inside the RelayFrames (see relayConn.OpenStream). Only 0x01 is
// served here; other kinds are refused — terminal (0x02) and service
// (0x03) over relay arrive with M4/M5 and their own endpoints.
//
// The handler runs as the requester named in the establishment frame,
// not as the relay that delivered the stream: JoinHandler needs the
// joiner's PeerID to roster it, and the connection's peer here is the
// relay. HandleAs takes that identity directly.
type joinRelayEndpoint struct {
	join *JoinHandler
	// Logger, if non-nil, receives one line per refused relayed stream.
	Logger interface {
		Printf(format string, args ...any)
	}
}

func (e *joinRelayEndpoint) logf(format string, args ...any) {
	if e.Logger != nil {
		e.Logger.Printf(format, args...)
	}
}

// ServeRelay implements Endpoint.
func (e *joinRelayEndpoint) ServeRelay(ctx context.Context, from core.PeerID, r io.Reader, w io.Writer) error {
	s := &relayEndpointStream{r: r, w: w}
	// Bound the kind read (N4): the forwarder cleared the
	// establishment read deadline before dispatching here, and
	// JoinHandler's own 30s deadline is only set once HandleAs runs
	// — after the kind byte is read. Without a deadline here a peer
	// that opens a relayed stream and then goes silent would hold
	// this endpoint goroutine forever on one byte.
	//
	// The deadline is re-armed here, rather than by not clearing it
	// in Forwarder.Handle, on purpose — but the clear in Handle is
	// defensive hygiene, not load-bearing for the forward path: the
	// pump re-arms a fresh per-frame deadline
	// (setReadDeadline(src, now+10min)) at the top of every
	// iteration, and SetReadDeadline replaces the absolute deadline,
	// so a stale T0+30s establishment deadline would be overwritten
	// on the first pump iteration anyway. Re-arming a fresh budget
	// at this endpoint's entry bounds the kind read without
	// touching forward semantics; the join handler then sets its
	// own fresh deadline for the handshake, so the budget here only
	// ever covers the one byte.
	setReadDeadline(s, time.Now().Add(joinReadTimeout))
	kind, err := ReadKind(s)
	clearReadDeadline(s)
	if err != nil {
		return fmt.Errorf("relay: read kind of relayed stream from %x: %w", from, err)
	}
	switch transport.StreamKind(kind) {
	case transport.StreamControl:
		return e.join.HandleAs(ctx, from, s)
	default:
		e.logf("relayed stream kind 0x%02x from %x: no endpoint for it, closing", kind, from)
		return fmt.Errorf("relay: no endpoint for relayed stream kind 0x%02x", kind)
	}
}

// relayEndpointStream combines the Endpoint's reader and writer into the
// one Stream a handler works with. In terminate() both ends are the same
// frameStream; Close closes it (the server also closes the underlying
// raw stream when the handler returns, so this is idempotent). Read
// deadlines delegate through to the frameStream, which forwards them to
// the underlying stream when it supports them.
type relayEndpointStream struct {
	r io.Reader
	w io.Writer
}

func (s *relayEndpointStream) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s *relayEndpointStream) Write(p []byte) (int, error) { return s.w.Write(p) }

func (s *relayEndpointStream) Close() error {
	if c, ok := s.r.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

func (s *relayEndpointStream) SetReadDeadline(t time.Time) error {
	if d, ok := s.r.(readDeadliner); ok {
		return d.SetReadDeadline(t)
	}
	return nil
}

// SetWriteDeadline forwards a write deadline to the underlying stream
// when it supports one (N5: the join handler bounds its response
// write, and on the relayed path that write travels through this
// adapter and the frameStream below). Without support it is a no-op,
// like the read side.
func (s *relayEndpointStream) SetWriteDeadline(t time.Time) error {
	if d, ok := s.w.(writeDeadliner); ok {
		return d.SetWriteDeadline(t)
	}
	return nil
}

var (
	_ Endpoint = (*joinRelayEndpoint)(nil)
	_ Stream   = (*relayEndpointStream)(nil)
)
