package relay

import (
	"context"
	"fmt"
	"io"
	"time"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"google.golang.org/protobuf/proto"
)

// controlRelayEndpoint terminates relay streams addressed to this node
// that carry a 0x01 control exchange (kind 0x01): join, roster-sync and
// roster-notice, dispatched by the op byte through the server's control
// dispatcher (Server.handleControlOp). It is the manager-side half of
// joining via a relay and the member-side half of syncing via a relay:
// without it, a relayed join/sync would dial fine and then die at
// Forwarder.terminate ("no local relay endpoint"), because the daemon
// leaves Endpoint unset in I1.
//
// The handler runs as the requester named in the establishment frame,
// not as the relay that delivered the stream: JoinHandler and
// RosterSyncHandler need the joiner's/requester's PeerID, and the
// connection's peer here is the relay. HandleAs takes that identity
// directly. The address-announce handler (op 0x04) routes through the
// same dispatcher with the originator peer, and enforces it again
// against the frame's PeerID.
//
// Security invariant (I2 Phase 1, first-join-via-relay): a relayed
// stream from a NON-member is only ever forwarded to this endpoint when
// it carries the join marker (see Forwarder.Handle). This endpoint
// serves join (op 0x01) to anyone — admission is decided by the
// manager's JoinHandler on the code — but it must check roster
// membership of `from` before serving any other kind. Since I2 Phase
// 2 it also serves service streams (kind 0x03, via
// Server.serveRelayedService, which checks membership) and terminal
// streams (kind 0x02, via Server.handleTerminalStream, whose admission
// lives in terminal.Manager.ServeStream); any future kind added here
// must carry its own membership check.
type controlRelayEndpoint struct {
	server *Server
	// Logger, if non-nil, receives one line per refused relayed stream.
	Logger interface {
		Printf(format string, args ...any)
	}
}

func (e *controlRelayEndpoint) logf(format string, args ...any) {
	if e.Logger != nil {
		e.Logger.Printf(format, args...)
	}
}

// ServeRelay implements Endpoint.
func (e *controlRelayEndpoint) ServeRelay(ctx context.Context, from core.PeerID, r io.Reader, w io.Writer) error {
	s := &relayEndpointStream{r: r, w: w}
	// Bound the kind read (N4): the forwarder cleared the
	// establishment read deadline before dispatching here, and the
	// control dispatcher's own deadline is only set once
	// handleControlOp runs — after the kind byte is read. Without a
	// deadline here a peer that opens a relayed stream and then goes
	// silent would hold this endpoint goroutine forever on one byte.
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
	// touching forward semantics; the control dispatcher then sets
	// its own fresh deadline for the op byte, so the budget here
	// only ever covers the one byte.
	setReadDeadline(s, time.Now().Add(joinReadTimeout))
	kind, err := ReadKind(s)
	clearReadDeadline(s)
	if err != nil {
		return fmt.Errorf("relay: read kind of relayed stream from %x: %w", from, err)
	}
	switch kind {
	case 0x01:
		// Control over relay (I4, legacy 18): route through the same
		// dispatcher as a direct 0x01 stream. dispatchControl peeks
		// the op byte: an HTTP method start goes to ControlHTTP with
		// the byte pushed back, so a Connect exchange rides the
		// relayed stream — the payload is framed RelayFrames on the
		// wire, but the endpoint hands the dispatcher the deframed
		// byte stream, which is exactly what the HTTP server reads.
		// Admission is dispatchControl's: HTTP is members-only, join
		// stays open to non-members (code-gated). Previously this
		// called handleControlOp directly, which rejected the HTTP
		// method byte as an unknown op — HTTP-over-QUIC was
		// direct-only.
		return e.server.dispatchControl(ctx, nil, from, s)
	case 0x05:
		// Peer Transit (R132): a relayed stream whose next hop is
		// another relay. The payload after the kind byte is one
		// establishment frame naming the final target; forward it.
		return e.serveRelayedTransit(ctx, from, s)
	case 0x03:
		// M5 (I2): relayed service stream. Membership of `from`
		// is checked inside serveRelayedService (the Phase 1
		// invariant: only join streams may arrive from a
		// non-member); the service dispatcher re-checks revocation.
		return e.server.serveRelayedService(ctx, from, s)
	case 0x02:
		// Terminal over relay (M4): routed to the same handler as
		// a direct 0x02 stream, with `from` (the originator) as
		// the peer. Admission is the handler's job
		// (terminal.Manager.ServeStream checks membership and
		// revocation of `from`) — the join-marker exemption does
		// not apply here: a non-member may only ever reach this
		// endpoint for a join stream, and this is not one.
		e.server.handleTerminalStream(ctx, from, s)
		return nil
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
	_ Endpoint = (*controlRelayEndpoint)(nil)
	_ Stream   = (*relayEndpointStream)(nil)
)

// serveRelayedTransit forwards a relayed transit stream (R132, kind
// 0x05): read the establishment frame naming the final target, then
// hand the stream to the forwarder, which dials the target, acks the
// requester, and pumps frames. The requester (`from`, the originator
// resolved by the first hop) must be a roster member — transit is not
// a join path, so the join-marker exemption does not apply here — and
// the target must be one too (checked again by the forwarder).
func (e *controlRelayEndpoint) serveRelayedTransit(ctx context.Context, from core.PeerID, s Stream) error {
	e.server.init()
	if !isRosterMember(e.server.Store, from) {
		e.logf("relayed transit stream from non-member %x: refusing", from)
		return fmt.Errorf("relay: relayed transit stream from non-member %x", from)
	}
	setReadDeadline(s, time.Now().Add(joinReadTimeout))
	first, err := ReadRawFrame(s)
	clearReadDeadline(s)
	if err != nil {
		return fmt.Errorf("relay: transit read establishment frame: %w", err)
	}
	var fr nexusv1.RelayFrame
	if err := proto.Unmarshal(first, &fr); err != nil {
		return fmt.Errorf("relay: transit bad establishment frame: %w", err)
	}
	if len(fr.GetTargetPeerId()) != 32 {
		return fmt.Errorf("relay: transit target_peer_id is not 32 bytes")
	}
	var target core.PeerID
	copy(target[:], fr.GetTargetPeerId())
	return e.server.forward.forward(ctx, s, from, target, first)
}
