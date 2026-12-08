package relay

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/transport"
)

// RevocationChecker is the optional Store extension consulted by
// handleConn: a store that implements it (FileStore does, via
// IsRevoked) has its revocation list enforced on inbound connections.
// A store without it keeps the old behaviour (no check).
type RevocationChecker interface {
	IsRevoked(core.PeerID) bool
}

// Server is the daemon-side dispatcher: it accepts connections, then
// accepts streams on each and routes by the first kind byte (DESIGN §4):
//
//	0x01 control -> JoinHandler (join.go)
//	0x05 relay   -> Forwarder (forward.go)
//	other        -> logged and closed (M4/M5 own 0x02/0x03 in later
//	                 iterations; 0x04 files land in V1.1)
//
// The transport must already be listening (Transport.Listen was called by
// the caller, e.g. cmd/nexus daemon); Serve only runs the Accept loop.
// Serve returns when ctx is done or the transport is closed.
type Server struct {
	Transport Transport
	Store     identity.Store
	Verifier  JoinCodeVerifier
	Self      core.PeerID
	// Endpoint is the local delivery target for relay streams addressed
	// to this node (nil in I1; see Forwarder).
	Endpoint Endpoint
	// Logger, if non-nil, receives dispatch notes and refusals.
	Logger interface {
		Printf(format string, args ...any)
	}

	join    *JoinHandler
	forward *Forwarder
	once    sync.Once
}

func (s *Server) logf(format string, args ...any) {
	if s.Logger != nil {
		s.Logger.Printf(format, args...)
	}
}

func (s *Server) init() {
	s.once.Do(func() {
		s.join = &JoinHandler{Store: s.Store, Verifier: s.Verifier, Logger: s.Logger}
		// Local delivery for relay streams addressed to this node. An
		// explicit Endpoint (tests, M4/M5 later) wins; otherwise the
		// built-in join endpoint serves relayed joins (kind 0x01) and
		// refuses other kinds. Without this default, joining via a
		// relay could never complete: terminate() would refuse every
		// relayed join for "no local relay endpoint".
		endpoint := s.Endpoint
		if endpoint == nil {
			endpoint = &joinRelayEndpoint{join: s.join, Logger: s.Logger}
		}
		s.forward = &Forwarder{
			Self:      s.Self,
			Store:     s.Store,
			Transport: s.Transport,
			Endpoint:  endpoint,
			Logger:    s.Logger,
		}
	})
}

// Serve runs the Accept loop until ctx ends or the transport can no
// longer accept. A failed handshake (a client that connects and aborts
// mid-handshake — e.g. a parallel-dial loser the dialer closed with
// "dial: superseded") is NOT fatal: it is logged and the loop keeps
// serving. Only a done ctx or a terminal transport state (closed /
// never listened) stops the loop. The 50ms pause on the error path
// keeps a client that hammers failing handshakes from spinning the
// loop. (Live-test catch 2026-12-09: the first version returned the
// first Accept error, so one aborted handshake killed the xc daemon.)
func (s *Server) Serve(ctx context.Context) error {
	s.init()
	for {
		conn, err := s.Transport.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, transport.ErrClosed) || errors.Is(err, transport.ErrNotListening) {
				return fmt.Errorf("relay: accept connection: %w", err)
			}
			s.logf("accept failed (continuing): %v", err)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(50 * time.Millisecond):
			}
			continue
		}
		go s.handleConn(ctx, conn)
	}
}

func (s *Server) handleConn(ctx context.Context, conn Conn) {
	defer conn.Close()
	// Revocation is enforced here, before any stream is served: a
	// revoked peer's connection is closed without dispatch. Boundary,
	// stated plainly: the QUIC handshake already completed before
	// Accept returned, so this does NOT stop a revoked peer's TLS
	// session from being established — it only withholds all stream
	// service (0x01 join, 0x05 relay) on this node. Refusing the
	// handshake itself is a transport-level hook and I4 work. (A
	// revoked peer is also absent from the roster, so the Forwarder's
	// membership check would refuse it anyway; this closes the door
	// one step earlier, at the connection.)
	if peer, err := conn.PeerID(); err == nil {
		if rc, ok := s.Store.(RevocationChecker); ok && rc.IsRevoked(peer) {
			s.logf("connection from revoked peer %x refused", peer)
			return
		}
	}
	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		go s.handleStream(ctx, conn, stream)
	}
}

func (s *Server) handleStream(ctx context.Context, conn Conn, stream Stream) {
	defer stream.Close()
	// Bound the wait for the kind byte, as in the handlers: a stream
	// opened and then left silent must not hold this goroutine forever.
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	kind, err := ReadKind(stream)
	clearReadDeadline(stream)
	if err != nil {
		return
	}
	switch transport.StreamKind(kind) {
	case transport.StreamControl:
		if err := s.join.Handle(ctx, conn, stream); err != nil {
			s.logf("control stream: %v", err)
		}
	case transport.StreamRelay:
		if err := s.forward.Handle(ctx, conn, stream); err != nil {
			s.logf("relay stream: %v", err)
		}
	default:
		peer, _ := conn.PeerID()
		s.logf("unknown stream kind 0x%02x from %x: closing", kind, peer)
	}
}
