package relay

import (
	"context"
	"fmt"
	"sync"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/transport"
)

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
		s.forward = &Forwarder{
			Self:      s.Self,
			Store:     s.Store,
			Transport: s.Transport,
			Endpoint:  s.Endpoint,
			Logger:    s.Logger,
		}
	})
}

// Serve runs the Accept loop until ctx ends or Accept fails.
func (s *Server) Serve(ctx context.Context) error {
	s.init()
	for {
		conn, err := s.Transport.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("relay: accept connection: %w", err)
		}
		go s.handleConn(ctx, conn)
	}
}

func (s *Server) handleConn(ctx context.Context, conn Conn) {
	defer conn.Close()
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
	kind, err := ReadKind(stream)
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
