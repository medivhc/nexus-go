package control

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/relay"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

// Server is the Connect server skeleton (I2 Phase 2, M3). Its shape is
// frozen by the I2 coordinator: M4/M5 write their handlers against
// RegisterTerminal / RegisterDirectory / RegisterRouting and this file
// must not change signature under them. One Server serves both mounts —
// the loopback TCP listener and the QUIC 0x01 stream bridge — from the
// same mux, so a method behaves identically on either path.
type Server struct {
	mux *http.ServeMux

	mu sync.Mutex
	ln net.Listener // loopback listener, if ListenLoopback ran
}

// New returns a Server with an empty mux. Register the services before
// serving; an unregistered service answers 404 on its path.
func New() *Server {
	return &Server{mux: http.NewServeMux()}
}

// RegisterNode mounts a NodeService handler.
func (s *Server) RegisterNode(h nexusv1connect.NodeServiceHandler) {
	pattern, handler := nexusv1connect.NewNodeServiceHandler(h)
	s.mux.Handle(pattern, handler)
}

// RegisterTerminal mounts a TerminalService handler (M4).
func (s *Server) RegisterTerminal(h nexusv1connect.TerminalServiceHandler) {
	pattern, handler := nexusv1connect.NewTerminalServiceHandler(h)
	s.mux.Handle(pattern, handler)
}

// RegisterDirectory mounts a DirectoryService handler (M5).
func (s *Server) RegisterDirectory(h nexusv1connect.DirectoryServiceHandler) {
	pattern, handler := nexusv1connect.NewDirectoryServiceHandler(h)
	s.mux.Handle(pattern, handler)
}

// RegisterRouting mounts a RoutingService handler (M5).
func (s *Server) RegisterRouting(h nexusv1connect.RoutingServiceHandler) {
	pattern, handler := nexusv1connect.NewRoutingServiceHandler(h)
	s.mux.Handle(pattern, handler)
}

// Handler returns the mux serving every registered service, wrapped
// in h2c so bidi streaming RPCs (TerminalService.Attach) work over
// cleartext HTTP/2 while unary calls keep working over HTTP/1.1. The
// daemon does not normally need it (ListenLoopback serves the mux
// directly), but tests and future embedders do.
func (s *Server) Handler() http.Handler {
	return h2c.NewHandler(s.mux, &http2.Server{})
}

// ListenLoopback binds the loopback interface and serves the mux on it
// in the background. addr may be ":0" (or "127.0.0.1:0") to let the
// system pick a port; the actual address is returned so the daemon can
// write it into daemon.json's control_addr. The bind is loopback-only
// by construction: any non-loopback host is refused.
//
// I3 note (R158, partial): the daemon writes a fresh loopback token
// on every start (control-token, 0600) and the CLI sends it as the
// X-Nexus-Loopback-Token header (see control/token.go). Server-side
// verification of the token on this listener is M3's I3 work and is
// not in this file yet — until it lands, the loopback listener still
// accepts unauthenticated local calls, as it did in I2. The binding
// above (127.0.0.1 only) is the only loopback protection enforced
// here.
func (s *Server) ListenLoopback(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("control: bad listen address %q: %w", addr, err)
	}
	if host != "" && host != "127.0.0.1" && host != "localhost" {
		return "", fmt.Errorf("control: refusing non-loopback listen address %q (the control plane binds 127.0.0.1 only)", addr)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		return "", fmt.Errorf("control: listen loopback: %w", err)
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	// One http.Server per Serve call: the QUIC bridge (ServeStream)
	// runs its own servers against the same mux, and sharing one
	// http.Server across concurrent Serve calls is not a contract
	// to rely on. The handler is h2c: Attach is a bidi stream and
	// a plain HTTP/1.1 server answers it 505 (integration catch,
	// 2026-12-09 — M4's CLI already speaks h2c).
	go func() {
		_ = (&http.Server{Handler: s.Handler()}).Serve(ln)
	}()
	return ln.Addr().String(), nil
}

// ServeStream serves one Connect-over-QUIC stream (M3, I2 Phase 2): the
// stream carries a raw HTTP/1.1 exchange — the relay dispatcher has
// already peeked the method byte and pushed it back, so the request is
// intact from its first byte. The exchange is served by the same mux
// as the loopback listener (same handler, same behaviour). The
// parameter is a relay.Stream (not a bare io.ReadWriteCloser) so the
// daemon can wire it straight onto relay.Server.ControlHTTP.
//
// The stream is adapted to a net.Conn and handed to a fresh http.Server
// on a one-shot listener. When the peer closes the stream the server
// closes the connection, the listener closes, and Serve returns; the
// error is expected (listener closed) and swallowed.
//
// Lifetime note: no read/write timeout is set here — a streaming RPC
// (TerminalService.Attach) legitimately idles for minutes, and a
// silent peer holds one goroutine until the stream closes. The relay
// dispatcher's 30s deadline covered only the peek, not the exchange.
func (s *Server) ServeStream(stream relay.Stream) {
	l := newOneShotListener(stream)
	_ = (&http.Server{Handler: s.Handler()}).Serve(l)
}

// --- one-shot listener: one stream as one "connection" ---

// oneShotListener yields a single net.Conn and then blocks until closed.
type oneShotListener struct {
	connCh chan net.Conn
	done   chan struct{}
	once   sync.Once
}

func newOneShotListener(stream relay.Stream) *oneShotListener {
	l := &oneShotListener{
		connCh: make(chan net.Conn, 1),
		done:   make(chan struct{}),
	}
	l.connCh <- newStreamConn(stream, l.Close)
	return l
}

func (l *oneShotListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.connCh:
		return c, nil
	case <-l.done:
		return nil, errors.New("control: listener closed")
	}
}

func (l *oneShotListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *oneShotListener) Addr() net.Addr { return streamAddr{} }

// streamAddr is the dummy address of a QUIC-stream connection: there is
// no TCP endpoint, only a peer on an already-authenticated QUIC
// connection. http.Server only uses it for logging.
type streamAddr struct{}

func (streamAddr) Network() string { return "quic-stream" }
func (streamAddr) String() string  { return "quic-stream" }

// streamConn adapts an io.ReadWriteCloser (a QUIC stream) to net.Conn
// so net/http can serve it. Deadline setters delegate when the stream
// supports them (real QUIC streams do) and are no-ops otherwise.
// Close is idempotent and also closes the owning listener, which lets
// http.Server.Serve return once the exchange ends.
type streamConn struct {
	stream  io.ReadWriteCloser
	onClose func() error
	once    sync.Once
}

func newStreamConn(stream io.ReadWriteCloser, onClose func() error) *streamConn {
	return &streamConn{stream: stream, onClose: onClose}
}

func (c *streamConn) Read(b []byte) (int, error)  { return c.stream.Read(b) }
func (c *streamConn) Write(b []byte) (int, error) { return c.stream.Write(b) }

func (c *streamConn) Close() error {
	c.once.Do(func() {
		_ = c.stream.Close()
		if c.onClose != nil {
			_ = c.onClose()
		}
	})
	return nil
}

func (c *streamConn) LocalAddr() net.Addr  { return streamAddr{} }
func (c *streamConn) RemoteAddr() net.Addr { return streamAddr{} }

// The deadline setters delegate to the stream when it supports them
// (a real QUIC stream does; a plain io.ReadWriteCloser does not) and
// are no-ops otherwise, matching the relay's best-effort deadline
// convention (deadline.go).
func (c *streamConn) SetDeadline(t time.Time) error {
	if d, ok := c.stream.(interface{ SetDeadline(time.Time) error }); ok {
		return d.SetDeadline(t)
	}
	return nil
}

func (c *streamConn) SetReadDeadline(t time.Time) error {
	if d, ok := c.stream.(interface{ SetReadDeadline(time.Time) error }); ok {
		return d.SetReadDeadline(t)
	}
	return nil
}

func (c *streamConn) SetWriteDeadline(t time.Time) error {
	if d, ok := c.stream.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return d.SetWriteDeadline(t)
	}
	return nil
}
