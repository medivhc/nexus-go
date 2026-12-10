package control

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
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
	// loopbackToken, when non-empty, is the R158 token the loopback
	// listener requires (header X-Nexus-Loopback-Token). Set by
	// SetLoopbackToken before ListenLoopback; the QUIC bridge
	// (ServeStream) never consults it. Empty means no token check
	// (tests and pre-R158 daemons).
	loopbackToken string
	// consoleHandler, when non-nil, serves the M10 web console's
	// static files on the loopback listener (SetConsoleHandler, before
	// ListenLoopback). The QUIC bridge never serves it: remote peers
	// must not get the console. See loopbackHandler for the auth rule.
	consoleHandler http.Handler
	// webNode, when non-nil, serves the I5-C2 web-node plane
	// (internal/webnode: /web/* sessions/passkeys/groups/network
	// and /svc/* service proxy). Loopback-only, like the console:
	// the QUIC bridge never serves it. webSession validates a web
	// session token for the M3 API paths below.
	webNode    http.Handler
	webSession func(string) bool
	// guestHandler, when non-nil, serves the share/VNC guest surface
	// (/share/*, /vnc/*) on the loopback listener (I5 C1). It is
	// consulted before the console handler: a guest path is never a
	// static file. See SetGuestHandler.
	guestHandler http.Handler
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

// RegisterDoctor mounts a DoctorService handler (M3, I3).
func (s *Server) RegisterDoctor(h nexusv1connect.DoctorServiceHandler) {
	pattern, handler := nexusv1connect.NewDoctorServiceHandler(h)
	s.mux.Handle(pattern, handler)
}

// RegisterVault mounts a VaultService handler (M8, I4).
func (s *Server) RegisterVault(h nexusv1connect.VaultServiceHandler) {
	pattern, handler := nexusv1connect.NewVaultServiceHandler(h)
	s.mux.Handle(pattern, handler)
}

// RegisterAgent mounts an AgentService handler (M9).
func (s *Server) RegisterAgent(h nexusv1connect.AgentServiceHandler) {
	pattern, handler := nexusv1connect.NewAgentServiceHandler(h)
	s.mux.Handle(pattern, handler)
}

// RegisterUpgrade mounts an UpgradeService handler (R67/R68).
func (s *Server) RegisterUpgrade(h nexusv1connect.UpgradeServiceHandler) {
	pattern, handler := nexusv1connect.NewUpgradeServiceHandler(h)
	s.mux.Handle(pattern, handler)
}

// RegisterShare mounts a ShareService handler (I5 C1).
func (s *Server) RegisterShare(h nexusv1connect.ShareServiceHandler) {
	pattern, handler := nexusv1connect.NewShareServiceHandler(h)
	s.mux.Handle(pattern, handler)
}

// SetLoopbackToken sets the R158 token the loopback listener requires.
// Call it before ListenLoopback; the daemon generates a fresh token on
// every start and writes it to ~/.nexus/control-token. An empty token
// disables the check (tests and pre-R158 daemons). The token value is
// never logged; the check error never echoes it.
func (s *Server) SetLoopbackToken(token string) {
	s.mu.Lock()
	s.loopbackToken = token
	s.mu.Unlock()
}

// SetWebNodeHandler mounts the I5-C2 web-node plane (internal/webnode)
// on the loopback listener, at /web/* and /svc/*. Call it before
// ListenLoopback. validateSession, when non-nil, lets a live web
// session token authenticate the M3 Connect API paths exactly like
// the R158 loopback token (the browser console exchanges the
// loopback token for a session once, then uses the session). A nil
// handler means no web plane (tests, headless daemons); a nil
// validator means web sessions do not authenticate the API.
func (s *Server) SetWebNodeHandler(h http.Handler, validateSession func(string) bool) {
	s.mu.Lock()
	s.webNode = h
	s.webSession = validateSession
	s.mu.Unlock()
}

// SetGuestHandler mounts the share/VNC guest HTTP surface (I5 C1)
// on the loopback listener. Call it before ListenLoopback; a nil
// handler means no guest surface (tests, headless daemons). Guest
// paths (/share/*, /vnc/*) are served by it without the loopback
// token check — the share token in the URL is the capability, and
// the VNC owner path checks the token itself. The QUIC bridge never
// serves it: remote peers reach shares through the ShareService
// RPCs, not through this daemon's loopback HTTP.
func (s *Server) SetGuestHandler(h http.Handler) {
	s.mu.Lock()
	s.guestHandler = h
	s.mu.Unlock()
}

// isGuestPath reports whether p is a guest-surface path (/share/*
// or /vnc/*). Anything else on the loopback listener is console
// static content or a Connect API path.
func isGuestPath(p string) bool {
	return len(p) > len("/share/") && p[:len("/share/")] == "/share/" ||
		len(p) > len("/vnc/") && p[:len("/vnc/")] == "/vnc/"
}

// SetConsoleHandler mounts the M10 web console's static files on the
// loopback listener (I3 integration). Call it before ListenLoopback;
// a nil handler means no console (tests, headless daemons). The
// console is served at "/" — the Connect API lives under
// /nexus.v1.*, so there is no path collision. See loopbackHandler
// for why the static files are not token-gated.
func (s *Server) SetConsoleHandler(h http.Handler) {
	s.mu.Lock()
	s.consoleHandler = h
	s.mu.Unlock()
}

// loopbackHandler wraps the mux with the R158 token check. It is used
// by the loopback listener ONLY: the QUIC bridge (ServeStream) serves
// the bare mux, so network peers keep authenticating by certificate
// PeerID (D4) and never see the token.
//
// The check sits INSIDE the h2c handler (not around it): a 401 written
// outside h2c would go out as an HTTP/1.1 response on a connection
// where the client speaks HTTP/2 prior knowledge, which the client
// rejects as a malformed frame instead of Unauthenticated.
//
// Console exception (I3 integration): when a console handler is set,
// paths outside /nexus.v1.* are served by it WITHOUT the token check.
// The static files carry no secret — the token lives only in the
// console tab's own URL (?token=), which a foreign local page cannot
// read — and every API call the console makes still goes through the
// token-checked mux below. Gating the HTML would break the entry
// point (`nexus ui` opens it with a plain browser GET, and its probe
// does the same) without adding security: the data boundary is the
// API, not the shell.
func (s *Server) loopbackHandler() http.Handler {
	checked := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		want := s.loopbackToken
		console := s.consoleHandler
		webNode := s.webNode
		webSession := s.webSession
		guest := s.guestHandler
		s.mu.Unlock()
		// Guest surface first: a guest path is never a static file,
		// and the guest handler does its own auth (share token, or
		// the loopback token on the VNC owner path).
		if guest != nil && isGuestPath(r.URL.Path) {
			guest.ServeHTTP(w, r)
			return
		}
		// Web-node plane (I5-C2): loopback-only, own auth (session
		// or loopback token, checked inside the handler). It runs
		// before the console so /web/* and /svc/* are never treated
		// as static files.
		if webNode != nil && (r.URL.Path == "/web" || strings.HasPrefix(r.URL.Path, "/web/") ||
			r.URL.Path == "/svc" || strings.HasPrefix(r.URL.Path, "/svc/")) {
			webNode.ServeHTTP(w, r)
			return
		}
		if console != nil && !isConnectAPIPath(r.URL.Path) {
			console.ServeHTTP(w, r)
			return
		}
		if want != "" && !ValidLoopbackToken(want, r.Header.Get(LoopbackTokenHeader)) &&
			!(webSession != nil && webSession(r.Header.Get("X-Nexus-Web-Session"))) {
			http.Error(w, "missing or invalid loopback token", http.StatusUnauthorized)
			return
		}
		s.mux.ServeHTTP(w, r)
	})
	return h2c.NewHandler(checked, &http2.Server{})
}

// isConnectAPIPath reports whether p is a Connect RPC path: all of
// them live under /nexus.v1.<Service>/, so anything else on the
// loopback listener is console static content.
func isConnectAPIPath(p string) bool {
	return len(p) > len("/nexus.v1.") && p[:len("/nexus.v1.")] == "/nexus.v1."
}

// Handler returns the mux serving every registered service, wrapped
// in h2c so streaming RPCs (TerminalService.AttachStream,
// ShareService.OpenShare) work over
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
// R158 (I3): when SetLoopbackToken was called, every loopback request
// must carry header X-Nexus-Loopback-Token with the token the daemon
// wrote to ~/.nexus/control-token; missing or wrong answers 401
// (connect maps it to Unauthenticated). The QUIC bridge does not use
// this handler and is unaffected. Exception: when SetConsoleHandler
// was called, non-API paths (anything outside /nexus.v1.*) are served
// by the console handler without the token check — see loopbackHandler.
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
	// to rely on. The handler is h2c: AttachStream is a server-streaming
	// RPC and a plain HTTP/1.1 server answers it 505 (integration catch,
	// 2026-12-09 — M4's CLI already speaks h2c).
	go func() {
		_ = (&http.Server{Handler: s.loopbackHandler()}).Serve(ln)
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
// (TerminalService.AttachStream) legitimately idles for minutes, and a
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
