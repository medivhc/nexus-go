package routing

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/observe"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/transport"
)

// Service stream wire (0x03, DESIGN §4), I2 form.
//
// The kind byte (0x03) is consumed by the dispatcher (relay.Server or
// the relay endpoint) before this code runs; the client writes it as
// the first byte on the stream in both the direct and the relayed
// case (on a relayed connection the kind travels inside the first
// RelayFrame payload — see relay.PoolImpl.OpenStream).
//
// After the kind byte:
//
//	client -> server: one length-prefixed frame carrying a JSON
//	                    serviceHeader {name, port, proto}
//	server -> client: one status frame (relay.WriteStatusFrame):
//	                    ok, or error + reason text
//	then, for proto tcp/http: raw bytes both ways until close.
//	then, for proto udp: length-prefixed frames, one UDP packet per
//	                    frame, both ways, until close.
//
// UDP rides a stream, not QUIC datagrams: the relay Conn abstraction
// exposes no datagram send/receive, and the daemon's accept loop does
// not plumb datagrams at all, so a datagram-native UDP path would need
// M6 surgery for no I2 benefit. The framed form preserves UDP packet
// boundaries and the request/response shape, which is what a UDP
// service needs; native datagrams (DESIGN §4, R91) are I4 debt. The
// header's proto field is what selects the pump, so a future
// datagram transport can reuse the same header.
//
// Admission: the dispatcher checks roster membership + revocation of
// the requesting peer, then checks the requested name+port against
// this daemon's own published services. A stream from a non-member,
// a revoked peer, or for an unpublished service is refused with a
// reason, never silently served.
//
// Revocation of a live service stream: service streams ride on QUIC
// connections, and the daemon terminates a newly revoked peer's live
// connections through relay.Server.TerminatePeers (Phase 1). Closing
// the connection closes its streams; a relayed stream's far leg is
// torn down by the relay pump when the requester's leg dies. The
// dispatcher keeps no separate registry — the connection is the
// session. (M4's terminal sessions are the ones that need
// session-level termination; services do not.)
const (
	// serviceHeaderTimeout bounds the header read/write on a service
	// stream. A peer that opens a stream and goes silent must not
	// hold the handler goroutine forever.
	serviceHeaderTimeout = 30 * time.Second
	// serviceDialTimeout bounds the dispatcher's loopback dial to the
	// published service's local port.
	serviceDialTimeout = 5 * time.Second
	// serviceDialBudget bounds one DialService attempt (direct dial
	// plus, on failure, the relay fallback).
	serviceDialBudget = 30 * time.Second
)

// serviceHeader is the first frame on a 0x03 stream.
type serviceHeader struct {
	Name  string `json:"name"`  // full <service>.<device>.internal
	Port  int    `json:"port"`  // port the caller wants (from its SOCKS/HTTP request)
	Proto string `json:"proto"` // tcp | udp | http
}

// writeServiceHeader writes the header frame. w must accept the raw
// frame helpers (relay.WriteRawFrame).
func writeServiceHeader(w io.Writer, h serviceHeader) error {
	b, err := json.Marshal(h)
	if err != nil {
		return err
	}
	return relay.WriteRawFrame(w, b)
}

// readServiceHeader reads one header frame.
func readServiceHeader(r io.Reader) (serviceHeader, error) {
	var h serviceHeader
	b, err := relay.ReadRawFrame(r)
	if err != nil {
		return h, err
	}
	if err := json.Unmarshal(b, &h); err != nil {
		return h, fmt.Errorf("routing: bad service header: %w", err)
	}
	return h, nil
}

// setDeadline sets a read deadline when the stream supports one (real
// QUIC streams do; in-memory pipes in tests do not). A stream without
// deadline support is left alone — the caller still bounds the
// exchange by closing the stream.
func setDeadline(s io.ReadWriter, t time.Time) {
	if d, ok := s.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = d.SetReadDeadline(t)
	}
}

func clearDeadline(s io.ReadWriter) { setDeadline(s, time.Time{}) }

func setWriteDeadline(s io.ReadWriter, t time.Time) {
	if d, ok := s.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = d.SetWriteDeadline(t)
	}
}

func clearWriteDeadline(s io.ReadWriter) { setWriteDeadline(s, time.Time{}) }

// packetConn is the UDP socket pumpUDP talks to: one Write is one
// datagram out, one Read is one datagram in. *net.UDPConn satisfies
// it; tests substitute an in-memory fake.
type packetConn interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Close() error
	SetReadDeadline(time.Time) error
}

// dialUDP dials the local UDP service on port. It honours
// ServiceDispatcher.DialUDP when set (test seam); otherwise it dials
// 127.0.0.1:port with net.DialUDP.
func (d *ServiceDispatcher) dialUDP(port int) (packetConn, error) {
	if d.DialUDP != nil {
		return d.DialUDP(port)
	}
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
	if err != nil {
		return nil, err
	}
	return net.DialUDP("udp", nil, addr)
}

// ServiceDispatcher serves inbound 0x03 service streams: it admits
// the requester, resolves the requested service against this daemon's
// own published registry, and pumps bytes to the service's loopback
// port. One Handle call serves one stream.
type ServiceDispatcher struct {
	Engine *Engine
	// Logger, if non-nil, receives one line per refused stream.
	Logger interface {
		Printf(format string, args ...any)
	}
	// DialUDP, when non-nil, replaces net.DialUDP for the UDP pump
	// (test seam — see pumpUDP). Production leaves it nil.
	DialUDP func(port int) (packetConn, error)
}

func (d *ServiceDispatcher) logf(format string, args ...any) {
	if d.Logger != nil {
		d.Logger.Printf(format, args...)
	}
}

// Handle serves one service stream from peer. stream is closed by the
// caller (relay.Server closes it when Handle returns); Handle closes
// the loopback connection it dials.
func (d *ServiceDispatcher) Handle(ctx context.Context, peer core.PeerID, stream relay.Stream) {
	if err := d.serve(ctx, peer, stream); err != nil {
		d.logf("service stream from %x: %v", peer, err)
	}
}

func (d *ServiceDispatcher) serve(ctx context.Context, peer core.PeerID, stream relay.Stream) error {
	// The header is read FIRST, before any admission decision. The
	// exchange is always client-writes-header -> server-writes-status;
	// refusing before the read would deadlock a client that has
	// already written its header on a synchronous transport (a
	// net.Pipe in tests, and a QUIC stream with a full buffer in
	// production). Reading the header costs nothing: it is bounded
	// by the deadline and by MaxFrameSize, and no service is touched
	// until admission passes below.
	setDeadline(stream, time.Now().Add(serviceHeaderTimeout))
	hdr, err := readServiceHeader(stream)
	clearDeadline(stream)
	if err != nil {
		return fmt.Errorf("routing: read service header: %w", err)
	}
	if err := validateHeader(hdr); err != nil {
		return d.refuse(stream, err)
	}
	// Admission: roster membership + revocation. The direct path
	// already passed relay.Server.handleConn's revocation check, but
	// the relayed path arrives with the relay as the connection peer,
	// so the check must happen here too, on the originator.
	if d.Engine.isRevoked(peer) {
		return d.refuse(stream, fmt.Errorf("routing: peer %x is revoked", peer))
	}
	if !d.Engine.isMember(peer) {
		return d.refuse(stream, fmt.Errorf("routing: peer %x is not a roster member", peer))
	}
	svc, ok := d.Engine.LookupService(hdr.Name)
	if !ok {
		return d.refuse(stream, fmt.Errorf("routing: service %q is not published on this device", hdr.Name))
	}
	if svc.Port != hdr.Port {
		return d.refuse(stream, fmt.Errorf("routing: service %q is published on port %d, not %d", hdr.Name, svc.Port, hdr.Port))
	}
	if svc.Proto != hdr.Proto {
		return d.refuse(stream, fmt.Errorf("routing: service %q is published as %s, not %s", hdr.Name, svc.Proto, hdr.Proto))
	}
	setWriteDeadline(stream, time.Now().Add(serviceHeaderTimeout))
	err = relay.WriteStatusFrame(stream, true, nil)
	clearWriteDeadline(stream)
	if err != nil {
		return fmt.Errorf("routing: write service ack: %w", err)
	}
	// Established: record the service connection (M12). The path
	// (direct vs relayed) is not visible at this layer — the
	// dispatcher serves both — so Via is left empty here; the
	// dial-side record and the QUIC connection record carry it.
	// A refused stream is not a connection and is not recorded.
	d.Engine.observe().Connection(observe.ConnectionEvent{
		At: time.Now(), ID: observe.NewID(), Kind: "service",
		Direction: "in", Peer: hex.EncodeToString(peer[:]),
		Service: hdr.Name, Status: "ok",
	})
	switch hdr.Proto {
	case "udp":
		return d.pumpUDP(ctx, stream, hdr.Name, hdr.Port)
	default: // tcp, http: raw byte pump
		return d.pumpTCP(ctx, stream, hdr.Name, hdr.Port)
	}
}

// refuse answers a service request with an error status frame and
// returns the refusal as the handler error (so the caller logs the
// reason once).
func (d *ServiceDispatcher) refuse(stream relay.Stream, err error) error {
	setWriteDeadline(stream, time.Now().Add(serviceHeaderTimeout))
	_ = relay.WriteStatusFrame(stream, false, []byte(err.Error()))
	clearWriteDeadline(stream)
	return err
}

// validateHeader checks a decoded service header.
func validateHeader(h serviceHeader) error {
	parsed, ok := ParseInternalName(h.Name)
	if !ok {
		return fmt.Errorf("routing: %q is not an .internal service name", h.Name)
	}
	if parsed.Service == "" {
		return fmt.Errorf("routing: %q names a device, not a service", h.Name)
	}
	if h.Port < 1 || h.Port > 65535 {
		return fmt.Errorf("routing: bad service port %d", h.Port)
	}
	if h.Proto != "tcp" && h.Proto != "udp" && h.Proto != "http" {
		return fmt.Errorf("routing: bad service proto %q", h.Proto)
	}
	return nil
}

// pumpTCP dials the service's loopback TCP port and copies bytes both
// ways until either side closes.
func (d *ServiceDispatcher) pumpTCP(ctx context.Context, stream relay.Stream, svcName string, port int) error {
	dialer := net.Dialer{Timeout: serviceDialTimeout}
	start := time.Now()
	local, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
	latency := time.Since(start)
	if err != nil {
		// The service was admitted but its local port is down: that
		// is a health observation (R119), not just a dial error.
		d.Engine.observe().ServiceHealth(observe.ServiceHealthEvent{
			At: time.Now(), Service: svcName,
			Health: string(core.HealthUnknown), LatencyMs: latency.Milliseconds(),
			Port: port, Proto: "tcp",
		})
		return fmt.Errorf("routing: dial local service :%d: %w", port, err)
	}
	d.Engine.observe().ServiceHealth(observe.ServiceHealthEvent{
		At: time.Now(), Service: svcName,
		Health: string(core.HealthOK), LatencyMs: latency.Milliseconds(),
		Port: port, Proto: "tcp",
	})
	defer local.Close()
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(local, stream)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(stream, local)
		done <- struct{}{}
	}()
	select {
	case <-ctx.Done():
	case <-done:
	}
	// One direction ended: close both ends so the other copy
	// unblocks, then wait briefly for it to finish.
	_ = local.Close()
	_ = stream.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
	return nil
}

// pumpUDP dials the service's loopback UDP port and forwards framed
// packets both ways: one stream frame == one UDP datagram, in both
// directions. Packet boundaries are preserved; ordering and loss
// follow the underlying QUIC stream (ordered, reliable) rather than
// raw UDP — that is the documented I2 deviation from datagram-native
// forwarding (see the package doc).
//
// The UDP socket comes from d.dialUDP (net.DialUDP by default). The
// seam exists so tests can drive the pump with an in-memory packet
// conn: the sandbox cannot deliver a UDP reply to any socket at all
// (loopback sendto to a listening socket's peer is EPERM / silently
// dropped — verified 2026-12-09), so a real-socket round-trip test
// cannot pass there even though the production code is correct.
func (d *ServiceDispatcher) pumpUDP(ctx context.Context, stream relay.Stream, svcName string, port int) error {
	start := time.Now()
	local, err := d.dialUDP(port)
	latency := time.Since(start)
	if err != nil {
		d.Engine.observe().ServiceHealth(observe.ServiceHealthEvent{
			At: time.Now(), Service: svcName,
			Health: string(core.HealthUnknown), LatencyMs: latency.Milliseconds(),
			Port: port, Proto: "udp",
		})
		return fmt.Errorf("routing: dial local UDP service :%d: %w", port, err)
	}
	d.Engine.observe().ServiceHealth(observe.ServiceHealthEvent{
		At: time.Now(), Service: svcName,
		Health: string(core.HealthOK), LatencyMs: latency.Milliseconds(),
		Port: port, Proto: "udp",
	})
	defer local.Close()

	done := make(chan struct{})
	var once sync.Once
	closeDone := func() { once.Do(func() { close(done) }) }

	// Stream frames -> UDP packets.
	go func() {
		defer closeDone()
		for {
			pkt, err := relay.ReadRawFrame(stream)
			if err != nil {
				return
			}
			if _, err := local.Write(pkt); err != nil {
				return
			}
		}
	}()
	// UDP packets -> stream frames. The UDP read is deadline-bounded
	// in a loop so stream closure (which closes local via the
	// deferred Close after pumpUDP returns... no: local is closed
	// by the deferred Close only on return) — instead the loop
	// watches done: when the frame reader exits, done closes and
	// this loop's next deadline expiry ends it.
	go func() {
		defer closeDone()
		buf := make([]byte, 65535)
		for {
			_ = local.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			n, err := local.Read(buf)
			if err != nil {
				select {
				case <-done:
					return
				default:
				}
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					select {
					case <-done:
						return
					case <-ctx.Done():
						return
					default:
						continue
					}
				}
				return
			}
			if err := relay.WriteRawFrame(stream, buf[:n]); err != nil {
				return
			}
		}
	}()
	select {
	case <-ctx.Done():
	case <-done:
	}
	_ = stream.Close()
	return nil
}

// --- client side: DialService ---

// DialService opens a service stream to the device owning name and
// returns the stream after the target has acked the header. The
// caller pumps bytes on it (TCP/HTTP) or framed packets (UDP, via
// ServiceUDPConn). The stream must be closed by the caller.
//
// Path selection: direct first; on direct-dial failure, relay via the
// pool (the M1/M6 fallback shape). A target on this device is dialed
// on the loopback directly — no QUIC round-trip for a local service.
// The requested port is the caller's port (from its SOCKS/HTTP
// request); the target checks it against its published services.
//
// Every call — success or failure — records one M12 service
// connection event (R106/R120): service, peer, via/exit and the
// dial latency. A refused stream is recorded as failed, not silent.
func (e *Engine) DialService(ctx context.Context, name string, port int, proto string) (io.ReadWriteCloser, error) {
	start := time.Now()
	rc, peer, via, exit, err := e.dialService(ctx, name, port, proto)
	ev := observe.ConnectionEvent{
		At: time.Now(), ID: observe.NewID(), Kind: "service",
		Direction: "out", Peer: peer, Service: name,
		Via: via, Exit: exit, Status: "ok",
		RTTMs: time.Since(start).Milliseconds(),
	}
	if err != nil {
		ev.Status = "failed"
		ev.Error = err.Error()
	}
	e.observe().Connection(ev)
	return rc, err
}

// dialService is DialService's body: it returns the stream plus the
// peer hex and the via/exit the dial actually used ("" on the failure
// paths where no path won).
func (e *Engine) dialService(ctx context.Context, name string, port int, proto string) (io.ReadWriteCloser, string, string, string, error) {
	if err := validateHeader(serviceHeader{Name: name, Port: port, Proto: proto}); err != nil {
		return nil, "", "", "", err
	}
	res, err := e.Resolve(name)
	if err != nil {
		return nil, "", "", "", err
	}
	peerHex := hex.EncodeToString(res.Device.PeerID[:])
	if res.Device.PeerID == e.Self {
		// Local service: loopback dial, no QUIC involved.
		if proto == "udp" {
			c, err := dialLocalUDP(port)
			return c, peerHex, "direct", "local", err
		}
		d := net.Dialer{Timeout: serviceDialTimeout}
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
		if err != nil {
			return nil, peerHex, "direct", "local", fmt.Errorf("routing: dial local service %s :%d: %w", name, port, err)
		}
		return c, peerHex, "direct", "local", nil
	}
	if e.Dialer == nil {
		return nil, peerHex, "", "", errors.New("routing: no dialer configured for remote service access")
	}
	ctx, cancel := context.WithTimeout(ctx, serviceDialBudget)
	defer cancel()

	via := "direct"
	conn, err := e.Dialer.Dial(ctx, res.Device.PeerID, res.Device.Addrs)
	if err != nil {
		directErr := err
		rconn, _, rerr := e.Dialer.DialViaAny(ctx, res.Device.PeerID)
		if rerr != nil {
			return nil, peerHex, "", "", fmt.Errorf("routing: dial service %s: direct failed (%v) and relay fallback failed (%w)", name, directErr, rerr)
		}
		conn = rconn
		via = "relay"
	}
	defer func() {
		if err != nil {
			_ = conn.Close()
		}
	}()
	stream, err := conn.OpenStream(transport.StreamService)
	if err != nil {
		return nil, peerHex, via, via, fmt.Errorf("routing: open service stream to %s: %w", name, err)
	}
	if err := relay.WriteKind(stream, byte(transport.StreamService)); err != nil {
		stream.Close()
		return nil, peerHex, via, via, fmt.Errorf("routing: write service kind: %w", err)
	}
	setWriteDeadline(stream, time.Now().Add(serviceHeaderTimeout))
	err = writeServiceHeader(stream, serviceHeader{Name: res.Service.Name, Port: port, Proto: proto})
	clearWriteDeadline(stream)
	if err != nil {
		stream.Close()
		return nil, peerHex, via, via, fmt.Errorf("routing: write service header: %w", err)
	}
	setDeadline(stream, time.Now().Add(serviceHeaderTimeout))
	_, err = relay.ReadStatusFrame(stream)
	clearDeadline(stream)
	if err != nil {
		stream.Close()
		return nil, peerHex, via, via, fmt.Errorf("routing: service %s refused: %w", name, err)
	}
	if proto == "udp" {
		return &ServiceUDPConn{stream: stream, conn: conn}, peerHex, via, via, nil
	}
	return &serviceStreamConn{Stream: stream, conn: conn}, peerHex, via, via, nil
}

// serviceStreamConn is the TCP/HTTP service stream: closing it also
// closes the underlying QUIC connection (a service stream owns its
// connection in I2 — one stream per dial).
type serviceStreamConn struct {
	relay.Stream
	conn relay.Conn
}

func (c *serviceStreamConn) Close() error {
	_ = c.Stream.Close()
	return c.conn.Close()
}

// dialLocalUDP returns a UDP "connection" to a local service port
// that speaks the same framed-packet protocol as a remote UDP service
// stream: WritePacket sends one datagram, ReadPacket returns one.
func dialLocalUDP(port int) (io.ReadWriteCloser, error) {
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
	if err != nil {
		return nil, fmt.Errorf("routing: resolve local UDP service :%d: %w", port, err)
	}
	c, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		return nil, fmt.Errorf("routing: dial local UDP service :%d: %w", port, err)
	}
	return &localUDPConn{UDPConn: c}, nil
}

// localUDPConn adapts a *net.UDPConn to the framed-packet
// ReadPacket/WritePacket shape (and to io.ReadWriteCloser, so callers
// that just need a byte stream still work — each Read returns one
// whole datagram).
type localUDPConn struct {
	*net.UDPConn
}

func (c *localUDPConn) ReadPacket() ([]byte, error) {
	buf := make([]byte, 65535)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (c *localUDPConn) WritePacket(p []byte) error {
	_, err := c.Write(p)
	return err
}

// ServiceUDPConn is the client side of a remote UDP service: one
// stream frame == one UDP datagram, both ways. It is returned by
// DialService for proto "udp". Like serviceStreamConn it owns its
// QUIC connection (one stream per dial in I2): Close closes the
// stream and then the connection, so a UDP dial never leaks a
// connection the way the old stream-only Close did.
type ServiceUDPConn struct {
	stream relay.Stream
	conn   relay.Conn
	rbuf   []byte // leftover bytes of the current frame (Read drains it)
	mu     sync.Mutex
}

// Read implements io.Reader: it returns one whole datagram per Read
// (frames are never split across Reads; a short buffer gets the whole
// datagram only if it fits — callers must pass a 64 KiB buffer).
func (c *ServiceUDPConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.rbuf) == 0 {
		frame, err := relay.ReadRawFrame(c.stream)
		if err != nil {
			return 0, err
		}
		c.rbuf = frame
	}
	if len(p) < len(c.rbuf) {
		return 0, errors.New("routing: UDP read buffer too small for datagram")
	}
	n := copy(p, c.rbuf)
	c.rbuf = nil
	return n, nil
}

// Write implements io.Writer: one Write is one datagram.
func (c *ServiceUDPConn) Write(p []byte) (int, error) {
	if err := relay.WriteRawFrame(c.stream, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// ReadPacket returns one whole datagram.
func (c *ServiceUDPConn) ReadPacket() ([]byte, error) {
	buf := make([]byte, 65535)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// WritePacket sends one datagram.
func (c *ServiceUDPConn) WritePacket(p []byte) error {
	_, err := c.Write(p)
	return err
}

// Close closes the service stream and then the underlying QUIC
// connection (same shape as serviceStreamConn.Close).
func (c *ServiceUDPConn) Close() error {
	_ = c.stream.Close()
	if c.conn == nil {
		return nil
	}
	return c.conn.Close()
}
