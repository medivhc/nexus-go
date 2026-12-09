package routing

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Internal SOCKS5 server: the loopback hand-off mihomo sends .internal
// traffic to.
//
// mihomo's mixed-port is the user-facing entry (SOCKS5 :1080 + HTTP
// :8080). Its rule `DOMAIN-SUFFIX,internal,nexus-internal,no-resolve`
// sends .internal CONNECTs to this server as a SOCKS5 upstream, with
// the domain passed through unresolved. This server resolves the name
// against the roster (never DNS) and dials the service over a 0x03
// stream. A non-.internal name arriving here is refused: this server
// is not a general exit, it only serves the network's own names
// (public traffic stays on mihomo's MATCH,DIRECT rule).
//
// UDP is different: mihomo resolves a UDP datagram's domain target
// to an IP before the datagram reaches any proxy, so a .internal
// target arrives here as an address the .internal DNS authority
// allocated (198.18.0.0/15). This server reverses such an address
// back to the service name via that authority's table (resolveIP)
// before the namespace check — without it UDP .internal cannot
// work through the mixed port at all.
//
// The server implements the SOCKS5 subset clients need: no-auth
// greeting, CONNECT for domain and IPv4 targets, success /
// not-allowed / host-unreachable replies, and UDP ASSOCIATE (I4,
// R102/R111): a client asks for UDP, gets a relay address on
// 127.0.0.1, and sends SOCKS5-UDP-header datagrams there. .internal
// datagrams go to the service over a 0x03 UDP stream (DialService);
// public datagrams go out directly (R102, this daemon is the exit)
// or through the configured upstream SOCKS5 (R111).
//
// This server also doubles as the direct test hook for service access
// without mihomo in the path.
type socks5Server struct {
	engine   *Engine
	listener net.Listener
	// upstream is the optional upstream SOCKS5 for public UDP
	// (R111) and for via rules (EntryConfig.UpstreamSOCKS5).
	upstream string
	// resolveIP reverses an address the .internal DNS authority
	// allocated (internal_dns.go) back to the service name it
	// stands for. mihomo's UDP path resolves domain targets to
	// IPs before the datagram reaches this server, so without
	// this the name is unrecoverable; TCP CONNECTs normally
	// carry the domain, and this is only a fallback there. Nil
	// when the Entry runs without the DNS authority.
	resolveIP func(netip.Addr) (string, bool)
}

// resolveTarget maps a target back to its .internal name when it is
// an address the .internal DNS authority allocated; anything else
// passes through unchanged.
func resolveTarget(lookup func(netip.Addr) (string, bool), host string) string {
	if lookup == nil {
		return host
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	if name, ok := lookup(ip); ok {
		return name
	}
	return host
}

// serveSOCKS5 runs the accept loop until the listener closes.
func (s *socks5Server) serve() {
	for {
		c, err := s.listener.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *socks5Server) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	if err := s.handshake(c); err != nil {
		return
	}
	// The deadline covered the handshake + request; clear it for the
	// pump, which is bounded by stream close instead.
	_ = c.SetDeadline(time.Time{})
	cmd, target, port, err := s.readRequest(c)
	if err != nil {
		return
	}
	switch cmd {
	case 0x03: // UDP ASSOCIATE (R102/R111)
		s.handleUDPAssociate(c)
		return
	case 0x01: // CONNECT
	default:
		_ = writeSocksReply(c, 0x07, nil, 0) // command not supported
		return
	}
	// A target that arrived as an allocated .internal address
	// (mihomo's UDP path resolves domains to IPs first) maps back
	// to its service name before the namespace check.
	target = resolveTarget(s.resolveIP, target)
	if _, ok := ParseInternalName(target); !ok {
		// Not our namespace: a public name here means mihomo
		// mis-routed, or a direct client asking for a public
		// target. A via rule with a socks5 upstream is the one
		// exception: the daemon dials the upstream and pumps
		// (R42 via upstream). Anything else is refused, never
		// dialled directly — failing closed keeps the .internal
		// boundary airtight.
		if err := s.handlePublicConnect(c, target, port); err != nil {
			_ = writeSocksReply(c, 0x04, nil, 0) // host unreachable
			return
		}
		return
	}
	ctx := context.Background()
	stream, err := s.engine.DialService(ctx, target, port, "tcp")
	if err != nil {
		_ = writeSocksReply(c, 0x04, nil, 0) // host unreachable
		return
	}
	defer stream.Close()
	if err := writeSocksReply(c, 0x00, net.ParseIP("127.0.0.1"), 0); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(stream, c)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(c, stream)
		done <- struct{}{}
	}()
	<-done
}

// handlePublicConnect serves a CONNECT to a public target: only a
// matching via rule with a socks5 upstream is honoured (the daemon
// CONNECTs through the upstream and pumps). A via rule naming a
// device exit, a block rule, or no rule at all all refuse — the
// internal server is not a general exit (public traffic stays on
// mihomo's MATCH,DIRECT rule).
func (s *socks5Server) handlePublicConnect(c net.Conn, host string, port int) error {
	rules, err := s.engine.Rules()
	if err != nil {
		return err
	}
	r, ok := MatchRule(rules, "", host)
	if !ok {
		return fmt.Errorf("routing: socks5: public target %s is not served by the internal server (no rule)", host)
	}
	if r.Action == ActionBlock {
		return fmt.Errorf("routing: socks5: public target %s is blocked by rule %+v", host, ruleShort(r))
	}
	if r.Action != ActionVia || !strings.HasPrefix(r.ViaTarget, "socks5://") {
		return fmt.Errorf("routing: socks5: public target %s has no usable via rule (action %s)", host, r.Action)
	}
	upstream := strings.TrimPrefix(r.ViaTarget, "socks5://")
	remote, err := socks5DialTCP(upstream, host, port)
	if err != nil {
		return fmt.Errorf("routing: socks5: upstream %s dial %s:%d: %w", upstream, host, port, err)
	}
	defer remote.Close()
	if err := writeSocksReply(c, 0x00, net.ParseIP("127.0.0.1"), 0); err != nil {
		return err
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remote, c)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(c, remote)
		done <- struct{}{}
	}()
	<-done
	return nil
}

// handshake reads the SOCKS5 greeting and selects no-auth (0x00). Any
// client offering only other methods is refused.
func (s *socks5Server) handshake(c net.Conn) error {
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != 0x05 {
		return fmt.Errorf("routing: socks5: bad version %d", hdr[0])
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return err
	}
	for _, m := range methods {
		if m == 0x00 {
			_, err := c.Write([]byte{0x05, 0x00})
			return err
		}
	}
	_, _ = c.Write([]byte{0x05, 0xff})
	return fmt.Errorf("routing: socks5: client offers no no-auth method")
}

// readRequest reads a SOCKS5 request and returns (command, host,
// port). CONNECT (0x01) and UDP ASSOCIATE (0x03) are served;
// anything else gets "command not supported".
func (s *socks5Server) readRequest(c net.Conn) (byte, string, int, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return 0, "", 0, err
	}
	if hdr[0] != 0x05 {
		return 0, "", 0, fmt.Errorf("routing: socks5: bad version %d", hdr[0])
	}
	if hdr[1] != 0x01 && hdr[1] != 0x03 {
		_ = writeSocksReply(c, 0x07, nil, 0) // command not supported
		return 0, "", 0, fmt.Errorf("routing: socks5: command 0x%02x not supported", hdr[1])
	}
	var host string
	switch hdr[3] {
	case 0x01: // IPv4
		var ip [4]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return 0, "", 0, err
		}
		host = net.IP(ip[:]).String()
	case 0x03: // domain
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return 0, "", 0, err
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(c, b); err != nil {
			return 0, "", 0, err
		}
		host = string(b)
	case 0x04: // IPv6
		var ip [16]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return 0, "", 0, err
		}
		host = net.IP(ip[:]).String()
	default:
		_ = writeSocksReply(c, 0x08, nil, 0) // address type not supported
		return 0, "", 0, fmt.Errorf("routing: socks5: address type 0x%02x not supported", hdr[3])
	}
	var pb [2]byte
	if _, err := io.ReadFull(c, pb[:]); err != nil {
		return 0, "", 0, err
	}
	return hdr[1], host, int(binary.BigEndian.Uint16(pb[:])), nil
}

// writeSocksReply writes a SOCKS5 reply. rep 0x00 is success; ip/port
// are the bound address (127.0.0.1:0 on success here — the client
// never uses it, it only needs the success byte).
func writeSocksReply(w io.Writer, rep byte, ip net.IP, port int) error {
	v4 := ip.To4()
	if v4 == nil {
		v4 = net.IPv4zero
	}
	reply := []byte{0x05, rep, 0x00, 0x01, v4[0], v4[1], v4[2], v4[3], byte(port >> 8), byte(port)}
	_, err := w.Write(reply)
	return err
}

// --- UDP ASSOCIATE (R102/R111) ---

// packetSession is one UDP target behind an ASSOCIATE relay: one
// Write is one datagram out, ReadPacket returns one datagram in.
type packetSession interface {
	WritePacket(p []byte) error
	ReadPacket() ([]byte, error)
	Close() error
}

// udpAssociateRelay is the per-client UDP relay for one ASSOCIATE:
// it owns a UDP socket on 127.0.0.1, a session per target, and dies
// when the client's TCP connection closes.
type udpAssociateRelay struct {
	engine   *Engine
	upstream string
	// resolveIP reverses an allocated .internal address back to
	// its service name (see socks5Server.resolveIP).
	resolveIP func(netip.Addr) (string, bool)
	pc        *net.UDPConn
	client    *net.UDPAddr // set by the first datagram (the client)

	mu       sync.Mutex
	sessions map[string]packetSession
	done     chan struct{}
	once     sync.Once
}

func (r *udpAssociateRelay) close() {
	r.once.Do(func() {
		close(r.done)
		r.pc.Close()
		r.mu.Lock()
		for _, s := range r.sessions {
			s.Close()
		}
		r.mu.Unlock()
	})
}

// sessionFor returns the session for target (host:port), creating
// it on first use: .internal targets go over a 0x03 UDP service
// stream; public targets go direct (R102) or through the upstream
// SOCKS5 (R111). A target that arrived as an allocated .internal
// address (mihomo's UDP path resolves domains to IPs first) is
// mapped back to its service name before the namespace check.
func (r *udpAssociateRelay) sessionFor(host string, port int) (packetSession, error) {
	// The reply header must be addressed from the target exactly
	// as the client addressed it (replyHost), NOT from the
	// resolved service name: mihomo's SOCKS5 outbound parses the
	// reply's from-address with Addr.UDPAddr(), which returns nil
	// for a domain (ATYP 0x03) and drops the reply silently — so a
	// datagram mihomo addressed to an allocated .internal IP
	// (198.18.0.1) must come back addressed from that IP, even
	// though the session itself dials the resolved service name.
	// Live-caught 2026-12-09: the rule matched and the echo ran,
	// but the reply never reached the client.
	replyHost := host
	host = resolveTarget(r.resolveIP, host)
	key := net.JoinHostPort(host, fmt.Sprint(port))
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.sessions[key]; ok {
		return s, nil
	}
	var s packetSession
	var err error
	if _, ok := ParseInternalName(host); ok {
		var stream io.ReadWriteCloser
		stream, err = r.engine.DialService(context.Background(), host, port, "udp")
		if err == nil {
			s = &servicePacketSession{rw: stream}
		}
	} else if r.upstream != "" {
		s, err = newUpstreamUDPSession(r.upstream, host, port)
	} else {
		var c *net.UDPConn
		var addr *net.UDPAddr
		addr, err = net.ResolveUDPAddr("udp", key)
		if err == nil {
			c, err = net.DialUDP("udp", nil, addr)
		}
		if err == nil {
			s = &directUDPSession{conn: c}
		}
	}
	if err != nil {
		return nil, err
	}
	r.sessions[key] = s
	go r.pumpSession(key, s, replyHost, port)
	return s, nil
}

// pumpSession reads datagrams from one session and forwards them to
// the SOCKS5 client, wrapped in a SOCKS5 UDP header addressed from
// the target as the client addressed it (see sessionFor: a
// domain from-address is dropped by mihomo's outbound parser).
func (r *udpAssociateRelay) pumpSession(key string, s packetSession, host string, port int) {
	for {
		pkt, err := s.ReadPacket()
		if err != nil {
			r.mu.Lock()
			delete(r.sessions, key)
			r.mu.Unlock()
			return
		}
		hdr, err := buildUDPHeader(host, port, pkt)
		if err != nil {
			continue
		}
		r.mu.Lock()
		client := r.client
		r.mu.Unlock()
		if client == nil {
			continue
		}
		if _, err := r.pc.WriteToUDP(hdr, client); err != nil {
			return
		}
	}
}

// serve reads SOCKS5 UDP datagrams from the client and forwards
// them to the right session. It ends when the client TCP connection
// closes (close() closes pc, unblocking the read).
func (r *udpAssociateRelay) serve() {
	buf := make([]byte, 65535)
	for {
		_ = r.pc.SetReadDeadline(time.Now().Add(30 * time.Second))
		n, addr, err := r.pc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		r.mu.Lock()
		if r.client == nil {
			r.client = addr
		}
		r.mu.Unlock()
		host, port, payload, err := parseUDPHeader(buf[:n])
		if err != nil {
			continue
		}
		s, err := r.sessionFor(host, port)
		if err != nil {
			continue
		}
		_ = s.WritePacket(payload)
	}
}

// handleUDPAssociate serves one UDP ASSOCIATE request on the
// already-handshaken TCP connection c: it binds a UDP relay on
// 127.0.0.1, replies with its address, and runs the relay until c
// closes.
func (s *socks5Server) handleUDPAssociate(c net.Conn) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		_ = writeSocksReply(c, 0x01, nil, 0)
		return
	}
	relay := &udpAssociateRelay{
		engine: s.engine, upstream: s.upstream, pc: pc,
		resolveIP: s.resolveIP,
		sessions:  make(map[string]packetSession),
		done:      make(chan struct{}),
	}
	addr := pc.LocalAddr().(*net.UDPAddr)
	if err := writeSocksReply(c, 0x00, addr.IP, addr.Port); err != nil {
		relay.close()
		return
	}
	go relay.serve()
	// The TCP connection is the association's lifetime: read until
	// the client closes it (or goes silent for 5 minutes), then
	// tear the relay down.
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Minute))
	buf := make([]byte, 1)
	_, _ = c.Read(buf)
	relay.close()
}

// servicePacketSession adapts a DialService UDP stream (framed
// packets) to packetSession.
type servicePacketSession struct {
	rw io.ReadWriteCloser
}

func (s *servicePacketSession) WritePacket(p []byte) error {
	if w, ok := s.rw.(interface{ WritePacket([]byte) error }); ok {
		return w.WritePacket(p)
	}
	_, err := s.rw.Write(p)
	return err
}

func (s *servicePacketSession) ReadPacket() ([]byte, error) {
	if r, ok := s.rw.(interface{ ReadPacket() ([]byte, error) }); ok {
		return r.ReadPacket()
	}
	buf := make([]byte, 65535)
	n, err := s.rw.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (s *servicePacketSession) Close() error { return s.rw.Close() }

// directUDPSession is one directly-dialled UDP target.
type directUDPSession struct {
	conn *net.UDPConn
}

func (s *directUDPSession) WritePacket(p []byte) error {
	_, err := s.conn.Write(p)
	return err
}

func (s *directUDPSession) ReadPacket() ([]byte, error) {
	buf := make([]byte, 65535)
	n, err := s.conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (s *directUDPSession) Close() error { return s.conn.Close() }

// parseUDPHeader decodes a SOCKS5 UDP datagram: RSV(2) FRAG(1)
// ATYP(1) DST.ADDR DST.PORT DATA. Fragmented datagrams (FRAG != 0)
// are refused — the relay never reassembles fragments.
func parseUDPHeader(b []byte) (host string, port int, payload []byte, err error) {
	if len(b) < 4 {
		return "", 0, nil, fmt.Errorf("routing: socks5 udp: datagram too short")
	}
	if b[2] != 0 {
		return "", 0, nil, fmt.Errorf("routing: socks5 udp: fragmented datagrams are not supported")
	}
	rest := b[3:]
	switch rest[0] {
	case 0x01:
		if len(rest) < 7 {
			return "", 0, nil, fmt.Errorf("routing: socks5 udp: short ipv4 header")
		}
		host = net.IP(rest[1:5]).String()
		port = int(binary.BigEndian.Uint16(rest[5:7]))
		payload = rest[7:]
	case 0x03:
		if len(rest) < 2 {
			return "", 0, nil, fmt.Errorf("routing: socks5 udp: short domain header")
		}
		l := int(rest[1])
		if len(rest) < 2+l+2 {
			return "", 0, nil, fmt.Errorf("routing: socks5 udp: short domain header")
		}
		host = string(rest[2 : 2+l])
		port = int(binary.BigEndian.Uint16(rest[2+l : 2+l+2]))
		payload = rest[2+l+2:]
	case 0x04:
		if len(rest) < 19 {
			return "", 0, nil, fmt.Errorf("routing: socks5 udp: short ipv6 header")
		}
		host = net.IP(rest[1:17]).String()
		port = int(binary.BigEndian.Uint16(rest[17:19]))
		payload = rest[19:]
	default:
		return "", 0, nil, fmt.Errorf("routing: socks5 udp: address type 0x%02x not supported", rest[0])
	}
	return host, port, payload, nil
}

// buildUDPHeader wraps a payload as a SOCKS5 UDP datagram addressed
// from host:port.
func buildUDPHeader(host string, port int, payload []byte) ([]byte, error) {
	out := []byte{0x00, 0x00, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, 0x01)
			out = append(out, v4...)
		} else {
			out = append(out, 0x04)
			out = append(out, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, fmt.Errorf("routing: socks5 udp: host too long")
		}
		out = append(out, 0x03, byte(len(host)))
		out = append(out, host...)
	}
	out = append(out, byte(port>>8), byte(port))
	return append(out, payload...), nil
}

// --- upstream SOCKS5 client (R111) ---

// socks5DialTCP CONNECTs to host:port through the upstream SOCKS5
// at upstreamAddr ("host:port", no auth).
func socks5DialTCP(upstreamAddr, host string, port int) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", upstreamAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		c.Close()
		return nil, err
	}
	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		c.Close()
		return nil, err
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		c.Close()
		return nil, fmt.Errorf("routing: upstream socks5 %s refused no-auth", upstreamAddr)
	}
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, err
	}
	// Reply: VER REP RSV ATYP BND.ADDR BND.PORT. Read the fixed head,
	// then the address by type.
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		c.Close()
		return nil, err
	}
	if head[1] != 0x00 {
		c.Close()
		return nil, fmt.Errorf("routing: upstream socks5 %s CONNECT failed (rep 0x%02x)", upstreamAddr, head[1])
	}
	switch head[3] {
	case 0x01:
		var b [6]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			c.Close()
			return nil, err
		}
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			c.Close()
			return nil, err
		}
		b := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(c, b); err != nil {
			c.Close()
			return nil, err
		}
	case 0x04:
		var b [18]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			c.Close()
			return nil, err
		}
	default:
		c.Close()
		return nil, fmt.Errorf("routing: upstream socks5 %s bad reply address type 0x%02x", upstreamAddr, head[3])
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// upstreamUDPSession is one UDP ASSOCIATE through an upstream
// SOCKS5: the daemon holds the TCP association open and sends
// datagrams to the relay address the upstream returned. One session
// serves one target (the relay keys sessions by host:port).
type upstreamUDPSession struct {
	tcp   net.Conn
	udp   *net.UDPConn
	relay *net.UDPAddr
	host  string
	port  int
}

func newUpstreamUDPSession(upstreamAddr, host string, port int) (*upstreamUDPSession, error) {
	c, err := net.DialTimeout("tcp", upstreamAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		c.Close()
		return nil, err
	}
	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		c.Close()
		return nil, err
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		c.Close()
		return nil, fmt.Errorf("routing: upstream socks5 %s refused no-auth", upstreamAddr)
	}
	if _, err := c.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		c.Close()
		return nil, err
	}
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		c.Close()
		return nil, err
	}
	if head[1] != 0x00 {
		c.Close()
		return nil, fmt.Errorf("routing: upstream socks5 %s UDP ASSOCIATE failed (rep 0x%02x)", upstreamAddr, head[1])
	}
	var relay *net.UDPAddr
	switch head[3] {
	case 0x01:
		var b [6]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			c.Close()
			return nil, err
		}
		relay = &net.UDPAddr{IP: net.IP(b[0:4]), Port: int(binary.BigEndian.Uint16(b[4:6]))}
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			c.Close()
			return nil, err
		}
		b := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(c, b); err != nil {
			c.Close()
			return nil, err
		}
		relay, err = net.ResolveUDPAddr("udp", net.JoinHostPort(string(b[:l[0]]), fmt.Sprint(binary.BigEndian.Uint16(b[l[0]:]))))
		if err != nil {
			c.Close()
			return nil, err
		}
	default:
		c.Close()
		return nil, fmt.Errorf("routing: upstream socks5 %s bad relay address type 0x%02x", upstreamAddr, head[3])
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		c.Close()
		return nil, err
	}
	return &upstreamUDPSession{tcp: c, udp: udp, relay: relay, host: host, port: port}, nil
}

func (s *upstreamUDPSession) WritePacket(p []byte) error {
	hdr, err := buildUDPHeader(s.host, s.port, p)
	if err != nil {
		return err
	}
	_, err = s.udp.WriteToUDP(hdr, s.relay)
	return err
}

func (s *upstreamUDPSession) ReadPacket() ([]byte, error) {
	buf := make([]byte, 65535)
	n, err := s.udp.Read(buf)
	if err != nil {
		return nil, err
	}
	_, _, payload, err := parseUDPHeader(buf[:n])
	return payload, err
}

func (s *upstreamUDPSession) Close() error {
	_ = s.udp.Close()
	return s.tcp.Close()
}
