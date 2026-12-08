package routing

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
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
// The server implements the SOCKS5 subset clients need: no-auth
// greeting, CONNECT for domain and IPv4 targets, success /
// not-allowed / host-unreachable replies. UDP ASSOCIATE is not
// implemented in I2 (no UDP entry point yet); a client asking for it
// gets "command not supported".
//
// This server also doubles as the direct test hook for service access
// without mihomo in the path.
type socks5Server struct {
	engine   *Engine
	listener net.Listener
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
	// The deadline covered the handshake + CONNECT; clear it for the
	// pump, which is bounded by stream close instead.
	_ = c.SetDeadline(time.Time{})
	target, port, err := s.readConnect(c)
	if err != nil {
		return
	}
	if _, ok := ParseInternalName(target); !ok {
		// Not our namespace: refuse, never dial it. (A public name
		// here would mean mihomo mis-routed; failing closed keeps
		// the .internal boundary airtight.)
		_ = writeSocksReply(c, 0x02, nil, 0) // not allowed by ruleset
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

// readConnect reads a CONNECT request and returns (host, port). Only
// CONNECT (0x01) is served.
func (s *socks5Server) readConnect(c net.Conn) (string, int, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return "", 0, err
	}
	if hdr[0] != 0x05 {
		return "", 0, fmt.Errorf("routing: socks5: bad version %d", hdr[0])
	}
	if hdr[1] != 0x01 {
		_ = writeSocksReply(c, 0x07, nil, 0) // command not supported
		return "", 0, fmt.Errorf("routing: socks5: command 0x%02x not supported", hdr[1])
	}
	var host string
	switch hdr[3] {
	case 0x01: // IPv4
		var ip [4]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case 0x03: // domain
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return "", 0, err
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(c, b); err != nil {
			return "", 0, err
		}
		host = string(b)
	case 0x04: // IPv6
		var ip [16]byte
		if _, err := io.ReadFull(c, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	default:
		_ = writeSocksReply(c, 0x08, nil, 0) // address type not supported
		return "", 0, fmt.Errorf("routing: socks5: address type 0x%02x not supported", hdr[3])
	}
	var pb [2]byte
	if _, err := io.ReadFull(c, pb[:]); err != nil {
		return "", 0, err
	}
	return host, int(binary.BigEndian.Uint16(pb[:])), nil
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
