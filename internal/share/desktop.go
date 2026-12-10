package share

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// DesktopServer is one discovered remote-desktop server (R77).
type DesktopServer struct {
	Kind   string // vnc | rdp
	Port   int
	Banner string // VNC: the RFB version banner, e.g. "RFB 003.008"; RDP: "" (connect only)
}

// DiscoverDesktop finds VNC/RDP servers listening on this device
// (R77): a TCP probe of 5900 (VNC, RFB banner read) and 3389 (RDP,
// connect only). It never pretends a server exists: a port that does
// not answer is simply absent from the result, and a 5900 that
// answers without an RFB banner is reported as a listening TCP port
// with an empty banner, not as a VNC server.
//
// The probe dials 127.0.0.1 only. A VNC server bound to another
// interface is not discovered — publish it by hand with
// `nexus publish vnc <port>` when that is what you want.
func DiscoverDesktop(ctx context.Context) []DesktopServer {
	var out []DesktopServer
	type probe struct {
		kind string
		port int
	}
	for _, p := range []probe{{"vnc", 5900}, {"rdp", 3389}} {
		srv, ok := probePort(ctx, p.kind, p.port)
		if ok {
			out = append(out, srv)
		}
	}
	return out
}

func probePort(ctx context.Context, kind string, port int) (DesktopServer, bool) {
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
	if err != nil {
		return DesktopServer{}, false
	}
	defer conn.Close()
	if kind != "vnc" {
		return DesktopServer{Kind: kind, Port: port}, true
	}
	// VNC: read the RFB version banner (12 bytes, "RFB 003.008\n").
	// A server that answers without one is not a VNC server.
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		return DesktopServer{}, false
	}
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "RFB ") {
		return DesktopServer{}, false
	}
	return DesktopServer{Kind: kind, Port: port, Banner: line}, true
}
