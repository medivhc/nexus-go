// Package transport wraps QUIC (quic-go) and exposes it to the rest of the
// system behind the Conn/Path interfaces from DESIGN M1. Upper layers never
// touch quic-go directly.
package transport

import (
	"context"
	"crypto/tls"
	"net/netip"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/quic-go/quic-go"
)

// StreamKind is the first byte of every QUIC stream (DESIGN §4).
type StreamKind byte

const (
	StreamControl  StreamKind = 0x01
	StreamTerminal StreamKind = 0x02
	StreamService  StreamKind = 0x03
	StreamFile     StreamKind = 0x04
	StreamRelay    StreamKind = 0x05
)

// Conn is one QUIC connection to a peer, possibly over several paths.
type Conn interface {
	OpenStream(kind StreamKind) (quic.Stream, error)
	AcceptStream(ctx context.Context) (quic.Stream, error)
	SendDatagram([]byte) error
	// ReceiveDatagram receives one datagram. UDP service forwarding
	// (M5) needs the receive side too; the scaffold only had Send.
	ReceiveDatagram(ctx context.Context) ([]byte, error)
	Paths() []core.Path
	ConnectionState() quic.ConnectionState
	Close() error
}

// Transport dials and listens for QUIC connections.
type Transport interface {
	Dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (Conn, error)
	Listen(addr netip.AddrPort) error
	// Accept returns the next inbound connection. The scaffold had
	// Listen but no way to obtain accepted connections; added at freeze.
	Accept(ctx context.Context) (Conn, error)
	Close() error
}

// DialAddr dials a QUIC connection. Verified pattern (Context7 quic-go):
// quic.DialAddr with a TLS config carrying ServerName and NextProtos.
func DialAddr(ctx context.Context, addr string, tlsConf *tls.Config, quicConf *quic.Config) (*quic.Conn, error) {
	return quic.DialAddr(ctx, addr, tlsConf, quicConf)
}

// DefaultQUICConfig is the base quic.Config: datagrams on (UDP service
// forwarding prefers datagrams), 0-RTT off by default — callers enable it
// only for idempotent control frames.
func DefaultQUICConfig() *quic.Config {
	return &quic.Config{EnableDatagrams: true}
}
