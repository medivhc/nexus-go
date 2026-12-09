package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"io"
	"net/netip"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/transport"
	"github.com/quic-go/quic-go"
)

// Version is the software version announced in the join Handshake.
const Version = "0.1.0"

// DefaultCaps is the G02 capability set announced by a joining device.
// "multipath" is "app-agg-1": application-layer multi-connection
// aggregation (SPK-1). Never bare "1": that would imply RFC 9425 native
// multipath, which quic-go v0.54.0 does not have.
//
// Runtime capability labels (R148) must match what this node actually
// does: terminal/service/vault are served by every daemon, so they
// are "1"; exit is "0" until the exit-forward protocol lands (I5 —
// a via rule naming a device exit still blocks instead of drifting,
// see routing.Engine). "files" stays "0" (file sync is V1.1, M7).
func DefaultCaps() map[string]string {
	return map[string]string{
		"multipath": "app-agg-1",
		"relay":     "1",
		"files":     "0",
		"terminal":  "1",
		"service":   "1",
		"vault":     "1",
		"exit":      "0",
	}
}

// Stream is the byte stream M6 works with: the subset of a QUIC stream it
// needs. It deliberately mirrors io.ReadWriteCloser only, so both the real
// quic-go stream (via a pointer wrapper in cmd/nexus) and in-memory pipes
// (tests) implement it. See doc.go for why relay does not use quic.Stream
// directly.
type Stream interface {
	io.Reader
	io.Writer
	io.Closer
}

// Conn is one connection to a peer as M6 sees it. It mirrors
// transport.Conn in shape, except the stream type is relay.Stream and the
// authenticated peer identity is exposed directly as PeerID (parsed from
// the TLS peer certificate: D4, certificate public key == PeerID).
// Datagrams (I4, R102/R111): QUIC datagrams (RFC 9221) are exposed
// here so M5's UDP-over-exit path can use them; the transport already
// had them (Send/ReceiveDatagram on transport.Conn), relay just did
// not surface them. The framed-stream UDP service path
// (ServiceDispatcher.pumpUDP) stays the default: datagrams are
// unordered/unreliable, so a caller that needs packet boundaries
// with delivery guarantees keeps using streams.
type Conn interface {
	OpenStream(kind transport.StreamKind) (Stream, error)
	AcceptStream(ctx context.Context) (Stream, error)
	// PeerID returns the authenticated identity of the remote end.
	PeerID() (core.PeerID, error)
	// Paths returns the usable paths on this connection.
	Paths() []core.Path
	// SendDatagram sends one QUIC datagram (RFC 9221) to the peer.
	SendDatagram([]byte) error
	// ReceiveDatagram receives one QUIC datagram from the peer.
	ReceiveDatagram(ctx context.Context) ([]byte, error)
	Close() error
}

// Transport dials and listens for connections as M6 sees them. It mirrors
// transport.Transport in shape with relay.Conn as the connection type.
type Transport interface {
	// Dial dials peer at one of addrs. A zero peer means the caller does
	// not know the peer's identity yet (join): the implementation must
	// accept any ed25519 certificate and let the caller learn the peer
	// from Conn.PeerID().
	Dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (Conn, error)
	Listen(addr netip.AddrPort) error
	Accept(ctx context.Context) (Conn, error)
	Close() error
}

// PeerIDFromCertificate extracts the PeerID bound to a peer certificate
// (D4): the certificate must carry an ed25519 public key, which IS the
// PeerID. This mirrors identity.Credentials.PeerIDFromCertificate without
// depending on an M2 implementation.
func PeerIDFromCertificate(cert *x509.Certificate) (core.PeerID, error) {
	if cert == nil {
		return core.PeerID{}, errors.New("relay: no peer certificate")
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return core.PeerID{}, errors.New("relay: peer certificate has no ed25519 public key")
	}
	if len(pub) != len(core.PeerID{}) {
		return core.PeerID{}, errors.New("relay: peer certificate ed25519 key has wrong length")
	}
	var id core.PeerID
	copy(id[:], pub)
	return id, nil
}

// PeerIDFromConnectionState extracts the remote PeerID from a QUIC
// connection state: the first TLS peer certificate carries it.
func PeerIDFromConnectionState(cs quic.ConnectionState) (core.PeerID, error) {
	if len(cs.TLS.PeerCertificates) == 0 {
		return core.PeerID{}, errors.New("relay: connection has no peer certificate")
	}
	return PeerIDFromCertificate(cs.TLS.PeerCertificates[0])
}
