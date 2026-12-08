// Real QUIC wiring for the CLI (cmd/nexus).
//
// I1 PLACEHOLDER: the QUIC transport implementation belongs to M1.
// This file implements relay.Transport directly over quic-go so `nexus
// join` and `nexus daemon` work end to end before M1 lands. It deliberately
// does NOT implement the frozen transport.Transport: that interface
// returns quic.Stream by value, which no implementation can return
// without tripping `go vet` ("copies lock value", quic-go v0.54.0
// Stream embeds sync.Mutex) and which no fake can fabricate. When M1
// revises transport.Conn to a Stream interface, this file is replaced by
// a small adapter over the M1 transport and the CLI is unchanged.
//
// Identity (D4): the local certificate is self-signed ed25519; its public
// key IS the PeerID. Dial verifies the peer certificate's public key
// equals the expected PeerID. A zero expected PeerID (join: the manager's
// identity is not known yet) accepts any ed25519 certificate and the
// caller learns the peer from Conn.PeerID().
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/transport"
	"github.com/quic-go/quic-go"
)

const quicALPN = "nexus/1"

func buildCertificate(self core.PeerID, priv ed25519.PrivateKey) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: hex.EncodeToString(self[:])},
		DNSNames:     []string{hex.EncodeToString(self[:])},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, priv.Public(), priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("parse certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, nil
}

// verifyPeerCert returns a VerifyPeerCertificate function that accepts
// only ed25519 peer certificates, and — when expected is non-zero — only
// the expected PeerID.
func verifyPeerCert(expected core.PeerID) func([][]byte, [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("quic: peer presented no certificate")
		}
		cert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("quic: parse peer certificate: %w", err)
		}
		id, err := relay.PeerIDFromCertificate(cert)
		if err != nil {
			return fmt.Errorf("quic: %w", err)
		}
		if expected != (core.PeerID{}) && id != expected {
			return fmt.Errorf("quic: peer certificate %x does not match expected %x", id, expected)
		}
		return nil
	}
}

type quicTransport struct {
	cert     tls.Certificate
	self     core.PeerID
	listener *quic.Listener
}

func newQUICTransport(self core.PeerID, priv ed25519.PrivateKey) (*quicTransport, error) {
	cert, err := buildCertificate(self, priv)
	if err != nil {
		return nil, err
	}
	return &quicTransport{cert: cert, self: self}, nil
}

func (t *quicTransport) clientTLS(expected core.PeerID) *tls.Config {
	return &tls.Config{
		Certificates:          []tls.Certificate{t.cert},
		NextProtos:            []string{quicALPN},
		InsecureSkipVerify:    true, // verification is in VerifyPeerCertificate (D4)
		VerifyPeerCertificate: verifyPeerCert(expected),
	}
}

func (t *quicTransport) serverTLS() *tls.Config {
	return &tls.Config{
		Certificates:          []tls.Certificate{t.cert},
		NextProtos:            []string{quicALPN},
		ClientAuth:            tls.RequireAnyClientCert,
		VerifyPeerCertificate: verifyPeerCert(core.PeerID{}),
	}
}

func (t *quicTransport) Dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (relay.Conn, error) {
	if len(addrs) == 0 {
		return nil, errors.New("quic: dial with no addresses")
	}
	qc, err := quic.DialAddr(ctx, addrs[0].String(), t.clientTLS(peer), transport.DefaultQUICConfig())
	if err != nil {
		return nil, fmt.Errorf("quic: dial %s: %w", addrs[0], err)
	}
	resolved := peer
	if resolved == (core.PeerID{}) {
		id, err := relay.PeerIDFromConnectionState(qc.ConnectionState())
		if err != nil {
			qc.CloseWithError(0, "no peer certificate")
			return nil, fmt.Errorf("quic: %w", err)
		}
		resolved = id
	}
	return &quicConn{conn: qc, peer: resolved}, nil
}

func (t *quicTransport) Listen(addr netip.AddrPort) error {
	l, err := quic.ListenAddr(addr.String(), t.serverTLS(), transport.DefaultQUICConfig())
	if err != nil {
		return fmt.Errorf("quic: listen %s: %w", addr, err)
	}
	t.listener = l
	return nil
}

func (t *quicTransport) Accept(ctx context.Context) (relay.Conn, error) {
	if t.listener == nil {
		return nil, errors.New("quic: not listening")
	}
	qc, err := t.listener.Accept(ctx)
	if err != nil {
		return nil, err
	}
	id, err := relay.PeerIDFromConnectionState(qc.ConnectionState())
	if err != nil {
		qc.CloseWithError(0, "no peer certificate")
		return nil, fmt.Errorf("quic: %w", err)
	}
	return &quicConn{conn: qc, peer: id}, nil
}

func (t *quicTransport) Close() error {
	if t.listener != nil {
		return t.listener.Close()
	}
	return nil
}

type quicConn struct {
	conn *quic.Conn
	peer core.PeerID
}

func (c *quicConn) OpenStream(kind transport.StreamKind) (relay.Stream, error) {
	s, err := c.conn.OpenStreamSync(context.Background())
	if err != nil {
		return nil, err
	}
	return &quicStream{s: s}, nil
}

func (c *quicConn) AcceptStream(ctx context.Context) (relay.Stream, error) {
	s, err := c.conn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return &quicStream{s: s}, nil
}

func (c *quicConn) PeerID() (core.PeerID, error) { return c.peer, nil }

func (c *quicConn) Paths() []core.Path {
	return []core.Path{{ID: "direct", Via: core.PathDirect}}
}

func (c *quicConn) Close() error {
	return c.conn.CloseWithError(0, "")
}

// quicStream wraps a *quic.Stream (pointer: no lock-value copies).
type quicStream struct {
	s *quic.Stream
}

func (s *quicStream) Read(p []byte) (int, error)  { return s.s.Read(p) }
func (s *quicStream) Write(p []byte) (int, error) { return s.s.Write(p) }
func (s *quicStream) Close() error                { return s.s.Close() }

var (
	_ relay.Transport = (*quicTransport)(nil)
	_ relay.Conn      = (*quicConn)(nil)
	_ relay.Stream    = (*quicStream)(nil)
)
