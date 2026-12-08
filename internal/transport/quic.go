// Package transport implementation: quicTransport / quicConn.
//
// M1 (DESIGN §5, I1 scope). One *quic.Transport reuses a single UDP socket
// for both dialing and listening; the socket is created lazily (bound to the
// Listen address, or to :0 when Dial runs first) or injected via
// Options.PacketConn (tests / non-QUIC demux on the same socket).
//
// Trust model (SCOPE §2): no roles, no approvals. TLS (D4) binds the peer
// certificate's ed25519 public key to the claimed PeerID; a mismatch is a
// hard failure. M1 verifies the public-key binding only — the certificate
// SAN is M2's business when it writes the certificate.
//
// Multipath (D1, SPK-1): quic-go v0.54.0 has no native multipath (no
// EnableMultipath, single active path; AddPath/Probe/Switch is migration
// only). M1 therefore aggregates at the application layer: one QUIC
// connection per path, see aggregate.go. The migration API is NOT used in
// I1; it may be added inside this package in I4 without touching the
// Conn/Path interfaces.
//
// 0-RTT: off by default. Options.Allow0RTT is the only switch, reserved for
// future idempotent control frames (probes, roster pulls). There is no
// 0-RTT send path in I1 on purpose: terminal execution and all writes MUST
// NOT use 0-RTT (replayable), so Dial always uses 1-RTT.
package transport

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/quic-go/quic-go"
	"google.golang.org/protobuf/proto"
)

// ALPN is the QUIC application protocol identifier (DESIGN §4).
const ALPN = "nexus/1"

const (
	// defaultVersion is advertised in the handshake until the daemon
	// passes its real build version via Options.Version.
	defaultVersion = "0.1.0"
	// defaultHandshakeTimeout bounds the app-level Handshake exchange
	// (not the QUIC crypto handshake, which quic-go bounds itself).
	defaultHandshakeTimeout = 10 * time.Second
	// maxFrameSize bounds one uvarint-length-prefixed protobuf frame.
	maxFrameSize = 1 << 20 // 1 MiB
)

// defaultCaps is the capability set (G02) this node advertises.
//   - "multipath": "app-agg-1" — application-layer multi-connection
//     aggregation (SPK-1 §4.3). Never claim bare "1": that would imply
//     RFC 9425 native multipath, which quic-go v0.54.0 does not have.
//   - "datagram": "1" — QUIC datagrams (RFC 9221) are always on.
//   - "files": "0" — file sync is V1.1 (M7); explicitly unavailable.
func defaultCaps() core.CapabilitySet {
	return core.CapabilitySet{
		"multipath": "app-agg-1",
		"datagram":  "1",
		"files":     "0",
	}
}

// Options configures a quicTransport.
type Options struct {
	// Credentials is mandatory: the local self-signed TLS certificate
	// and the PeerID extraction used for the D4 binding check.
	Credentials identity.Credentials
	// Version advertised in the handshake; defaults to "0.1.0".
	Version string
	// DeviceName advertised in the handshake; defaults to "".
	DeviceName string
	// LocalCaps overrides defaultCaps; nil means defaultCaps().
	LocalCaps core.CapabilitySet
	// QUICConfig overrides the default *quic.Config. It is cloned;
	// EnableDatagrams is always forced on and Allow0RTT always comes
	// from Options.Allow0RTT.
	QUICConfig *quic.Config
	// Allow0RTT is the only 0-RTT switch. Default false. Reserved for
	// future idempotent control frames only; terminal execution and all
	// writes MUST NOT use 0-RTT. There is no 0-RTT dial path in I1.
	Allow0RTT bool
	// HandshakeTimeout bounds the app-level Handshake exchange;
	// defaults to 10s.
	HandshakeTimeout time.Duration
	// PacketConn, when set, is the single UDP socket the transport
	// uses (injected by tests, or by a caller doing non-QUIC demux on
	// the same socket). When nil the transport binds its own socket.
	PacketConn net.PacketConn
}

// New creates a transport. It does not bind a socket yet: the socket is
// bound lazily by the first Listen (to that address) or Dial (to :0),
// or taken from Options.PacketConn. Credentials must be non-nil; the
// local PeerID is derived from the local certificate here so a bad
// credential fails fast instead of at first Dial/Listen.
func New(opts Options) (*quicTransport, error) {
	if opts.Credentials == nil {
		return nil, errors.New("transport: Options.Credentials is required")
	}
	cert, err := opts.Credentials.Certificate()
	if err != nil {
		return nil, fmt.Errorf("transport: load local certificate: %w", err)
	}
	if len(cert.Certificate) == 0 {
		return nil, errors.New("transport: local certificate has no DER bytes")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("transport: parse local certificate: %w", err)
	}
	self, err := opts.Credentials.PeerIDFromCertificate(leaf)
	if err != nil {
		return nil, fmt.Errorf("transport: local certificate carries no PeerID: %w", err)
	}
	if opts.HandshakeTimeout <= 0 {
		opts.HandshakeTimeout = defaultHandshakeTimeout
	}
	return &quicTransport{opts: opts, creds: opts.Credentials, self: self}, nil
}

// quicTransport implements Transport on top of one *quic.Transport.
type quicTransport struct {
	opts  Options
	creds identity.Credentials
	self  core.PeerID

	mu       sync.Mutex
	pc       net.PacketConn // single UDP socket; nil until first use
	ownPC    bool           // pc was created here (vs injected)
	qt       *quic.Transport
	listener *quic.Listener
	closed   bool

	acceptMu sync.Mutex // serializes Accept (listener + handshake)
}

func (t *quicTransport) version() string {
	if t.opts.Version != "" {
		return t.opts.Version
	}
	return defaultVersion
}

func (t *quicTransport) localCaps() core.CapabilitySet {
	if t.opts.LocalCaps != nil {
		out := make(core.CapabilitySet, len(t.opts.LocalCaps))
		for k, v := range t.opts.LocalCaps {
			out[k] = v
		}
		return out
	}
	return defaultCaps()
}

func (t *quicTransport) handshakeTimeout() time.Duration {
	return t.opts.HandshakeTimeout
}

// Self returns the local PeerID (the public key of the local certificate).
func (t *quicTransport) Self() core.PeerID { return t.self }

// Addr returns the local UDP address the transport is bound to, or the
// zero AddrPort when no socket exists yet.
func (t *quicTransport) Addr() netip.AddrPort {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.pc == nil {
		return netip.AddrPort{}
	}
	if ap, err := netip.ParseAddrPort(t.pc.LocalAddr().String()); err == nil {
		return ap
	}
	return netip.AddrPort{}
}

// quicConfig returns the effective quic.Config: caller's override cloned,
// datagrams always on, 0-RTT only from Options.Allow0RTT.
func (t *quicTransport) quicConfig() *quic.Config {
	var conf *quic.Config
	if t.opts.QUICConfig != nil {
		c := *t.opts.QUICConfig
		conf = &c
	} else {
		conf = DefaultQUICConfig()
		// I1 defaults: tolerate flaky/mobile links a little longer than
		// quic-go's 30s idle default, and keep the connection warm.
		conf.MaxIdleTimeout = 60 * time.Second
		conf.KeepAlivePeriod = 15 * time.Second
	}
	conf.EnableDatagrams = true
	conf.Allow0RTT = t.opts.Allow0RTT
	return conf
}

// clientTLSConfig builds the dial-side TLS config: the expected peer's
// certificate public key must equal the expected PeerID (D4). Self-signed
// mesh certificates have no chain to verify, so InsecureSkipVerify skips
// chain verification only — VerifyPeerCertificate below still runs and
// enforces the binding. Never remove that callback.
//
// Zero PeerID is join mode (M6): the joiner does not know the manager's
// PeerID yet, so any certificate carrying a usable ed25519 PeerID is
// accepted and the caller learns the actual peer from
// quicConn.RemotePeerID(). The join code plus the root signature
// verification (M2/M6) authenticates the network — M1 only proves the
// certificate is bound to *some* PeerID. Zero-PeerID dials are for joining
// only; established peers must always dial with the known PeerID.
func (t *quicTransport) clientTLSConfig(peer core.PeerID) (*tls.Config, error) {
	cert, err := t.creds.Certificate()
	if err != nil {
		return nil, fmt.Errorf("transport: load local certificate: %w", err)
	}
	return &tls.Config{
		Certificates:       []tls.Certificate{cert},
		NextProtos:         []string{ALPN},
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		ServerName:         hex.EncodeToString(peer[:]),
		InsecureSkipVerify: true, // chain only; binding checked below
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("transport: peer presented no certificate")
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("transport: parse peer certificate: %w", err)
			}
			got, err := t.creds.PeerIDFromCertificate(leaf)
			if err != nil {
				return fmt.Errorf("transport: peer certificate carries no PeerID: %w", err)
			}
			if peer != (core.PeerID{}) && got != peer {
				return fmt.Errorf("transport: peer certificate PeerID %x != expected %x", got, peer)
			}
			return nil
		},
	}, nil
}

// serverTLSConfig builds the listen-side TLS config. The client must
// present a certificate (RequireAnyClientCert); VerifyPeerCertificate
// enforces that it carries a usable ed25519 PeerID. Which PeerID that is
// — roster membership — is M2/M6's decision, not M1's: M1 only proves the
// certificate is bound to *some* PeerID, and Accept records which one.
func (t *quicTransport) serverTLSConfig() (*tls.Config, error) {
	cert, err := t.creds.Certificate()
	if err != nil {
		return nil, fmt.Errorf("transport: load local certificate: %w", err)
	}
	return &tls.Config{
		Certificates:       []tls.Certificate{cert},
		NextProtos:         []string{ALPN},
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		ClientAuth:         tls.RequireAnyClientCert,
		InsecureSkipVerify: true, // chain only; binding checked below
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("transport: peer presented no certificate")
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("transport: parse peer certificate: %w", err)
			}
			if _, err := t.creds.PeerIDFromCertificate(leaf); err != nil {
				return fmt.Errorf("transport: peer certificate carries no PeerID: %w", err)
			}
			return nil
		},
	}, nil
}

// bindSocket returns the single UDP socket: the injected PacketConn, or a
// fresh socket bound to addr (zero/invalid addr means :0).
func (t *quicTransport) bindSocket(addr netip.AddrPort) (net.PacketConn, bool, error) {
	if t.opts.PacketConn != nil {
		if addr.IsValid() && addr.Port() != 0 {
			if cur, err := netip.ParseAddrPort(t.opts.PacketConn.LocalAddr().String()); err == nil && cur != addr {
				return nil, false, fmt.Errorf("transport: injected socket is bound to %s, cannot listen on %s", cur, addr)
			}
		}
		return t.opts.PacketConn, false, nil
	}
	if !addr.IsValid() {
		addr = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
	}
	pc, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return nil, false, fmt.Errorf("transport: bind udp %s: %w", addr, err)
	}
	return pc, true, nil
}

// ensureTransport returns the shared *quic.Transport, creating the
// ephemeral (:0) socket for it when Dial runs before Listen.
func (t *quicTransport) ensureTransport() (*quic.Transport, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, errors.New("transport: closed")
	}
	if t.qt != nil {
		return t.qt, nil
	}
	pc, own, err := t.bindSocket(netip.AddrPort{})
	if err != nil {
		return nil, err
	}
	t.pc, t.ownPC = pc, own
	t.qt = &quic.Transport{Conn: pc}
	return t.qt, nil
}

// Dial tries the addresses in order and returns the first connection that
// completes both the QUIC handshake and the app-level Handshake exchange.
// Every attempt's failure is recorded; when all fail the returned error
// lists them all.
//
// A zero PeerID is join mode (M6): the manager's identity is not known
// yet, so any ed25519 certificate is accepted and the actual peer is
// learned from the certificate (see RemotePeerID). Join-only.
func (t *quicTransport) Dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (Conn, error) {
	return t.dial(ctx, peer, addrs, core.PathDirect, core.PeerID{})
}

// attemptTimeoutFor splits the remaining dial budget fairly across the
// addresses still to try, so one unreachable address cannot starve the
// rest (see dial). The last address gets whatever is left.
func attemptTimeoutFor(remaining time.Duration, addrsLeft int) time.Duration {
	if addrsLeft <= 0 {
		return remaining
	}
	return remaining / time.Duration(addrsLeft)
}

// DialRelay dials the target peer through a relay's UDP endpoint: the
// packets go to the relay's addresses, but the QUIC/TLS session is still
// end-to-end with the target peer (the relay forwards raw UDP datagrams,
// it does not terminate QUIC — that is M6's 0x05 relay-stream Peer
// Transit, a different mechanism). The resulting Path is marked
// Via=relay with Relay set. NOTE (I1, unverified): whether quic-go
// accepts handshake responses arriving via a forwarding relay — i.e.
// source address differs from the dialed address — has not been verified
// in the sandbox (no UDP) and must be validated on real machines in I1
// acceptance (xc<->NU via relay) before M6 relies on it.
func (t *quicTransport) DialRelay(ctx context.Context, peer, relay core.PeerID, addrs []netip.AddrPort) (Conn, error) {
	return t.dial(ctx, peer, addrs, core.PathRelay, relay)
}

func (t *quicTransport) dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort, via core.PathVia, relay core.PeerID) (Conn, error) {
	if len(addrs) == 0 {
		return nil, errors.New("transport: dial requires at least one address")
	}
	tlsConf, err := t.clientTLSConfig(peer)
	if err != nil {
		return nil, err
	}
	qt, err := t.ensureTransport()
	if err != nil {
		return nil, err
	}
	var attempts []error
	for i, ap := range addrs {
		// Each candidate address gets a fair share of the remaining
		// budget, not the whole context: with one shared deadline the
		// first unreachable address (a stale LAN address, say) burns
		// the entire timeout and no later address — including the
		// reachable mesh one — is ever really tried. (Live-test catch,
		// 2026-12-09: xc→NU failed on all 8 addresses because the
		// first, 192.168.55.223, ate the doctor's whole 3s budget.)
		attemptTimeout := 5 * time.Second
		if deadline, ok := ctx.Deadline(); ok {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				attempts = append(attempts, fmt.Errorf("%s: %w", ap, ctx.Err()))
				continue
			}
			attemptTimeout = attemptTimeoutFor(remaining, len(addrs)-i)
		}
		actx, cancel := context.WithTimeout(ctx, attemptTimeout)
		start := time.Now()
		qc, err := qt.Dial(actx, net.UDPAddrFromAddrPort(ap), tlsConf, t.quicConfig())
		if err != nil {
			attempts = append(attempts, fmt.Errorf("%s: %w", ap, err))
			cancel()
			continue
		}
		// The actual peer comes from the TLS certificate, never from
		// what the caller expected: for a zero-PeerID (join) dial this
		// is where the peer is learned; otherwise it re-confirms the
		// PeerID VerifyPeerCertificate already enforced.
		actualPeer, err := remotePeerFromState(qc, t.creds)
		if err != nil {
			attempts = append(attempts, fmt.Errorf("%s: %w", ap, err))
			_ = qc.CloseWithError(0, "no peer certificate")
			cancel()
			continue
		}
		c := newQuicConn(qc, t.self, actualPeer, via, relay)
		if err := t.initiateHandshake(actx, c); err != nil {
			attempts = append(attempts, fmt.Errorf("%s: handshake: %w", ap, err))
			_ = qc.CloseWithError(0, "handshake failed")
			cancel()
			continue
		}
		// Initial RTT sample: QUIC + app handshake duration. quic-go
		// v0.54.0 exposes no RTT accessor, so M1 seeds Path.RTT from
		// this and refines it via UpdateStats (M5/M6 probes).
		c.setRTT(time.Since(start))
		cancel()
		return c, nil
	}
	return nil, fmt.Errorf("transport: dial peer %x: all %d addresses failed: %w", peer, len(addrs), errors.Join(attempts...))
}

// Listen starts accepting QUIC connections on addr, reusing the single
// socket. If Dial already bound an ephemeral socket, addr must be :0 or
// that same address; to listen on a specific port, call Listen before
// Dial, or inject a PacketConn bound to that address via Options.
func (t *quicTransport) Listen(addr netip.AddrPort) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return errors.New("transport: closed")
	}
	if t.listener != nil {
		return errors.New("transport: already listening")
	}
	if t.qt == nil {
		pc, own, err := t.bindSocket(addr)
		if err != nil {
			return err
		}
		t.pc, t.ownPC = pc, own
		t.qt = &quic.Transport{Conn: pc}
	} else if addr.IsValid() && addr.Port() != 0 {
		if cur, err := netip.ParseAddrPort(t.pc.LocalAddr().String()); err == nil && cur != addr {
			return fmt.Errorf("transport: socket already bound to %s (Dial ran first), cannot listen on %s; call Listen before Dial or inject a bound PacketConn", cur, addr)
		}
	}
	tlsConf, err := t.serverTLSConfig()
	if err != nil {
		return err
	}
	ln, err := t.qt.Listen(tlsConf, t.quicConfig())
	if err != nil {
		return fmt.Errorf("transport: listen: %w", err)
	}
	t.listener = ln
	return nil
}

// Accept returns the next inbound connection, after the server-side
// Handshake exchange. The first stream a peer opens MUST be the control
// handshake stream; anything else closes the connection. The peer's
// PeerID is taken from its certificate, never from what it claims in the
// handshake payload.
func (t *quicTransport) Accept(ctx context.Context) (Conn, error) {
	t.acceptMu.Lock()
	defer t.acceptMu.Unlock()
	t.mu.Lock()
	ln := t.listener
	closed := t.closed
	t.mu.Unlock()
	if closed {
		return nil, errors.New("transport: closed")
	}
	if ln == nil {
		return nil, errors.New("transport: not listening; call Listen first")
	}
	qc, err := ln.Accept(ctx)
	if err != nil {
		return nil, err
	}
	hsStart := time.Now()
	c := newQuicConn(qc, t.self, core.PeerID{}, core.PathDirect, core.PeerID{})
	peer, err := remotePeerFromState(qc, t.creds)
	if err != nil {
		_ = qc.CloseWithError(0, "no peer certificate")
		return nil, fmt.Errorf("transport: accept: %w", err)
	}
	c.remotePeer = peer
	if err := t.acceptHandshake(ctx, c); err != nil {
		_ = qc.CloseWithError(0, "handshake failed")
		return nil, fmt.Errorf("transport: accept handshake: %w", err)
	}
	// Initial RTT sample: the app-level handshake duration (~1 RTT).
	// Same seed role as the dial side's QUIC+app handshake duration.
	c.setRTT(time.Since(hsStart))
	return c, nil
}

// Close shuts down the listener, all connections on the shared transport,
// and the socket. Idempotent.
func (t *quicTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	var errs []error
	if t.listener != nil {
		if err := t.listener.Close(); err != nil {
			errs = append(errs, err)
		}
		t.listener = nil
	}
	if t.qt != nil {
		if err := t.qt.Close(); err != nil {
			errs = append(errs, err)
		}
		t.qt = nil
	}
	if t.pc != nil && t.ownPC {
		if err := t.pc.Close(); err != nil {
			errs = append(errs, err)
		}
		t.pc = nil
	}
	return errors.Join(errs...)
}

// remotePeerFromState extracts the Peer's PeerID from the TLS peer
// certificate recorded in the QUIC connection state.
func remotePeerFromState(qc *quic.Conn, creds identity.Credentials) (core.PeerID, error) {
	st := qc.ConnectionState()
	if len(st.TLS.PeerCertificates) == 0 {
		return core.PeerID{}, errors.New("peer presented no certificate")
	}
	peer, err := creds.PeerIDFromCertificate(st.TLS.PeerCertificates[0])
	if err != nil {
		return core.PeerID{}, fmt.Errorf("peer certificate carries no PeerID: %w", err)
	}
	return peer, nil
}

// localHandshake is what this node sends in the Handshake exchange.
func (t *quicTransport) localHandshake() *nexusv1.Handshake {
	return &nexusv1.Handshake{
		Caps:       t.localCaps(),
		Version:    t.version(),
		DeviceName: t.opts.DeviceName,
	}
}

// initiateHandshake is the dial side: open the 0x01 control stream, write
// the kind byte (the caller writes the stream's first byte — M6-aligned
// convention, relay/doc.go), send our Handshake, read the peer's
// Handshake reply on the same stream.
//
// Stream deadlines (not just the ctx) bound the exchange: quic.Stream
// reads do not watch the ctx, so without SetReadDeadline a peer that
// accepts the connection but never answers would hang Dial forever —
// KeepAlivePeriod keeps the connection itself alive, defeating the idle
// timeout. The deadline is the ctx deadline when the caller set one,
// else now+HandshakeTimeout.
func (t *quicTransport) initiateHandshake(ctx context.Context, c *quicConn) error {
	ctx, cancel := context.WithTimeout(ctx, t.handshakeTimeout())
	defer cancel()
	st, err := c.OpenStream(StreamControl)
	if err != nil {
		return fmt.Errorf("open handshake stream: %w", err)
	}
	defer st.Close()
	t.setHandshakeDeadlines(ctx, st)
	if _, err := st.Write([]byte{byte(StreamControl)}); err != nil {
		return fmt.Errorf("write stream kind: %w", err)
	}
	if err := writeFrame(st, t.localHandshake()); err != nil {
		return fmt.Errorf("write handshake: %w", err)
	}
	var hs nexusv1.Handshake
	if err := readFrame(st, &hs, maxFrameSize); err != nil {
		return fmt.Errorf("read handshake reply: %w", err)
	}
	c.setPeerHandshake(&hs)
	return nil
}

// acceptHandshake is the listen side: the first stream must be the 0x01
// control handshake stream — the kind byte is read here (the caller reads
// the stream's first byte to dispatch, relay/doc.go); then read the
// peer's Handshake and reply with ours on the same stream. Same stream
// deadline discipline as initiateHandshake.
func (t *quicTransport) acceptHandshake(ctx context.Context, c *quicConn) error {
	ctx, cancel := context.WithTimeout(ctx, t.handshakeTimeout())
	defer cancel()
	st, err := c.AcceptStream(ctx)
	if err != nil {
		return fmt.Errorf("accept handshake stream: %w", err)
	}
	defer st.Close()
	t.setHandshakeDeadlines(ctx, st)
	var kb [1]byte
	if _, err := io.ReadFull(st, kb[:]); err != nil {
		return fmt.Errorf("read stream kind: %w", err)
	}
	if StreamKind(kb[0]) != StreamControl {
		return fmt.Errorf("first stream kind 0x%02x, want control (0x01)", kb[0])
	}
	var hs nexusv1.Handshake
	if err := readFrame(st, &hs, maxFrameSize); err != nil {
		return fmt.Errorf("read handshake: %w", err)
	}
	c.setPeerHandshake(&hs)
	if err := writeFrame(st, t.localHandshake()); err != nil {
		return fmt.Errorf("write handshake reply: %w", err)
	}
	return nil
}

// setHandshakeDeadlines applies the handshake deadline to a stream (both
// directions). Stream I/O does not watch ctx; without this a silent peer
// hangs the exchange forever. The stream is closed by the caller right
// after the exchange, so the deadline needs no clearing.
func (t *quicTransport) setHandshakeDeadlines(ctx context.Context, st Stream) {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(t.handshakeTimeout())
	}
	_ = st.SetReadDeadline(deadline)
	_ = st.SetWriteDeadline(deadline)
}

// --- framing: uvarint length prefix + protobuf (DESIGN §4) ---

// writeFrame writes one length-prefixed protobuf message.
func writeFrame(w io.Writer, msg proto.Message) error {
	b, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	var hdr [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(hdr[:], uint64(len(b)))
	if _, err := w.Write(hdr[:n]); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// FrameReader reads successive length-prefixed protobuf frames from one
// stream. Reuse one FrameReader per stream: it buffers, and a fresh
// reader per frame would lose buffered bytes.
type FrameReader struct {
	br *bufio.Reader
}

// NewFrameReader wraps a stream (or any reader) for frame reads.
func NewFrameReader(r io.Reader) *FrameReader {
	return &FrameReader{br: bufio.NewReader(r)}
}

// Read reads one frame into msg. Frames larger than maxSize are rejected.
func (fr *FrameReader) Read(msg proto.Message, maxSize int) error {
	n, err := binary.ReadUvarint(fr.br)
	if err != nil {
		return err
	}
	if n > uint64(maxSize) {
		return fmt.Errorf("transport: frame too large: %d bytes (max %d)", n, maxSize)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(fr.br, buf); err != nil {
		return err
	}
	return proto.Unmarshal(buf, msg)
}

// readFrame is the one-shot form (single frame on the stream, e.g. the
// handshake). For multiple frames on one stream use FrameReader.
func readFrame(r io.Reader, msg proto.Message, maxSize int) error {
	return NewFrameReader(r).Read(msg, maxSize)
}

// --- quicConn ---

// quicConn implements Conn on top of one *quic.Conn.
type quicConn struct {
	qc         *quic.Conn
	self       core.PeerID
	remotePeer core.PeerID
	via        core.PathVia
	relay      core.PeerID

	peerMu         sync.Mutex
	peerCaps       core.CapabilitySet
	peerVersion    string
	peerDeviceName string

	statsMu sync.Mutex
	rtt     time.Duration // latest measured RTT (handshake sample first)
	loss    float64       // [0,1]
	metered bool

	closed atomic.Bool
}

func newQuicConn(qc *quic.Conn, self, remotePeer core.PeerID, via core.PathVia, relay core.PeerID) *quicConn {
	return &quicConn{
		qc:         qc,
		self:       self,
		remotePeer: remotePeer,
		via:        via,
		relay:      relay,
		peerCaps:   core.CapabilitySet{},
	}
}

func (c *quicConn) setPeerHandshake(hs *nexusv1.Handshake) {
	c.peerMu.Lock()
	defer c.peerMu.Unlock()
	caps := make(core.CapabilitySet, len(hs.GetCaps()))
	for k, v := range hs.GetCaps() {
		caps[k] = v
	}
	c.peerCaps = caps
	c.peerVersion = hs.GetVersion()
	c.peerDeviceName = hs.GetDeviceName()
}

func (c *quicConn) setRTT(rtt time.Duration) {
	c.statsMu.Lock()
	c.rtt = rtt
	c.statsMu.Unlock()
}

// UpdateStats records caller-measured path quality (M5/M6 probes feed this;
// the handshake duration is only the initial sample). rtt <= 0 keeps the
// previous RTT; loss < 0 keeps the previous loss; loss is clamped to
// [0,1].
func (c *quicConn) UpdateStats(rtt time.Duration, loss float64) {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	if rtt > 0 {
		c.rtt = rtt
	}
	if loss >= 0 {
		if loss > 1 {
			loss = 1
		}
		c.loss = loss
	}
}

// SetMetered marks the path as metered (paid) network (R60).
func (c *quicConn) SetMetered(metered bool) {
	c.statsMu.Lock()
	c.metered = metered
	c.statsMu.Unlock()
}

// OpenStream opens a stream. It does NOT write the kind byte: per the
// M6-aligned convention (relay/doc.go) the caller writes the kind byte as
// the stream's first byte (DESIGN §4). The kind argument is therefore
// informational — it documents what the caller is about to write — and
// is not acted on here, so a caller that writes a different first byte
// wins. Callers must write exactly one kind byte first.
func (c *quicConn) OpenStream(kind StreamKind) (Stream, error) {
	s, err := c.qc.OpenStream()
	if err != nil {
		return nil, err
	}
	return s, nil
}

// AcceptStream accepts a stream and returns it with the kind byte still
// to read: the caller reads the first byte to dispatch (M6-aligned
// convention, relay/doc.go). It does NOT consume the kind byte.
func (c *quicConn) AcceptStream(ctx context.Context) (Stream, error) {
	s, err := c.qc.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// SendDatagram sends one QUIC datagram (RFC 9221).
func (c *quicConn) SendDatagram(p []byte) error {
	return c.qc.SendDatagram(p)
}

// ReceiveDatagram receives one QUIC datagram.
func (c *quicConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return c.qc.ReceiveDatagram(ctx)
}

// PathID identifies this connection's single path.
func (c *quicConn) PathID() string {
	return pathID(c.via, c.qc.LocalAddr(), c.qc.RemoteAddr())
}

func pathID(via core.PathVia, local, remote net.Addr) string {
	l, r := "", ""
	if local != nil {
		l = local.String()
	}
	if remote != nil {
		r = remote.String()
	}
	return fmt.Sprintf("%s/%s->%s", via, l, r)
}

// Paths returns this connection's single path, with live measurements and
// the current Score (R108 inputs).
func (c *quicConn) Paths() []core.Path {
	c.statsMu.Lock()
	rtt, loss, metered := c.rtt, c.loss, c.metered
	c.statsMu.Unlock()
	p := core.Path{
		ID:      c.PathID(),
		Via:     c.via,
		Relay:   c.relay,
		RTT:     rtt,
		Loss:    loss,
		Metered: metered,
	}
	p.Score = ScorePath(p)
	return []core.Path{p}
}

// ConnectionState returns the underlying QUIC connection state.
func (c *quicConn) ConnectionState() quic.ConnectionState {
	return c.qc.ConnectionState()
}

// Close closes the QUIC connection. Idempotent.
func (c *quicConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	return c.qc.CloseWithError(0, "transport: closed")
}

// LocalAddr is the connection's local UDP address.
func (c *quicConn) LocalAddr() net.Addr { return c.qc.LocalAddr() }

// RemoteAddr is the connection's remote UDP address.
func (c *quicConn) RemoteAddr() net.Addr { return c.qc.RemoteAddr() }

// LocalPeerID is this node's PeerID.
func (c *quicConn) LocalPeerID() core.PeerID { return c.self }

// RemotePeerID is the peer's PeerID, taken from its TLS certificate —
// never from the handshake payload.
func (c *quicConn) RemotePeerID() core.PeerID { return c.remotePeer }

// PeerCaps returns a copy of the capability set the peer advertised in
// the handshake (G02). A missing capability means "not supported": callers
// must degrade explicitly, never pretend support.
func (c *quicConn) PeerCaps() core.CapabilitySet {
	c.peerMu.Lock()
	defer c.peerMu.Unlock()
	out := make(core.CapabilitySet, len(c.peerCaps))
	for k, v := range c.peerCaps {
		out[k] = v
	}
	return out
}

// PeerVersion is the software version the peer advertised.
func (c *quicConn) PeerVersion() string {
	c.peerMu.Lock()
	defer c.peerMu.Unlock()
	return c.peerVersion
}

// PeerDeviceName is the device name the peer advertised.
func (c *quicConn) PeerDeviceName() string {
	c.peerMu.Lock()
	defer c.peerMu.Unlock()
	return c.peerDeviceName
}

// PeerSupports reports whether the peer advertised capability name with a
// non-zero version. Absent or "0" means unsupported — explicit downgrade.
func (c *quicConn) PeerSupports(name string) bool {
	v, ok := c.PeerCapVersion(name)
	return ok && v != "0" && v != ""
}

// PeerCapVersion returns the version string the peer advertised for a
// capability.
func (c *quicConn) PeerCapVersion(name string) (string, bool) {
	c.peerMu.Lock()
	defer c.peerMu.Unlock()
	v, ok := c.peerCaps[name]
	return v, ok
}

// HandshakeRTT returns the latest RTT measurement (first sample: the
// Dial/Accept handshake duration).
func (c *quicConn) HandshakeRTT() time.Duration {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	return c.rtt
}
