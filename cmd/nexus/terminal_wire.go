package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/terminal"
	"github.com/medivhc/nexus-go/internal/transport"
)

// M4 wiring (terminal): adapters between the daemon's transport,
// relay pool, and identity store and the terminal package's narrow
// interfaces. The terminal package never imports relay or transport
// concrete types; the adapters live here, in cmd/nexus, which already
// imports both. Nothing here is on the CLI path: the CLI only ever
// talks to the daemon's Connect service (internal/control.DialLocal).

// terminalRoster adapts the daemon's identity store to the roster
// view the terminal Manager needs: name/peer lookup for resolving a
// device argument, and revocation for admission (ServeStream) and
// for the OnRevoked hook in daemon.go.
type terminalRoster struct{ s *identity.FileStore }

func (r terminalRoster) LookupName(name core.NodeID) (core.Device, bool) {
	roster, err := r.s.Roster()
	if err != nil {
		return core.Device{}, false
	}
	for _, d := range roster {
		if d.Name == name {
			return d, true
		}
	}
	return core.Device{}, false
}

func (r terminalRoster) LookupPeer(peer core.PeerID) (core.Device, bool) {
	roster, err := r.s.Roster()
	if err != nil {
		return core.Device{}, false
	}
	for _, d := range roster {
		if d.PeerID == peer {
			return d, true
		}
	}
	return core.Device{}, false
}

func (r terminalRoster) IsRevoked(peer core.PeerID) bool {
	return r.s.IsRevoked(peer)
}

// terminalStreamAdapter adapts a relay.Stream (no deadlines in its
// static type) to terminal.Stream. The real streams behind it (QUIC
// streams, the relay's frameStream) all carry deadlines; the
// assertion finds them. A stream without deadlines simply never
// times out — the adapter never invents a deadline it cannot set.
type terminalStreamAdapter struct{ relay.Stream }

func (s terminalStreamAdapter) SetReadDeadline(t time.Time) error {
	if d, ok := s.Stream.(interface{ SetReadDeadline(time.Time) error }); ok {
		return d.SetReadDeadline(t)
	}
	return nil
}

func (s terminalStreamAdapter) SetWriteDeadline(t time.Time) error {
	if d, ok := s.Stream.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return d.SetWriteDeadline(t)
	}
	return nil
}

// directTerminalConn wraps a transport.Conn as a terminal.Conn. A
// transport.Stream already satisfies terminal.Stream (Read/Write/
// Close/SetReadDeadline/SetWriteDeadline), so the stream needs no
// wrapper of its own.
//
// Migration (I5 D1, M3): the wrapper also forwards Migrate and
// RemoteAddr, so the terminal migration loop can type-assert a
// direct connection to terminal's migratableConn. A relay
// connection has no such forwarding — it stays non-migratable and
// its re-dial fallback stands. RemoteAddr is forwarded, never
// LocalAddr: the migration loop reads the remote ONCE at attach and
// derives the egress from the routing table afterwards, because
// quic-go's LocalAddr/RemoteAddr read c.conn with no lock while
// switchToNewPath reassigns it (the (a) race).
type directTerminalConn struct{ transport.Conn }

func (c directTerminalConn) OpenStream(kind byte) (terminal.Stream, error) {
	return c.Conn.OpenStream(transport.StreamKind(kind))
}

// Migrate forwards to transport.Migrator when the underlying
// connection supports it. A connection that does not (a fake, or a
// transport without migration) reports it as an error instead of
// silently succeeding: the caller must fall back to re-dial.
func (c directTerminalConn) Migrate(ctx context.Context, newLocal netip.AddrPort) (netip.AddrPort, error) {
	mg, ok := c.Conn.(transport.Migrator)
	if !ok {
		return netip.AddrPort{}, errors.New("terminal: connection does not support migration")
	}
	return mg.Migrate(ctx, newLocal)
}

// RemoteAddr forwards the connection's remote address when it
// reports one; nil otherwise. It is only ever read at attach (see
// the note on directTerminalConn above).
func (c directTerminalConn) RemoteAddr() net.Addr {
	if ra, ok := c.Conn.(interface{ RemoteAddr() net.Addr }); ok {
		return ra.RemoteAddr()
	}
	return nil
}

// relayTerminalConn wraps a relay.Conn (a DialVia result) as a
// terminal.Conn. Relay streams need the deadline adapter above.
type relayTerminalConn struct{ relay.Conn }

func (c relayTerminalConn) OpenStream(kind byte) (terminal.Stream, error) {
	s, err := c.Conn.OpenStream(transport.StreamKind(kind))
	if err != nil {
		return nil, err
	}
	return terminalStreamAdapter{s}, nil
}

// newTerminalDialer builds the terminal Dialer from the daemon's
// transport and relay pool. Direct dials race the peer's addresses
// (M1 Happy Eyeballs); relay candidates come from the pool's roster
// view, and DialViaRelay uses the pool's single-hop relay transit
// (0x05 stream), which has its own 10s timeout — the ctx passed in
// is not forwarded to it.
func newTerminalDialer(tr transport.Transport, pool *relay.PoolImpl) *terminal.Dialer {
	return &terminal.Dialer{
		Direct: func(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (terminal.Conn, error) {
			c, err := tr.Dial(ctx, peer, addrs)
			if err != nil {
				return nil, err
			}
			return directTerminalConn{c}, nil
		},
		RelayCandidates: func(peer core.PeerID) []terminal.RelayCandidate {
			var out []terminal.RelayCandidate
			for _, c := range pool.Candidates(peer) {
				out = append(out, terminal.RelayCandidate{Peer: c.Peer, Addrs: c.Addrs})
			}
			return out
		},
		DialViaRelay: func(_ context.Context, relayPeer, target core.PeerID) (terminal.Conn, error) {
			c, err := pool.DialVia(relayPeer, target)
			if err != nil {
				return nil, err
			}
			return relayTerminalConn{c}, nil
		},
	}
}

// newTerminalManager builds the daemon's session manager: sessions
// persist under the same NEXUS_HOME as identity, local sessions run
// through the local executor, remote ones dial through the dialer
// above. Call Load after building; call Close on shutdown.
func newTerminalManager(dir string, store *identity.FileStore, tr transport.Transport, pool *relay.PoolImpl, self core.PeerID, deviceName string) *terminal.Manager {
	return terminal.NewManager(
		dir, core.NodeID(deviceName), self,
		terminalRoster{store},
		terminal.NewLocalExecutor(),
		newTerminalDialer(tr, pool),
	)
}
