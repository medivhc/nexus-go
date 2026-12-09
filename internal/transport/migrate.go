// Connection migration (I4, legacy 10; SPK-1).
//
// quic-go v0.54.0 has no RFC 9425 native multipath (single active path),
// but its connection-migration API is real and was verified end to end
// in spk/spk-1.md: Conn.AddPath / Path.Probe / Path.Switch / Path.Close.
// This file wires that API inside transport only: the frozen Conn/Path
// interfaces do not move, and application-layer aggregation (aggregate.go)
// stays the multipath mechanism for R58/R59 — migration is the
// single-connection "switch egress without dropping the session"
// supplement for one logical path.
//
// Contract (SPK-1 §4.2), enforced here, not just documented:
//   - only the client side calls AddPath (a server gets "server cannot
//     initiate connection migration");
//   - only after the handshake completed (quicConn only exists after it);
//   - Probe must succeed before Switch (Switch on an unvalidated path
//     returns ErrPathNotValidated);
//   - Probe carries a timeout context (5s); a failed migration leaves the
//     connection on its old path, streams untouched;
//   - a failed Probe/Switch re-checks closed under c.mu before touching
//     the path (N2), and closes it through closePathIfAlive: if the
//     peer already killed the connection (quic-go Conn.Context() done),
//     the path dies with the connection and Path.Close() is skipped
//     outright — calling it re-enters quic-go's unsynchronized
//     connIDManager state and races with the run loop's Close()
//     (quic-go#6438; the DATA RACE form of (b)). closePathSafe stays
//     as the fallback for the residual TOCTOU window between the
//     Context check and the call;
//   - the new *quic.Transport and its UDP socket are kept alive for the
//     life of the connection (they are referenced from quicConn; Close
//     tears them down). Never close the shared transport: it belongs to
//     quicTransport, not to one connection.
package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/quic-go/quic-go"
)

// migrateProbeTimeout bounds the PATH_CHALLENGE/PATH_RESPONSE validation
// of a new path. Basis: a migration that cannot validate in 5s is not a
// path worth switching to; the old path keeps serving meanwhile.
const migrateProbeTimeout = 5 * time.Second

// Migrator is the optional capability of a Conn that supports QUIC
// connection migration: switch this connection to a new local address
// (new egress / interface) without dropping the session. A Conn that
// does not implement it (relayConn, fakes) simply has no migration;
// callers must type-assert and degrade to "close and re-dial" instead
// of assuming it.
type Migrator interface {
	// Migrate switches the connection's active path to one bound to
	// newLocal, returning the local address actually bound (zero port
	// means "pick one"). On error the connection is unchanged and
	// still usable on its old path.
	Migrate(ctx context.Context, newLocal netip.AddrPort) (netip.AddrPort, error)
}

// Migrate implements Migrator on quicConn.
func (c *quicConn) Migrate(ctx context.Context, newLocal netip.AddrPort) (netip.AddrPort, error) {
	if c.closed.Load() {
		return netip.AddrPort{}, errors.New("transport: migrate on closed connection")
	}
	// Bind the new egress first: a bad local address fails here, before
	// any quic-go state is touched.
	udpAddr := net.UDPAddrFromAddrPort(newLocal)
	pc, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("transport: migrate: bind new egress %s: %w", newLocal, err)
	}
	bound, err := netip.ParseAddrPort(pc.LocalAddr().String())
	if err != nil {
		_ = pc.Close()
		return netip.AddrPort{}, fmt.Errorf("transport: migrate: parse bound address: %w", err)
	}
	qt := &quic.Transport{Conn: pc}
	path, err := c.qc.AddPath(qt)
	if err != nil {
		_ = qt.Close()
		_ = pc.Close()
		return netip.AddrPort{}, fmt.Errorf("transport: migrate: AddPath: %w", err)
	}
	probeCtx, cancel := context.WithTimeout(ctx, migrateProbeTimeout)
	defer cancel()
	if err := path.Probe(probeCtx); err != nil {
		// A probe that fails because the connection died mid-flight
		// must not call path.Close() on a dead connection: quic-go
		// v0.54.0 panics there once the connection's connIDManager
		// is closed (see the note on closePathSafe below), and even
		// when the panic is contained the call still races with the
		// run loop's connIDManager.Close() (DATA RACE, quic-go#6438).
		// closePathIfAlive skips Path.Close() outright when the
		// connection is already dead; the connection's own Close
		// already tore the path down, and only the separately-owned
		// transport and socket escape.
		//
		// N2: the closed re-check and the path.Close() call are one
		// critical section under c.mu — the same mutex Close drains
		// extraTransports under, after its Swap(true) and after
		// qc.CloseWithError returns. The lock narrows the window
		// to a single path.Close() call: a local Close either
		// swapped first (the re-check sees closed) or its drain
		// waits for this section to finish. What the lock cannot
		// close — a peer close landing between the check and the
		// call — is contained by closePathSafe's recover below,
		// which reports the path dead instead of panicking.
		// Holding c.mu across path.Close() cannot deadlock: Close
		// takes c.mu only after qc.CloseWithError returns, and
		// path.Close() never calls back into quicConn.
		c.mu.Lock()
		closed := c.closed.Load()
		if !closed {
			closed = c.closePathIfAlive(path)
		}
		c.mu.Unlock()
		_ = qt.Close()
		_ = pc.Close()
		if closed {
			return netip.AddrPort{}, errors.New("transport: migrate: connection closed during migration")
		}
		return netip.AddrPort{}, fmt.Errorf("transport: migrate: probe new path: %w", err)
	}
	if err := path.Switch(); err != nil {
		// Same rule as the probe branch (N2 + (b) + quic-go#6438
		// race): re-check closed under c.mu, and skip Path.Close()
		// outright when the connection is already dead instead of
		// calling it through closePathSafe.
		c.mu.Lock()
		closed := c.closed.Load()
		if !closed {
			closed = c.closePathIfAlive(path)
		}
		c.mu.Unlock()
		_ = qt.Close()
		_ = pc.Close()
		if closed {
			return netip.AddrPort{}, errors.New("transport: migrate: connection closed during migration")
		}
		return netip.AddrPort{}, fmt.Errorf("transport: migrate: switch: %w", err)
	}
	// The migration is live: keep the new transport and socket for the
	// life of the connection. quicConn.Close tears them down.
	//
	// Race (review M3附带, fix-i4-review1): Close swaps closed=true
	// FIRST and then drains extraTransports under c.mu, so a Close
	// landing between Switch and the append below would miss the new
	// transport entirely — one UDP socket + quic.Transport leaked.
	// Re-check closed under the same mutex Close drains under: if
	// the connection died mid-migration, close the new triple here
	// instead of recording it.
	c.mu.Lock()
	if c.closed.Load() {
		c.mu.Unlock()
		// Do NOT call path.Close() here: the parent connection is
		// already closed, and quic-go v0.54.0 panics in that case
		// (Path.Close -> removePath -> RetireConnIDForPath ->
		// connIDManager.assertNotClosed). The connection's own Close
		// already tore down all its paths; only the separately-owned
		// transport and socket escape, and those are what we close.
		_ = qt.Close()
		_ = pc.Close()
		return netip.AddrPort{}, errors.New("transport: migrate: connection closed during migration")
	}
	c.extraTransports = append(c.extraTransports, migrationTransport{qt: qt, pc: pc})
	c.mu.Unlock()
	return bound, nil
}

// closePathIfAlive closes a migration path after a failed Probe/Switch,
// unless the underlying QUIC connection is already dead — in which case
// Path.Close() is skipped outright, not merely contained.
//
// Why skip, not just recover: quic-go v0.54.0's connIDManager.closed
// flag is read unsynchronized in assertNotClosed (conn_id_manager.go:318,
// reached via RetireConnIDForPath when a probe is still pending) and
// written unsynchronized in connIDManager.Close() (conn_id_manager.go:189,
// the run loop's handleCloseError defer). Calling Path.Close() after the
// peer closed therefore races with the run loop even when the panic is
// contained — the race detector flags it, as seen in
// TestMigratePeerCloseDuringProbeNoPanic under -race -count=10. That race
// and the (b) panic are the same defect in two forms.
//
// Why the skip is safe and race-free:
//   - Conn.Context() is cancelled by the run loop's deferred ctxCancel,
//     which is registered first in Conn.run() (connection.go:517) and
//     therefore runs last — after handleCloseError's deferred
//     connIDManager.Close(). Observing Context().Done() closed
//     establishes a happens-before edge to that write, so the check
//     itself cannot race with it.
//   - Once the connection is dead, its path manager and paths die with
//     it; Path.Close() has nothing left to release. The only resources
//     that escape the connection's lifetime are the separately-owned
//     qt/pc, which the caller still closes.
//   - The local-Close case is already excluded by the caller's closed
//     re-check under c.mu; this covers the peer-close case, where
//     c.closed is still false because nobody called Close() locally.
//
// Residual TOCTOU window: the peer may close between this check and the
// Path.Close() call. That window is covered by closePathSafe's recover
// below (panic contained, reported as dead); it is microseconds wide,
// versus the seconds-long probe window the check closes.
func (c *quicConn) closePathIfAlive(path *quic.Path) (dead bool) {
	select {
	case <-c.qc.Context().Done():
		return true
	default:
	}
	return closePathSafe(path)
}

// closePathSafe closes a migration path after a failed Probe/Switch,
// containing quic-go v0.54.0's panic when the connection died while a
// path challenge was still pending (I5 A1, known limitation (b)).
// It is the fallback for the residual TOCTOU window left by
// closePathIfAlive's Context check (peer closes between the check and
// the call); the common peer-close case never reaches it, because
// closePathIfAlive skips Path.Close() outright once the connection is
// dead — containment alone does not stop the DATA RACE (quic-go#6438).
// Mechanism, verified against the module-cache source: Probe only
// returns on its own timeout / validation / abandon — it never watches
// the connection — so a peer close during the probe window runs the
// connection run loop to completion first (connIDManager.Close() is
// its defer, connection.go:1890); the probe then fails on timeout with
// a challenge still pending, and Path.Close() -> removePathImpl ->
// retireConnID -> connIDManager.assertNotClosed() panics with
// "connection ID manager is closed" (conn_id_manager.go:317-320,
// path_manager_outgoing.go:192-194). The local Close() case is
// already excluded by the caller's closed re-check under c.mu, and the
// common peer-close case by closePathIfAlive's Context check above;
// this helper covers only the residual window where the peer closes
// between that check and the call, with c.closed still false because
// nobody called Close() locally.
//
// Boundary, stated exactly: only that one panic string is swallowed,
// and it is reported to the caller as "dead" so Migrate returns
// "connection closed during migration" instead of the probe error.
// Any other panic value is re-raised unchanged — this is a guard for
// one known library panic, not a blanket suppressor. The upstream
// issue is quic-go#6438
// (https://github.com/quic-go/quic-go/issues/6438: "Path.Close()
// panics when the peer closes during Probe"); this helper stays until
// a fixed quic-go lands and the regression test below passes without it.
func closePathSafe(path *quic.Path) (dead bool) {
	defer func() {
		if r := recover(); r != nil {
			if r == "connection ID manager is closed" {
				dead = true
				return
			}
			panic(r)
		}
	}()
	_ = path.Close()
	return false
}

// migrationTransport is one extra egress (socket + quic.Transport) a
// connection acquired through Migrate. It is closed with the connection.
type migrationTransport struct {
	qt *quic.Transport
	pc net.PacketConn
}

// Ensure quicConn satisfies Migrator.
var _ Migrator = (*quicConn)(nil)
