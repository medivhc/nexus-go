// QUIC connection migration wiring (I5 D1, M3).
//
// transport.Migrator (Migrate) existed with zero production callers:
// a session survived an egress change only through the terminal
// layer's re-dial (§8.1 — close the dead connection, dial again,
// re-attach from the last offset). This file is the QUIC-level
// complement: when the machine's local addresses change, try to move
// the live client connection to the new egress WITHOUT dropping the
// session, and leave re-dial exactly as the fallback.
//
// # Trigger and call chain
//
//	platform.AddrWatcher (driver layer: polls InterfaceAddrs)
//	  -> Manager.StartAddressMigration loop (this file)
//	  -> per live attach pump: egressFor(remote) — the source address
//	     the OS would use for this peer NOW (UDP-connect trick, no
//	     packets sent)
//	  -> if it differs from the egress recorded at attach, call
//	     Migrator.Migrate(newEgress:0) on the pump's connection
//	  -> success: record the bound address, keep the stream;
//	     failure: log, change nothing — the old path keeps serving
//	     (Migrate guarantees it) or the liveness timeout fires and
//	     the pump re-dials as before.
//
// # What migrates, and what does not
//
// Only the attach pump's connection (remoteAttachPump) is long-lived
// enough to migrate: open/exec/close/resize are short exchanges that
// dial fresh on every call, so a new dial already uses the new
// egress. Only client connections migrate — the server side never
// calls Migrate (the transport contract forbids it), and inbound
// connections are never registered here. A relay connection does not
// implement Migrator, so it is skipped by type assertion and its
// redial fallback stands untouched — exactly the degradation the
// Migrator interface documents ("callers must type-assert and
// degrade to close and re-dial").
//
// # Division of labour with re-dial (who fires first, who is the
// backstop, what happens if both fire)
//
//   - Migration is proactive and first: the watcher reports a change
//     within one poll interval (1s), the probe validates the new path
//     in milliseconds on a live path, and the session never notices.
//   - Re-dial is reactive and the backstop: if the migration fails,
//     is skipped (relay conn, egress unknown), or the change was not
//     an address change at all (a route-only change is invisible to
//     the watcher), the stream still dies on its liveness timeout
//     and the pump re-dials and resumes from its offset — the §8.1
//     behaviour, unchanged.
//   - Both firing at once cannot double-connect: migration keeps the
//     SAME connection and stream (no new dial, no new attach); if
//     the liveness timeout fires mid-migration, the pump closes the
//     connection and re-dials once, while the in-flight Migrate
//     fails with "closed connection" and creates nothing. Either
//     path converges on the same session ID with the same resume
//     offset, never on two sessions.
//
// # Invariants the code keeps (read before touching)
//
//   - RemoteAddr is read ONCE per connection, at attach, before any
//     migration has ever run on it. quic-go's Conn.RemoteAddr (like
//     LocalAddr) reads c.conn with no lock while switchToNewPath
//     reassigns it — the (a) race. After a Migrate, the egress is
//     tracked from the bound address Migrate returns, and the
//     current egress is derived from the routing table, never from
//     the connection. Production code must never call LocalAddr or
//     RemoteAddr on a migrated connection.
//   - Migrate is never called while holding the pump mutex: the
//     probe can take 5s, and the pump mutex guards detach/close.
//     The connection is snapshotted under the mutex, migrated
//     without it, and the recorded egress is only updated if the
//     pump still holds the same connection afterwards.
//   - A failed Migrate never closes the connection. The transport
//     contract leaves the old path usable; closing it would turn a
//     failed optimisation into an outage and force a re-dial.
package terminal

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/platform"
)

// migrationAttemptTimeout bounds one Migrate call from the watcher
// loop. The probe inside Migrate carries its own 5s timeout; 10s
// covers the bind + AddPath + probe + switch with margin, and keeps
// a stuck migration from wedging the loop past the next poll.
const migrationAttemptTimeout = 10 * time.Second

// migratableConn is the narrow capability a client connection needs
// for migration: the Migrator.Migrate operation plus the remote
// address the connection was dialled to (needed to derive the
// current egress from the routing table). A relay connection
// implements neither; the type assertion in maybeMigrate skips it.
type migratableConn interface {
	Migrate(ctx context.Context, newLocal netip.AddrPort) (netip.AddrPort, error)
	RemoteAddr() net.Addr
}

// StartAddressMigration starts the migration loop: on every address
// change from src, each live attach pump whose egress moved is
// migrated to its new egress. The loop ends when ctx ends, when src
// closes, or when the Manager closes. A second call is a no-op: one
// Manager has exactly one migration loop.
func (m *Manager) StartAddressMigration(ctx context.Context, src AddressChangeSource) {
	m.migMu.Lock()
	if m.migCancel != nil {
		m.migMu.Unlock()
		return
	}
	migCtx, cancel := context.WithCancel(ctx)
	m.migCancel = cancel
	m.migLoopCtx = migCtx
	m.migDone = make(chan struct{})
	m.migMu.Unlock()
	go m.migrationLoop(migCtx, src)
}

// AddressChangeSource is the platform.AddrWatcher interface, taken
// as the channel it produces: the concrete watcher satisfies it,
// tests pass a stub channel.
type AddressChangeSource interface {
	Changes() <-chan platform.AddrChange
}

func (m *Manager) migrationLoop(ctx context.Context, src AddressChangeSource) {
	defer close(m.migDone)
	for {
		select {
		case <-ctx.Done():
			return
		case change, ok := <-src.Changes():
			if !ok {
				return
			}
			m.migrateOnChange(change)
		}
	}
}

// migrateOnChange migrates every registered pump whose egress moved.
// The loop is single-goroutine, so at most one migration runs per
// connection at a time; a slow probe delays the next change, it
// never overlaps another migration on the same connection.
func (m *Manager) migrateOnChange(change platform.AddrChange) {
	m.migMu.Lock()
	pumps := make([]*remoteAttachPump, 0, len(m.migPumps))
	for p := range m.migPumps {
		pumps = append(pumps, p)
	}
	m.migMu.Unlock()
	for _, p := range pumps {
		p.maybeMigrate(m, change)
	}
}

// migrationRegister records a pump as holding a live client
// connection (called from attachOnce, after the stream is up).
// migrationUnregister removes it (called from closeCurrent, on
// every redial cycle and at pump exit). Both are idempotent.
func (m *Manager) migrationRegister(p *remoteAttachPump) {
	m.migMu.Lock()
	if m.migPumps == nil {
		m.migPumps = map[*remoteAttachPump]struct{}{}
	}
	m.migPumps[p] = struct{}{}
	m.migMu.Unlock()
}

func (m *Manager) migrationUnregister(p *remoteAttachPump) {
	m.migMu.Lock()
	delete(m.migPumps, p)
	m.migMu.Unlock()
}

// stopAddressMigration ends the migration loop (called from
// Manager.Close). The loop's context is cancelled, which aborts an
// in-flight probe promptly (Probe returns on ctx done), so Close
// waits at most for the loop to unwind — not for a full probe
// timeout.
func (m *Manager) stopAddressMigration() {
	m.migMu.Lock()
	cancel := m.migCancel
	done := m.migDone
	m.migMu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	if done != nil {
		<-done
	}
}

// egressFor returns the source address the OS would use to reach
// remote right now. It is the routing table's answer, not the
// connection's: a UDP "connect" performs the route lookup without
// sending a packet, so this is cheap and side-effect free. The
// Manager field is the test seam (tests simulate an egress flip
// without touching the OS); production always uses egressForAddr.
func (m *Manager) egressFor(remote netip.AddrPort) (netip.Addr, error) {
	if m.egressForFn != nil {
		return m.egressForFn(remote)
	}
	return egressForAddr(remote)
}

// egressForAddr is the real egress derivation: connect a UDP socket
// to remote and read the local address the kernel picked. No packet
// is ever sent — connect() on UDP only installs the route.
func egressForAddr(remote netip.AddrPort) (netip.Addr, error) {
	if !remote.IsValid() || remote.Addr().IsUnspecified() {
		return netip.Addr{}, errors.New("terminal: migrate: no remote address to derive an egress for")
	}
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(remote))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("terminal: migrate: egress lookup for %s: %w", remote, err)
	}
	defer c.Close()
	la, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, fmt.Errorf("terminal: migrate: egress lookup for %s: unexpected local address %T", remote, c.LocalAddr())
	}
	ip, ok := netip.AddrFromSlice(la.IP)
	if !ok || ip.IsUnspecified() {
		return netip.Addr{}, fmt.Errorf("terminal: migrate: egress lookup for %s: no usable source address", remote)
	}
	return ip, nil
}

// remoteOf returns the remote address of a newly attached
// connection: the connection's own RemoteAddr when it reports one,
// else the first dialled address. Callers must invoke it ONLY at
// attach, before any migration has run on the connection — see the
// invariant at the top of this file (quic-go (a) race).
func remoteOf(conn Conn, dev core.Device) netip.AddrPort {
	if ra, ok := conn.(interface{ RemoteAddr() net.Addr }); ok {
		if a := ra.RemoteAddr(); a != nil {
			if ap, err := netip.ParseAddrPort(a.String()); err == nil && ap.IsValid() {
				return ap
			}
		}
	}
	if len(dev.Addrs) > 0 {
		return dev.Addrs[0]
	}
	return netip.AddrPort{}
}

// maybeMigrate migrates this pump's connection if its egress moved.
// It runs on the Manager's migration loop, never on the pump's
// forward goroutine, and never while holding the pump mutex.
func (p *remoteAttachPump) maybeMigrate(m *Manager, change platform.AddrChange) {
	p.mu.Lock()
	conn := p.conn
	remote := p.migRemote
	egress := p.migEgress
	p.mu.Unlock()
	if conn == nil {
		return
	}
	mg, ok := conn.(migratableConn)
	if !ok {
		// Not migratable (relay connection, or a test double
		// without Migrate): nothing to do. The re-dial fallback
		// owns this connection's survival, unchanged.
		return
	}
	newEgress, err := m.egressFor(remote)
	if err != nil {
		// Cannot determine the current egress (no route to the
		// peer, or the remote is unknown): do not guess. The
		// connection stays on its old path; if that path is
		// dead, the liveness timeout fires and the pump re-dials.
		m.logf("terminal: address change (%v) but egress for %s unknown (%v); leaving session %s on its old path", changeSummary(change), remote, err, p.sess.rec.ID)
		return
	}
	if !newEgress.IsValid() || newEgress.IsUnspecified() {
		return
	}
	if egress.IsValid() && newEgress == egress {
		// The change did not move this connection's egress
		// (an unrelated interface came or went): no migration.
		return
	}
	m.logf("terminal: local addresses changed; migrating session %s to new egress %s (was %s)", p.sess.rec.ID, newEgress, egress)
	migCtx, cancel := context.WithTimeout(m.migCtx(), migrationAttemptTimeout)
	defer cancel()
	bound, err := mg.Migrate(migCtx, netip.AddrPortFrom(newEgress, 0))
	if err != nil {
		// Failed migration leaves the old path usable (transport
		// contract) — never close the connection here. If the
		// old path is actually dead, the pump's liveness timeout
		// fires and re-dial takes over, exactly as before this
		// wiring existed.
		m.logf("terminal: migrate session %s to %s failed (%v); keeping the old path (re-dial fallback owns recovery)", p.sess.rec.ID, newEgress, err)
		return
	}
	// Record the bound egress only if the pump still holds this
	// connection: a re-dial may have replaced it while the probe
	// was in flight (the new connection records its own egress
	// at attach).
	p.mu.Lock()
	if p.conn == conn {
		p.migEgress = bound.Addr()
	}
	p.mu.Unlock()
	m.logf("terminal: migrated session %s to %s", p.sess.rec.ID, bound)
}

// migCtx returns the migration loop's context, or the background
// context when the loop never started. maybeMigrate is only
// reachable from the loop, so in practice the loop context always
// exists; the fallback keeps the method nil-safe.
func (m *Manager) migCtx() context.Context {
	m.migMu.Lock()
	defer m.migMu.Unlock()
	if m.migLoopCtx == nil {
		return context.Background()
	}
	return m.migLoopCtx
}

// changeSummary renders an AddrChange as one log line.
func changeSummary(c platform.AddrChange) string {
	return fmt.Sprintf("added=%v removed=%v", c.Added, c.Removed)
}
