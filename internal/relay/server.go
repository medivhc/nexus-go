package relay

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/transport"
)

// RevocationChecker is the optional Store extension consulted by
// handleConn: a store that implements it (FileStore does, via
// IsRevoked) has its revocation list enforced on inbound connections
// as defence in depth — since I4 the primary enforcement is the
// transport's Revoked callback, which refuses the QUIC handshake
// itself. A store without it keeps the old behaviour (no check).
type RevocationChecker interface {
	IsRevoked(core.PeerID) bool
}

// Server is the daemon-side dispatcher: it accepts connections, then
// accepts streams on each and routes by the first kind byte (DESIGN §4):
//
//	0x01 control -> control dispatcher (op byte: join / roster-sync /
//	                  roster-notice / identify / subscribe; see
//	                  roster_sync.go). Since I2 Phase 2 the dispatcher
//	                  first peeks one byte:
//	                  an HTTP method start (GET/POST) goes to
//	                  ControlHTTP (M3 Connect over the stream),
//	                  op bytes go to the op handlers.
//	0x02 terminal -> OnTerminalStream, when set (M4; see below)
//	0x03 service -> ServiceHandler when wired (M5, I2); logged and
//	                  closed when not (I1 behaviour)
//	0x04 file    -> refused explicitly: the file workspace is a V1.1
//	                  interface placeholder (M7, I5 A3) — the stream
//	                  is logged as unimplemented and closed, never
//	                  mistaken for an unknown kind.
//	0x05 relay   -> Forwarder (forward.go)
//	other        -> logged and closed
//
// The transport must already be listening (Transport.Listen was called by
// the caller, e.g. cmd/nexus daemon); Serve only runs the Accept loop.
// Serve returns when ctx is done or the transport is closed.
type Server struct {
	Transport Transport
	Store     identity.Store
	Verifier  JoinCodeVerifier
	Self      core.PeerID
	// Endpoint is the local delivery target for relay streams addressed
	// to this node (nil in I1; see Forwarder).
	Endpoint Endpoint
	// Logger, if non-nil, receives dispatch notes and refusals.
	Logger interface {
		Printf(format string, args ...any)
	}
	// ManagerPeer is the recorded network manager (zero when unknown).
	// When a connection arrives from this peer, OnManagerConn fires:
	// any connection from the manager is a chance to pull the roster
	// (I2-TASK.md §1: pull "when a connection with the manager is
	// established").
	ManagerPeer core.PeerID
	// OnManagerConn, when set, runs in its own goroutine whenever a
	// connection from ManagerPeer is accepted. It must never block:
	// the daemon wires it to the roster syncer's Trigger.
	OnManagerConn func()
	// ConnConfig, when set, returns the signed connection config
	// this device currently holds (R126): the daemon sets it to a
	// closure reading connconfig.json from the state dir, so the
	// roster-sync handler serves a CLI-issued config without a
	// daemon restart and members pull it on their next sync. Read
	// at request time (the handler holds a closure over this
	// field), so it must be set before Serve starts.
	ConnConfig func() *SignedConnectionConfig
	// OnRosterNotice, when set, runs when a roster-notice (op 0x03)
	// arrives naming a new roster version. It runs on the stream
	// handler's goroutine and must never block; the daemon wires it
	// to the roster syncer's Trigger.
	OnRosterNotice func(version uint64)
	// ControlHTTP, when set, receives 0x01 control streams whose
	// second byte starts an HTTP method (M3, I2 Phase 2): the Connect
	// control plane carried over a QUIC stream, served by the same
	// handler as the loopback listener. The daemon wires it to
	// control.Server.ServeStream when the control plane is up and
	// leaves it nil otherwise. It is a plain func, not a control
	// import: control imports relay (NodeService reuses Join), so
	// relay cannot import control back. The stream handed over
	// already has the peeked method byte pushed back (peekedStream),
	// so the HTTP server sees the request from its first byte.
	// A stream arriving over the relay (controlRelayEndpoint) never
	// reaches this hook: relayed payloads are framed, so raw HTTP
	// cannot ride them — HTTP-over-QUIC is direct-only in I2.
	// Admission is done by dispatchControl before this hook runs:
	// only roster members that are not revoked reach it.
	ControlHTTP func(stream Stream)
	// ServiceHandler, when set, serves inbound 0x03 service streams
	// (M5, I2). It receives the authenticated connection peer and
	// the stream with the kind byte already consumed. The handler
	// itself checks roster membership + revocation of the peer: on
	// the relayed path the connection peer is the relay, not the
	// requester, so this server cannot do that check for it — the
	// dispatcher re-checks on the originator. When unset, service
	// streams are logged and closed (the I1 behaviour).
	ServiceHandler func(ctx context.Context, peer core.PeerID, stream Stream)
	// OnTerminalStream, when set, handles an inbound 0x02 terminal
	// stream (M4, internal/terminal.Manager.ServeStream). The peer
	// is the authenticated QUIC peer for a direct stream, or the
	// originator (`from`) for a relayed one. The hook owns admission:
	// it must check roster membership and revocation before serving
	// any frame — the relay only routes, it never admits. When unset
	// the stream is logged and closed. It runs on the stream
	// handler's goroutine (or the relay endpoint's, for relayed
	// streams) and may run long: an attach lives as long as the
	// client stays attached.
	OnTerminalStream func(ctx context.Context, peer core.PeerID, stream Stream)
	// DatagramHandler, when set, receives QUIC datagrams (RFC 9221)
	// arriving on accepted direct connections (R91 TUN mesh leg:
	// the routing TUN manager). It runs on a dedicated goroutine
	// per connection, with a copy of each datagram, and must never
	// block: a slow handler stalls that connection's datagram pump
	// only, not the stream loop. Admission is the handler's job
	// (the TUN manager checks roster membership + revocation) —
	// the relay only routes, it never admits. Relayed connections
	// never reach this hook: their datagrams do not exist (I4),
	// so only direct peers can send datagrams. When unset, inbound
	// datagrams are not read at all.
	DatagramHandler func(ctx context.Context, peer core.PeerID, payload []byte)
	// Rendezvous is the hole-punch coordination registry (R130, op
	// 0x07). Nil means a fresh registry is created by init().
	Rendezvous *RendezvousRegistry
	// Reachability is the reachability-advert store (R133, op 0x08).
	// Nil means a fresh store is created by init().
	Reachability *ReachabilityStore
	// AcceptWorkers is how many concurrent Accept loops Serve runs
	// (I5-D2, M-1): one loop's drain rate is capped by a single
	// application handshake (~1 RTT; ~330ms to the far node), so a
	// burst of inbound handshakes pins quic-go's 32-deep accept
	// queue full and dialers see CONNECTION_REFUSED. Concurrent
	// Accept calls are safe (quic-go's Listener.Accept is, and
	// each call runs its own handshake outside any lock), so N
	// workers drain ~N handshakes at once. Zero means
	// defaultAcceptWorkers. Tests set 1 to reproduce serial
	// behaviour.
	AcceptWorkers int

	join         *JoinHandler
	sync         *RosterSyncHandler
	identify     *IdentifyHandler
	subscribe    *SubscribeHandler
	subs         *SubscriberRegistry
	announce     *AddrAnnounceHandler
	announceSelf *SelfAnnounceHandler
	forward      *Forwarder
	once         sync.Once

	// conns is the live inbound connection registry, keyed by peer:
	// revocation propagation (I2-TASK.md §1 (b)) closes a newly
	// revoked peer's live connections through TerminatePeers instead
	// of waiting for them to end on their own.
	connsMu sync.Mutex
	conns   map[core.PeerID]map[Conn]struct{}
}

func (s *Server) logf(format string, args ...any) {
	if s.Logger != nil {
		s.Logger.Printf(format, args...)
	}
}

func (s *Server) init() {
	s.once.Do(func() {
		s.join = &JoinHandler{Store: s.Store, Verifier: s.Verifier, Logger: s.Logger}
		s.sync = &RosterSyncHandler{Store: s.Store, Logger: s.Logger, ConnConfig: func() *SignedConnectionConfig {
			// Read the field at request time, not init time: the
			// daemon sets Server.ConnConfig before Serve starts,
			// and a closure over the field (not the value) keeps
			// the handler serving whatever the daemon installed.
			if s.ConnConfig == nil {
				return nil
			}
			return s.ConnConfig()
		}}
		s.identify = &IdentifyHandler{Store: s.Store, Logger: s.Logger}
		s.subs = NewSubscriberRegistry()
		s.subscribe = &SubscribeHandler{Store: s.Store, Subs: s.subs, Logger: s.Logger}
		s.announce = &AddrAnnounceHandler{Store: s.Store, Logger: s.Logger}
		s.announceSelf = &SelfAnnounceHandler{Store: s.Store, Logger: s.Logger}
		if s.Rendezvous == nil {
			s.Rendezvous = NewRendezvousRegistry()
		}
		if s.Reachability == nil {
			s.Reachability = NewReachabilityStore()
		}
		s.conns = map[core.PeerID]map[Conn]struct{}{}
		// Local delivery for relay streams addressed to this node. An
		// explicit Endpoint (tests, M4/M5 later) wins; otherwise the
		// built-in control endpoint serves relayed 0x01 streams (join,
		// roster-sync, roster-notice) and refuses other kinds.
		// Without this default, joining via a relay could never
		// complete: terminate() would refuse every relayed join for
		// "no local relay endpoint".
		endpoint := s.Endpoint
		if endpoint == nil {
			endpoint = &controlRelayEndpoint{server: s, Logger: s.Logger}
		}
		s.forward = &Forwarder{
			Self:      s.Self,
			Store:     s.Store,
			Transport: s.Transport,
			Endpoint:  endpoint,
			Logger:    s.Logger,
		}
	})
}

// acceptPressureWindow / acceptPressureMin bound the accept-pressure
// detector (I5-A4, M-1): a burst of failed accepts means inbound
// handshakes arrive faster than the Accept workers can drain them —
// quic-go's accept queue is 32 deep, so a sustained burst pins it
// full and dialers start seeing CONNECTION_REFUSED. Healthy
// background is ~1–2 failed accepts per minute (parallel-dial losers
// closed with "dial: superseded"); 10 failures in 10s is ~300x
// background, so the line fires within seconds of a storm onset and
// at most once per window while it lasts. It is a log line only: it
// never changes accept behaviour.
//
// defaultAcceptWorkers is the Serve worker count when AcceptWorkers
// is unset: 8 parallel handshakes drain a full 32-deep queue of
// ~330ms far-node handshakes in ~1.3s, against ~10.6s for a single
// loop — comfortably inside one dial timeout — while staying far
// below any goroutine or socket pressure (workers block in Accept
// when idle).
const (
	acceptPressureWindow = 10 * time.Second
	acceptPressureMin    = 10
	defaultAcceptWorkers = 8
)

// acceptPressureTracker is the shared failed-accept detector for
// Serve's workers (I5-D2): the A4 version kept its window in Serve's
// locals, which only works for a single loop. All workers record
// here; noteFailure returns whether the pressure line should be
// logged now, with the per-reason counts for the line.
type acceptPressureTracker struct {
	mu          sync.Mutex
	failTimes   []time.Time
	failReasons []string
	lastLog     time.Time
}

// noteFailure records one failed accept and reports whether the
// pressure line fires on this failure, with the window's counts.
func (p *acceptPressureTracker) noteFailure(err error) (log bool, n, superseded, timeout, reset, refused, unreachable, other int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	p.failTimes = append(p.failTimes, now)
	p.failReasons = append(p.failReasons, ClassifyDialError(err))
	cutoff := now.Add(-acceptPressureWindow)
	keep := 0
	for i, t := range p.failTimes {
		if !t.Before(cutoff) {
			p.failTimes[keep] = p.failTimes[i]
			p.failReasons[keep] = p.failReasons[i]
			keep++
		}
	}
	p.failTimes = p.failTimes[:keep]
	p.failReasons = p.failReasons[:keep]
	n = len(p.failTimes)
	for _, r := range p.failReasons {
		switch r {
		case "superseded":
			superseded++
		case "timeout":
			timeout++
		case "reset":
			reset++
		case "refused":
			refused++
		case "unreachable":
			unreachable++
		default:
			other++
		}
	}
	if n >= acceptPressureMin && now.Sub(p.lastLog) >= acceptPressureWindow {
		p.lastLog = now
		log = true
	}
	return log, n, superseded, timeout, reset, refused, unreachable, other
}

// Serve runs the Accept loops until ctx ends or the transport can no
// longer accept. A failed handshake (a client that connects and aborts
// mid-handshake — e.g. a parallel-dial loser the dialer closed with
// "dial: superseded") is NOT fatal: it is logged and the loop keeps
// serving. Only a done ctx or a terminal transport state (closed /
// never listened) stops the loop. The 50ms pause on the error path
// keeps a client that hammers failing handshakes from spinning the
// loop. (Live-test catch 2026-12-09: the first version returned the
// first Accept error, so one aborted handshake killed the xc daemon.)
//
// The loops run concurrently (AcceptWorkers of them, default 8):
// Transport.Accept does the QUIC accept plus the application
// handshake inline (~1 RTT per connection), so a single loop drains
// at most ~3 far-node handshakes a second and a burst pins quic-go's
// 32-deep accept queue (I5-A4 §2.2). Workers share one pressure
// tracker and the accept counters (RecordAccept); the first terminal
// error ends Serve.
func (s *Server) Serve(ctx context.Context) error {
	s.init()
	workers := s.AcceptWorkers
	if workers <= 0 {
		workers = defaultAcceptWorkers
	}
	pressure := &acceptPressureTracker{}
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		go func() {
			errCh <- s.acceptLoop(ctx, pressure)
		}()
	}
	// The first terminal error ends Serve; a ctx cancellation makes
	// every loop return nil. The remaining loops exit on their own
	// when the transport closes or ctx ends (the daemon cancels ctx
	// on shutdown), so Serve does not wait for them here.
	return <-errCh
}

// acceptLoop is one Serve worker: Accept, hand the connection to
// handleConn in its own goroutine, repeat. See Serve for the error
// contract.
func (s *Server) acceptLoop(ctx context.Context, pressure *acceptPressureTracker) error {
	for {
		conn, err := s.Transport.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, transport.ErrClosed) || errors.Is(err, transport.ErrNotListening) {
				return fmt.Errorf("relay: accept connection: %w", err)
			}
			RecordAccept(false, err)
			s.logf("accept failed (continuing): %v", err)
			// Accept-pressure detector (I5-A4): count failures in a
			// sliding window and log once per window when the rate
			// says the Accept drain is saturated.
			if log, n, superseded, timeout, reset, refused, unreachable, other := pressure.noteFailure(err); log {
				s.logf("accept pressure: %d failed accepts in %s (superseded=%d timeout=%d reset=%d refused=%d unreachable=%d other=%d) — inbound handshakes exceed the Accept drain; dialers may see CONNECTION_REFUSED",
					n, acceptPressureWindow, superseded, timeout, reset, refused, unreachable, other)
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(50 * time.Millisecond):
			}
			continue
		}
		RecordAccept(true, nil)
		go s.handleConn(ctx, conn)
	}
}

func (s *Server) handleConn(ctx context.Context, conn Conn) {
	defer conn.Close()
	// Revocation is enforced here, before any stream is served: a
	// revoked peer's connection is closed without dispatch. Since I4
	// this is defence in depth, not the enforcement point: when the
	// transport was built with a Revoked callback (the daemon wires
	// store.IsRevoked), the QUIC handshake itself already refused
	// the revoked peer and Accept never saw the connection. This
	// check still matters for transports built without the callback
	// (tests, other callers) and for a peer revoked after its
	// session was established — the live-connection registry below
	// (TerminatePeers) cuts those off. (A revoked peer is also
	// absent from the roster, so the Forwarder's membership check
	// would refuse it anyway; this closes the door one step earlier,
	// at the connection.)
	peer, err := conn.PeerID()
	if err == nil {
		if rc, ok := s.Store.(RevocationChecker); ok && rc.IsRevoked(peer) {
			s.logf("connection from revoked peer %x refused", peer)
			return
		}
		// Live-connection registry for revocation propagation: a
		// peer revoked later is cut off here, not just refused next
		// time it dials (TerminatePeers).
		s.trackConn(peer, conn)
		defer s.untrackConn(peer, conn)
		// Datagram pump (R91): when a handler is wired, one
		// goroutine reads this connection's QUIC datagrams for
		// as long as the connection lives. It runs beside the
		// AcceptStream loop, never in it: a datagram-heavy peer
		// must not stall stream dispatch.
		if s.DatagramHandler != nil {
			go s.pumpDatagrams(ctx, conn, peer)
		}
		// A connection from the manager is a pull opportunity
		// (I2-TASK.md §1): the syncer re-checks the roster version
		// on it. Async, so a slow pull never stalls this loop.
		if peer == s.ManagerPeer && s.ManagerPeer != (core.PeerID{}) && s.OnManagerConn != nil {
			go s.OnManagerConn()
		}
	}
	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		go s.handleStream(ctx, conn, stream)
	}
}

// pumpDatagrams reads QUIC datagrams from one accepted connection
// until the connection closes (ReceiveDatagram errors) or ctx ends,
// handing a copy of each to the DatagramHandler. The copy matters:
// a handler may retain the payload past the call, and the
// transport reuses no buffer it must not outlive — copying is the
// cheap, obviously-correct contract.
func (s *Server) pumpDatagrams(ctx context.Context, conn Conn, peer core.PeerID) {
	for {
		payload, err := conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		cp := make([]byte, len(payload))
		copy(cp, payload)
		s.DatagramHandler(ctx, peer, cp)
	}
}

// trackConn registers a live inbound connection for later termination.
func (s *Server) trackConn(peer core.PeerID, conn Conn) {
	s.connsMu.Lock()
	defer s.connsMu.Unlock()
	if s.conns == nil {
		s.conns = map[core.PeerID]map[Conn]struct{}{}
	}
	set, ok := s.conns[peer]
	if !ok {
		set = map[Conn]struct{}{}
		s.conns[peer] = set
	}
	set[conn] = struct{}{}
}

// untrackConn removes a connection from the registry when its handler
// returns.
func (s *Server) untrackConn(peer core.PeerID, conn Conn) {
	s.connsMu.Lock()
	defer s.connsMu.Unlock()
	if set, ok := s.conns[peer]; ok {
		delete(set, conn)
		if len(set) == 0 {
			delete(s.conns, peer)
		}
	}
}

// TerminatePeers closes every live inbound connection from the given
// peers (revocation propagation, I2-TASK.md §1 (b)). Closing the
// connection ends the AcceptStream loop and any stream on it —
// including a relay pump riding on it, whose other leg the pump then
// tears down. Peers with no live connection are a no-op. Best-effort:
// a connection that arrives after this call is refused by handleConn's
// IsRevoked check instead.
func (s *Server) TerminatePeers(peers []core.PeerID) {
	s.connsMu.Lock()
	var toClose []Conn
	for _, p := range peers {
		for c := range s.conns[p] {
			toClose = append(toClose, c)
		}
		delete(s.conns, p)
	}
	s.connsMu.Unlock()
	for _, c := range toClose {
		_ = c.Close()
	}
	if len(toClose) > 0 {
		s.logf("terminated %d live connection(s) from revoked peer(s)", len(toClose))
	}
}

func (s *Server) handleStream(ctx context.Context, conn Conn, stream Stream) {
	defer stream.Close()
	// Bound the wait for the kind byte, as in the handlers: a stream
	// opened and then left silent must not hold this goroutine forever.
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	kind, err := ReadKind(stream)
	clearReadDeadline(stream)
	if err != nil {
		return
	}
	switch transport.StreamKind(kind) {
	case transport.StreamControl:
		peer, err := conn.PeerID()
		if err != nil {
			s.logf("control stream: unauthenticated peer: %v", err)
			return
		}
		if err := s.dispatchControl(ctx, conn, peer, stream); err != nil {
			s.logf("control stream: %v", err)
		}
	case transport.StreamService:
		// M5 (I2): 0x03 service streams go to the service
		// dispatcher when one is wired; otherwise they are closed
		// (the I1 behaviour). Membership + revocation of the peer
		// is checked by the dispatcher (defence in depth: the
		// relayed path re-checks on the originator).
		if s.ServiceHandler == nil {
			peer, _ := conn.PeerID()
			s.logf("service stream from %x: no service handler, closing", peer)
			return
		}
		peer, err := conn.PeerID()
		if err != nil {
			s.logf("service stream: unauthenticated peer: %v", err)
			return
		}
		s.ServiceHandler(ctx, peer, stream)
	case transport.StreamTerminal:
		peer, err := conn.PeerID()
		if err != nil {
			s.logf("terminal stream: unauthenticated peer: %v", err)
			return
		}
		s.handleTerminalStream(ctx, peer, stream)
	case transport.StreamRelay:
		if err := s.forward.Handle(ctx, conn, stream); err != nil {
			s.logf("relay stream: %v", err)
		}
	case transport.StreamFile:
		// M7 (I5 A3): the file stream type is reserved, but the
		// workspace is a V1.1 interface placeholder — there is no
		// handler yet. Refuse explicitly (and say so in the log)
		// instead of falling through to "unknown kind": a V1.1
		// peer gets a clean close, and the log names the reason.
		peer, _ := conn.PeerID()
		s.logf("file stream from %x: workspace not implemented in V1 (M7 placeholder), closing", peer)
	default:
		peer, _ := conn.PeerID()
		s.logf("unknown stream kind 0x%02x from %x: closing", kind, peer)
	}
}

// isAdmittedMember reports whether peer may use the privileged
// control plane: a roster member that is not revoked. Revoked peers
// are absent from the roster, so the revocation check is defence in
// depth (and covers stores whose roster still lists a peer the
// revocation list already names).
func isAdmittedMember(store identity.Store, peer core.PeerID) bool {
	if !isRosterMember(store, peer) {
		return false
	}
	if rc, ok := store.(RevocationChecker); ok && rc.IsRevoked(peer) {
		return false
	}
	return true
}

// dispatchControl is the 0x01 fork (M3, I2 Phase 2): after the kind
// byte, peek one more byte. An ASCII uppercase letter starts an HTTP
// method (Connect uses POST, and GET for idempotent unary calls), so
// the stream is an HTTP exchange and goes to ControlHTTP with the byte
// pushed back; 0x01/0x02/0x03 are the op bytes and go to the existing
// op dispatcher, also with the byte pushed back. Any other byte falls
// through to the op dispatcher, which rejects it as an unknown op —
// the pre-M3 behaviour for garbage on a control stream is preserved.
// No new kind byte is added and DESIGN §4's stream table is untouched.
//
// Admission timing (see also roster_sync.go and routing/service.go):
// the HTTP branch is checked here, after the one-byte peek and before
// any HTTP parsing — the check needs no frame, and refusing is a plain
// stream close (no refusal frame is written, so no read-then-refuse
// deadlock is possible). The op branch is NOT checked here: join
// (0x01) must stay open to non-members (the join code is its gate),
// and roster-sync (0x02) reads its request frame first, then checks
// membership, because a refusal frame must follow the client's
// already-written request on a synchronous transport.
func (s *Server) dispatchControl(ctx context.Context, conn Conn, peer core.PeerID, stream Stream) error {
	s.init()
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	b, err := ReadKind(stream)
	clearReadDeadline(stream)
	if err != nil {
		return fmt.Errorf("relay: read control op: %w", err)
	}
	ps := &peekedStream{Stream: stream, prefix: []byte{b}}
	if b >= 'A' && b <= 'Z' {
		// B1: the Connect control plane (Revoke / RotateRoot /
		// Exec on any device) is members-only. The QUIC handshake
		// proves only that the peer holds *some* ed25519 key, so
		// a stranger that passes it must still be refused here,
		// before ControlHTTP parses anything. Loopback CLI traffic
		// never reaches this branch (it uses ListenLoopback).
		if !isAdmittedMember(s.Store, peer) {
			s.logf("HTTP control stream from non-member/revoked peer %x: refusing", peer)
			return fmt.Errorf("relay: HTTP control stream from non-member peer %x", peer)
		}
		if s.ControlHTTP == nil {
			return fmt.Errorf("relay: HTTP control stream from %x but no ControlHTTP handler is configured", peer)
		}
		s.ControlHTTP(ps)
		return nil
	}
	return s.handleControlOpConn(ctx, conn, peer, ps)
}

// handleTerminalStream routes one 0x02 terminal stream to the M4
// handler (OnTerminalStream). It is also the relayed path's entry
// point: the control relay endpoint calls it with the originator
// (`from`) as the peer. Admission lives in the handler
// (terminal.Manager.ServeStream checks roster membership and
// revocation); this function only routes, and refuses when no handler
// is wired — an unwired daemon must not silently swallow terminal
// streams.
func (s *Server) handleTerminalStream(ctx context.Context, peer core.PeerID, stream Stream) {
	if s.OnTerminalStream == nil {
		s.logf("terminal stream from %x: no terminal handler, closing", peer)
		return
	}
	s.OnTerminalStream(ctx, peer, stream)
}

// handleControlOp routes one 0x01 control stream by its op byte (see
// roster_sync.go for the op table): join (0x01) to the JoinHandler,
// roster-sync (0x02) to the RosterSyncHandler, roster-notice (0x03) to
// the notice callback, identify (0x04) to the IdentifyHandler,
// subscribe (0x05) to the SubscribeHandler, NAT probe (0x06) to the
// NAT probe handler, rendezvous (0x07) to the rendezvous handler,
// reachability advert (0x08) to the reachability handler, and address
// announce (0x09) to the AddrAnnounceHandler, self-description
// announce (0x0A) to the SelfAnnounceHandler. The op byte is read
// here, so the join handler's own layout (Handshake first) is
// unchanged, and the relayed control endpoint routes through this same
// function with the originator peer.
//
// conn is nil on the relayed path (the endpoint has no direct
// connection to the requester): ops that need the transport-level
// connection — the NAT probe, which reports the observed address —
// refuse there instead of inventing an address.
func (s *Server) handleControlOp(ctx context.Context, peer core.PeerID, stream Stream) error {
	return s.handleControlOpConn(ctx, nil, peer, stream)
}

func (s *Server) handleControlOpConn(ctx context.Context, conn Conn, peer core.PeerID, stream Stream) error {
	s.init()
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	op, err := ReadKind(stream)
	clearReadDeadline(stream)
	if err != nil {
		return fmt.Errorf("relay: read control op: %w", err)
	}
	switch op {
	case controlOpJoin:
		return s.join.HandleAs(ctx, peer, stream)
	case controlOpRosterSync:
		return s.sync.HandleAs(ctx, peer, stream)
	case controlOpRosterNotice:
		return s.handleRosterNotice(peer, stream)
	case controlOpIdentify:
		return s.identify.Handle(ctx, stream)
	case controlOpSubscribe:
		return s.subscribe.HandleAs(ctx, peer, stream)
	case controlOpNATProbe:
		return s.handleNATProbe(conn, peer, stream)
	case controlOpRendezvous:
		return s.handleRendezvous(peer, stream)
	case controlOpReachability:
		return s.handleReachability(peer, stream)
	case controlOpAnnounceAddrs:
		return s.announce.HandleAs(ctx, peer, stream)
	case controlOpAnnounceSelf:
		return s.announceSelf.HandleAs(ctx, peer, stream)
	default:
		s.logf("unknown control op 0x%02x from %x: closing", op, peer)
		return fmt.Errorf("relay: unknown control op 0x%02x", op)
	}
}

// Broadcast sends a roster version to every live control-channel
// subscriber (I4, legacy 6). It is safe to call before Serve (the
// registry is created lazily) and from any goroutine; a failed write
// drops that subscriber. The RosterWatcher calls it on every roster
// change, alongside the dial-out notice fallback.
func (s *Server) Broadcast(version uint64) {
	s.init()
	s.subs.Broadcast(version)
}

// handleRosterNotice reads one roster-notice (op 0x03): an 8-byte
// big-endian roster version. The notice only says "pull now"; the
// version is informational (the pull re-checks it). The callback must
// never block — it runs on this stream handler's goroutine.
//
// Admission: a notice is a pull trigger, not a join, so only roster
// members may send one. The check runs BEFORE the version is read:
// unlike roster-sync, no refusal frame is written here — the stream
// is just closed — so refusing early cannot deadlock a client that
// already wrote its 8 bytes on a synchronous transport.
func (s *Server) handleRosterNotice(peer core.PeerID, stream Stream) error {
	if !isAdmittedMember(s.Store, peer) {
		s.logf("roster notice from non-member/revoked peer %x: refusing", peer)
		return fmt.Errorf("relay: roster notice from non-member peer %x", peer)
	}
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	var b [8]byte
	_, err := io.ReadFull(stream, b[:])
	clearReadDeadline(stream)
	if err != nil {
		return fmt.Errorf("relay: read roster notice: %w", err)
	}
	version := binary.BigEndian.Uint64(b[:])
	if s.OnRosterNotice != nil {
		s.OnRosterNotice(version)
	}
	return nil
}

// serveRelayedService dispatches a relayed 0x03 service stream (M5,
// I2): the Forwarder terminated the relayed stream at the control
// endpoint, which read the kind byte and hands the stream here with
// the originator peer. The Phase 1 security invariant applies: a
// relayed stream from a non-member is only ever forwarded here for a
// join — service streams require roster membership, checked here on
// the originator (the connection peer at this point is the relay).
// Revocation is re-checked by the service dispatcher itself; this
// gate is membership only, matching the control endpoint's contract
// ("must check roster membership of `from` before serving any other
// kind").
func (s *Server) serveRelayedService(ctx context.Context, from core.PeerID, stream Stream) error {
	if s.ServiceHandler == nil {
		return fmt.Errorf("relay: no service handler for relayed service stream from %x", from)
	}
	if !isRosterMember(s.Store, from) {
		s.logf("relayed service stream from non-member %x: refusing", from)
		return fmt.Errorf("relay: relayed service stream from non-member %x", from)
	}
	s.ServiceHandler(ctx, from, stream)
	return nil
}
