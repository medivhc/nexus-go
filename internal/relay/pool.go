package relay

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/observe"
	"github.com/medivhc/nexus-go/internal/transport"
	"google.golang.org/protobuf/proto"
)

// RelayCandidate is one relay a peer may be reached through (R127).
type RelayCandidate struct {
	Peer      core.PeerID
	Addrs     []netip.AddrPort
	RTT       time.Duration // last measured probe RTT, zero if unprobed
	LastProbe time.Time
}

// Pool is the relay pool (DESIGN M6, R127/R128): candidates from the
// roster, health probing, and dialing via a relay. DialViaAny adds the
// failover loop (R127): try candidates in order until one establishes.
type Pool interface {
	// Candidates returns the relay candidates for reaching peer: roster
	// devices advertising the relay capability (caps["relay"]=="1"),
	// excluding self and the peer itself.
	Candidates(peer core.PeerID) []RelayCandidate
	// Probe measures a candidate's RTT by dialing it (5s timeout, R128).
	Probe(c RelayCandidate) (time.Duration, error)
	// DialVia establishes a relayed connection to target via relay.
	DialVia(relay core.PeerID, target core.PeerID) (Conn, error)
}

// probeTimeout is the R128 probe budget.
const probeTimeout = 5 * time.Second

// dialTimeout bounds one relayed-dial attempt (dial + establishment ack).
const dialTimeout = 10 * time.Second

// probeCacheTTL bounds how long a relay probe result is trusted
// (P1/P2: ListPaths/ListRelays read the cache, never trigger a full
// re-probe). Basis: relay health changes on the order of a minute;
// 30s keeps the paths page fresh without dialing on every render.
var probeCacheTTL = 30 * time.Second

// NewPool builds a Pool over a transport and a roster store.
func NewPool(tr Transport, store identity.Store, self core.PeerID) *PoolImpl {
	return &PoolImpl{tr: tr, store: store, self: self, cfg: DefaultConnectionConfig()}
}

// PoolImpl is the concrete Pool.
type PoolImpl struct {
	tr    Transport
	store identity.Store
	self  core.PeerID
	// Observe, when set, receives one Connection event per relayed
	// leg established (or failed) via DialVia/DialViaAddr (M12).
	// Nil means no observation.
	Observe observe.Observe

	// probeMu guards probeCache.
	probeMu    sync.Mutex
	probeCache map[core.PeerID]probeResult
	// now is the probe-cache clock (default time.Now). Tests and fault
	// injection replace it to jump time.
	now func() time.Time

	// cfgMu guards cfg: the root-signed connection config (R126).
	cfgMu sync.Mutex
	cfg   ConnectionConfig
}

// observeRelayed emits one M12 record for a relayed leg: the logical
// connection to target via relayID. relayAddr names the relay's dial
// address when known ("" for the roster path, which lists addresses
// in the dial error instead).
func (p *PoolImpl) observeRelayed(target, relayID core.PeerID, relayAddr string, rtt time.Duration, status string, err error) {
	ev := observe.ConnectionEvent{
		At:         time.Now(),
		ID:         observe.NewID(),
		Kind:       "quic-peer",
		Direction:  "out",
		Peer:       hex.EncodeToString(target[:]),
		RemoteAddr: relayAddr,
		Via:        string(core.PathRelay),
		RelayPeer:  hex.EncodeToString(relayID[:]),
		Exit:       string(core.PathRelay),
		Status:     status,
		RTTMs:      rtt.Milliseconds(),
	}
	if err != nil {
		ev.Error = err.Error()
	}
	observe.OrNop(p.Observe).Connection(ev)
}

// addrsString renders dial addresses, comma-separated, for records.
func addrsString(addrs []netip.AddrPort) string {
	parts := make([]string, 0, len(addrs))
	for _, ap := range addrs {
		parts = append(parts, ap.String())
	}
	return strings.Join(parts, ",")
}

// probeResult is one cached relay probe (P2).
type probeResult struct {
	RTT time.Duration
	At  time.Time
}

// ErrConnConfigNotNewer reports that a signed connection config's
// version is not strictly greater than the one in force: the old
// policy stays. Callers treat it as the steady state, not a failure
// (the poller and the syncer can both apply the same version).
var ErrConnConfigNotNewer = errors.New("relay: connection config version is not newer than current")

// ApplyConnectionConfig applies a root-signed connection config (R126):
// the signature must verify against the stored root public key and the
// version must be newer than the one in force; otherwise the config is
// refused and the old policy stays. The root public key comes from the
// store's Root(); a non-managing device holds only the public key,
// which is exactly what verification needs.
func (p *PoolImpl) ApplyConnectionConfig(signed SignedConnectionConfig) error {
	root, err := p.store.Root()
	if err != nil {
		// A non-managing store's Root() errors, but the public key
		// may still be available through RootPublic (identity
		// added it for exactly this shape). Fall back to it.
		if rp, ok := p.store.(interface {
			RootPublic() (ed25519.PublicKey, error)
		}); ok {
			pub, rerr := rp.RootPublic()
			if rerr != nil {
				return fmt.Errorf("relay: apply connection config: no root public key: %w", rerr)
			}
			root.Public = pub
		} else {
			return fmt.Errorf("relay: apply connection config: no root public key: %w", err)
		}
	}
	if err := signed.Verify(root.Public); err != nil {
		return fmt.Errorf("relay: apply connection config: %w", err)
	}
	p.cfgMu.Lock()
	defer p.cfgMu.Unlock()
	if signed.Config.Version <= p.cfg.Version {
		return fmt.Errorf("relay: connection config version %d is not newer than current %d: %w", signed.Config.Version, p.cfg.Version, ErrConnConfigNotNewer)
	}
	p.cfg = signed.Config
	return nil
}

// ConnectionConfig returns the connection config in force.
func (p *PoolImpl) ConnectionConfig() ConnectionConfig {
	p.cfgMu.Lock()
	defer p.cfgMu.Unlock()
	return p.cfg
}

// Candidates implements Pool.Candidates.
func (p *PoolImpl) Candidates(peer core.PeerID) []RelayCandidate {
	roster, err := p.store.Roster()
	if err != nil {
		return nil
	}
	// R126: a non-empty relay allowlist restricts the pool to the
	// listed peers. An empty list keeps the I1 default (any roster
	// member advertising relay=1).
	allow := p.ConnectionConfig().Relays
	allowed := len(allow) > 0
	var out []RelayCandidate
	for _, d := range roster {
		if d.PeerID == p.self || d.PeerID == peer {
			continue
		}
		if d.Caps["relay"] != "1" {
			continue
		}
		if allowed {
			ok := false
			for _, a := range allow {
				if a == d.PeerID {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		c := RelayCandidate{Peer: d.PeerID, Addrs: append([]netip.AddrPort(nil), d.Addrs...)}
		if res, hit := p.lastProbe(d.PeerID); hit {
			c.RTT, c.LastProbe = res.RTT, res.At
		}
		out = append(out, c)
	}
	return out
}

// probeNow returns the probe-cache clock.
func (p *PoolImpl) probeNow() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

// lastProbe returns the cached probe result for peer, when fresh.
func (p *PoolImpl) lastProbe(peer core.PeerID) (probeResult, bool) {
	p.probeMu.Lock()
	defer p.probeMu.Unlock()
	if p.probeCache == nil {
		return probeResult{}, false
	}
	res, ok := p.probeCache[peer]
	if !ok || p.probeNow().Sub(res.At) > probeCacheTTL {
		return probeResult{}, false
	}
	return res, true
}

// ProbeCached returns the cached probe RTT for c when fresh, without
// dialing (P1: ListPaths never triggers a full re-probe).
func (p *PoolImpl) ProbeCached(c RelayCandidate) (time.Duration, bool) {
	res, ok := p.lastProbe(c.Peer)
	if !ok {
		return 0, false
	}
	return res.RTT, true
}

// RelayStatus returns the relay candidates with their last probe
// results attached (P2: the relay-pool card data). Unprobed candidates
// carry RTT 0 and a zero LastProbe — "never probed", never "0ms".
func (p *PoolImpl) RelayStatus(peer core.PeerID) []RelayCandidate {
	return p.Candidates(peer)
}

// Probe implements Pool.Probe: dial the candidate and measure the RTT.
// The probe connection is closed immediately; it carries no streams.
// A successful probe is recorded in the probe cache (P1/P2).
func (p *PoolImpl) Probe(c RelayCandidate) (time.Duration, error) {
	if len(c.Addrs) == 0 {
		return 0, fmt.Errorf("relay: candidate %x has no addresses", c.Peer)
	}
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	start := time.Now()
	conn, err := p.tr.Dial(ctx, c.Peer, c.Addrs)
	if err != nil {
		return 0, fmt.Errorf("relay: probe %x: %w", c.Peer, err)
	}
	defer conn.Close()
	rtt := time.Since(start)
	p.probeMu.Lock()
	if p.probeCache == nil {
		p.probeCache = map[core.PeerID]probeResult{}
	}
	p.probeCache[c.Peer] = probeResult{RTT: rtt, At: p.probeNow()}
	p.probeMu.Unlock()
	return rtt, nil
}

// probeSweepInterval is the background relay-probe cadence (I5-E,
// route B): 20s, under the 30s probeCacheTTL, so a healthy relay's
// cache entry is refreshed before it expires and ListRelays keeps
// showing a real RTT instead of "未探测".
var probeSweepInterval = 20 * time.Second

// StartProbing launches the background relay prober: one sweep at
// once, then every probeSweepInterval, until ctx ends. A sweep
// probes every current relay candidate concurrently (Probe dials
// with a 5s timeout); failures are silent by design — a dead relay
// simply leaves a stale cache entry, and ListRelays shows it
// unprobed until it answers again.
//
// Nothing in production called Probe before this: the cache was
// only ever filled by tests, so the network page's relay pool
// showed "未探测" forever on a daemon that never dialed a relay
// (route B, R159 PARTIAL). ListPaths/ListRelays deliberately never
// trigger a re-probe (P1/P2) — the prober is the only writer, so
// the read path stays cheap and the probe cadence stays in one
// place.
func (p *PoolImpl) StartProbing(ctx context.Context) {
	go p.probeLoop(ctx)
}

func (p *PoolImpl) probeLoop(ctx context.Context) {
	p.probeSweep(ctx)
	ticker := time.NewTicker(probeSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.probeSweep(ctx)
		}
	}
}

// probeSweep probes every relay candidate once, concurrently.
// Candidates(self) is the sweep set: every roster relay advertiser
// except self (peer==self is excluded, and so is self) — no
// roster re-read, no allowlist duplication.
func (p *PoolImpl) probeSweep(ctx context.Context) {
	cands := p.Candidates(p.self)
	var wg sync.WaitGroup
	for _, c := range cands {
		if len(c.Addrs) == 0 {
			continue
		}
		wg.Add(1)
		go func(c RelayCandidate) {
			defer wg.Done()
			_, _ = p.Probe(c)
		}(c)
	}
	// Wait for the sweep, but not past the ctx: each Probe is
	// bounded by its own 5s timeout, yet a cancelled daemon
	// should not wait out a stuck dial to shut down. Probes that
	// outlive the loop finish in the background; their cache write
	// is harmless.
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-ctx.Done():
	case <-done:
	}
}

// DialVia implements Pool.DialVia: dial the relay, open a 0x05 stream,
// establish the relay session (first RelayFrame + ack), and return a Conn
// whose single logical stream carries bytes to the target.
func (p *PoolImpl) DialVia(relayID core.PeerID, target core.PeerID) (Conn, error) {
	return p.dialVia(context.Background(), relayID, target)
}

// DialViaContext is DialVia with a caller context.
func (p *PoolImpl) DialViaContext(ctx context.Context, relayID core.PeerID, target core.PeerID) (Conn, error) {
	return p.dialVia(ctx, relayID, target)
}

func (p *PoolImpl) dialVia(ctx context.Context, relayID core.PeerID, target core.PeerID) (Conn, error) {
	relayDev, ok := findRoster(p.store, relayID)
	if !ok {
		return nil, fmt.Errorf("relay: relay %x is not in the roster", relayID)
	}
	if len(relayDev.Addrs) == 0 {
		return nil, fmt.Errorf("relay: relay %x has no addresses", relayID)
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	start := time.Now()
	conn, err := p.tr.Dial(ctx, relayID, relayDev.Addrs)
	if err != nil {
		err = fmt.Errorf("relay: dial relay %x: %w", relayID, err)
		p.observeRelayed(target, relayID, addrsString(relayDev.Addrs), 0, "failed", err)
		return nil, err
	}
	// Self-stamp (Mj1): the dialer signs its own originator stamp, so
	// every hop can verify who the stream is from without trusting a
	// bare PeerID in the payload. A signing failure degrades to an
	// unstamped stream — the first hop then attributes it to its
	// authenticated immediate peer (which is this dialer) and attests
	// it onward, so the failure mode is safe attribution, never a
	// forged one.
	stamp, _ := p.originatorStamp(target)
	rc, err := establishRelayConn(ctx, conn, relayID, target, false, stamp)
	if err != nil {
		p.observeRelayed(target, relayID, addrsString(relayDev.Addrs), 0, "failed", err)
		return nil, err
	}
	p.observeRelayed(target, relayID, addrsString(relayDev.Addrs), time.Since(start), "ok", nil)
	return rc, nil
}

// originatorStamp signs this node's self-stamp for target (Mj1): the
// stamp proves the stream comes from this device, verifiable by any hop
// under this device's PeerID (= its ed25519 public key).
func (p *PoolImpl) originatorStamp(target core.PeerID) ([]byte, error) {
	self, priv := p.store.Self()
	if len(priv) == 0 {
		return nil, errors.New("relay: no local private key to sign the originator stamp")
	}
	return SignOriginatorStamp(priv, self, target, self, time.Now()), nil
}

// DialViaAddr dials target via the relay at relayAddr, without any roster
// entry for the relay: the relay's identity is learned from its TLS
// certificate (zero-PeerID dial, as in Join). This is the primitive the
// forced --via-relay join path uses — a first-time joiner has no roster,
// so no roster lookup can name the relay — and the primitive automatic
// fallback would use for an out-of-roster relay.
//
// joinAttempt marks the establishment frame as a first-join attempt
// (relayJoinMarker): the first relay hop admits a requester that is not
// (yet) a roster member for a join stream only. It is true on the join
// path, false for general relayed connections — a non-member must never
// be able to open an arbitrary relayed connection through this
// primitive.
//
// The dialer self-stamps the establishment frame (Mj1), so the stream's
// originator is verifiable end to end; DialViaAddrJoin passes no stamp
// (the join marker takes the payload instead, and the first hop attests
// the joiner onward).
func (p *PoolImpl) DialViaAddr(ctx context.Context, relayAddr netip.AddrPort, target core.PeerID) (Conn, error) {
	stamp, _ := p.originatorStamp(target)
	return dialViaAddr(ctx, p.tr, relayAddr, target, false, stamp, core.PeerID{})
}

// DialViaAddrJoin is DialViaAddr for a first join through a relay: the
// establishment frame carries the join marker so the relay admits the
// not-yet-member joiner. Admission itself is still decided by the
// manager on the join code.
func (p *PoolImpl) DialViaAddrJoin(ctx context.Context, relayAddr netip.AddrPort, target core.PeerID) (Conn, error) {
	return dialViaAddr(ctx, p.tr, relayAddr, target, true, nil, core.PeerID{})
}

// dialViaAddr is DialViaAddr over an explicit transport. stamp, when
// non-nil, is the dialer's self-signed originator stamp for the
// establishment frame (Mj1); nil sends the frame unstamped (the join
// path, where the join marker takes the payload). expectRelay, when
// non-zero, is the relay PeerID the dialer expects: the dial passes
// it to the transport, so the relay's TLS certificate must carry it
// (I4, legacy 7 — a bundle names its relay). Zero learns the relay's
// identity from its certificate, as before.
func dialViaAddr(ctx context.Context, tr Transport, relayAddr netip.AddrPort, target core.PeerID, joinAttempt bool, stamp []byte, expectRelay core.PeerID) (Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	conn, err := tr.Dial(ctx, expectRelay, []netip.AddrPort{relayAddr})
	if err != nil {
		return nil, fmt.Errorf("relay: dial relay %s: %w", relayAddr, err)
	}
	relayID, err := conn.PeerID()
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("relay: relay %s has no identity: %w", relayAddr, err)
	}
	return establishRelayConn(ctx, conn, relayID, target, joinAttempt, stamp)
}

// establishRelayConn opens a 0x05 stream on an already-dialed connection
// to a relay, establishes the relay session (first RelayFrame + ack), and
// returns a Conn whose single logical stream carries bytes to the target.
// On any failure it closes the connection it was handed.
//
// joinAttempt marks the establishment frame as a first-join attempt
// (relayJoinMarker, see roster_sync.go): the first relay hop admits a
// requester that is not (yet) a roster member for a join stream only.
// The join path passes true; every other caller passes false.
//
// stamp, when non-nil, is the dialer's self-signed originator stamp for
// the establishment frame (Mj1, see stamp.go): the first hop verifies it
// and every later hop forwards it verbatim, so the terminating node
// learns a verified originator. Nil sends the frame unstamped — the
// first hop then attributes the stream to its authenticated immediate
// peer and attests it onward itself. The join path passes nil (the join
// marker takes the payload instead).
func establishRelayConn(ctx context.Context, conn Conn, relayID core.PeerID, target core.PeerID, joinAttempt bool, stamp []byte) (Conn, error) {
	stream, err := conn.OpenStream(transport.StreamRelay)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("relay: open relay stream: %w", err)
	}
	if err := WriteKind(stream, byte(transport.StreamRelay)); err != nil {
		conn.Close()
		stream.Close()
		return nil, fmt.Errorf("relay: write stream kind: %w", err)
	}
	// Establishment frame: a self-signed originator stamp for a
	// member (the originator is the immediate peer); the join marker
	// for a first-join attempt, consumed by the first relay hop (see
	// Forwarder.Handle); empty otherwise (the first hop attributes
	// the stream to its authenticated peer and attests it onward).
	var payload []byte
	if joinAttempt {
		payload = []byte{relayJoinMarker}
	} else if stamp != nil {
		payload = stamp
	}
	if err := WriteFrame(stream, &nexusv1.RelayFrame{TargetPeerId: append([]byte(nil), target[:]...), Payload: payload}); err != nil {
		conn.Close()
		stream.Close()
		return nil, fmt.Errorf("relay: write establishment frame: %w", err)
	}
	// The relay acks only after the downstream leg is up, so a returned
	// Conn means the path is established end to end (R127 failover can
	// rely on DialVia failing fast). The ack read is bounded by the same
	// dial budget: stream reads do not watch ctx, so without a deadline
	// a silent relay would hold this dial past its timeout.
	setReadDeadline(stream, time.Now().Add(dialTimeout))
	_, err = ReadStatusFrame(stream)
	clearReadDeadline(stream)
	if err != nil {
		conn.Close()
		stream.Close()
		return nil, fmt.Errorf("relay: relay %x refused target %x: %w", relayID, target, err)
	}
	return &relayConn{
		conn:   conn,
		stream: stream,
		relay:  relayID,
		target: target,
	}, nil
}

// DialViaAny tries the candidates for target in roster order and returns
// the first relayed connection that establishes (R127/R128 failover). It
// returns the winning candidate alongside the Conn. If every candidate
// fails, the returned error joins all attempts.
func (p *PoolImpl) DialViaAny(ctx context.Context, target core.PeerID) (Conn, RelayCandidate, error) {
	cands := p.Candidates(target)
	if len(cands) == 0 {
		return nil, RelayCandidate{}, fmt.Errorf("relay: no relay candidates for target %x", target)
	}
	var errs []error
	for _, c := range cands {
		conn, err := p.dialVia(ctx, c.Peer, target)
		if err == nil {
			return conn, c, nil
		}
		errs = append(errs, fmt.Errorf("via %x: %w", c.Peer, err))
	}
	return nil, RelayCandidate{}, fmt.Errorf("relay: all %d candidates failed for target %x: %w", len(cands), target, errors.Join(errs...))
}

func findRoster(store identity.Store, peer core.PeerID) (core.Device, bool) {
	roster, err := store.Roster()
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

// ErrRelaySingleStream: an I1 relayed Conn carries exactly one logical
// stream; multiplexed relayed streams are post-I1 work.
var ErrRelaySingleStream = errors.New("relay: relayed connection carries a single stream in I1")

// ErrRelayNoAccept: relayed connections are client-initiated; there is no
// inbound stream to accept on them in I1.
var ErrRelayNoAccept = errors.New("relay: no inbound streams on a relayed connection")

// relayConn is the Conn a caller gets from DialVia. It wraps one 0x05
// stream to the relay; OpenStream hands out that stream once (as a
// frameStream, see below) and refuses further streams.
type relayConn struct {
	conn   Conn
	stream Stream
	relay  core.PeerID
	target core.PeerID
	// opened guards the single-stream handout against concurrent
	// OpenStream calls: a bare bool would let two callers both pass
	// the check.
	opened atomic.Bool
	rtt    time.Duration
}

func (c *relayConn) OpenStream(kind transport.StreamKind) (Stream, error) {
	if !c.opened.CompareAndSwap(false, true) {
		return nil, ErrRelaySingleStream
	}
	// The kind byte for the ultimate stream is carried inside the frame
	// payload by the caller (M4/M5 write it as their first bytes); the
	// relay only sees RelayFrames.
	_ = kind
	return newFrameStream(c.stream, c.target), nil
}

func (c *relayConn) AcceptStream(ctx context.Context) (Stream, error) {
	return nil, ErrRelayNoAccept
}

func (c *relayConn) PeerID() (core.PeerID, error) { return c.target, nil }

// SendDatagram is not available on a relayed connection: a relayConn
// carries exactly one 0x05 stream, and datagrams have no frame type
// on the relay protocol in I4 (that would be a relay-protocol
// extension, M6 territory). Callers that need datagrams must use a
// direct connection; returning an explicit error here is better
// than silently dropping the datagram. Direct conns (connAdapter)
// forward to transport.Conn.
func (c *relayConn) SendDatagram([]byte) error {
	return errors.New("relay: datagrams are not available over a relayed connection in I4; use a direct connection")
}

// ReceiveDatagram mirrors SendDatagram: unavailable over relay.
func (c *relayConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return nil, errors.New("relay: datagrams are not available over a relayed connection in I4; use a direct connection")
}

func (c *relayConn) Paths() []core.Path {
	return []core.Path{{
		ID:    "relay:" + hex.EncodeToString(c.relay[:4]),
		Via:   core.PathRelay,
		Relay: c.relay,
		RTT:   c.rtt,
	}}
}

func (c *relayConn) Close() error {
	_ = c.stream.Close()
	return c.conn.Close()
}

// frameStream adapts a raw relay stream to a byte stream: each Write is
// one RelayFrame carrying target + payload; each Read returns the payload
// of the next RelayFrame (with leftovers buffered across Reads). The same
// adapter is used by the target-side endpoint delivery in forward.go.
type frameStream struct {
	s        Stream
	target   core.PeerID
	leftover []byte
}

func newFrameStream(s Stream, target core.PeerID) *frameStream {
	return &frameStream{s: s, target: target}
}

func (f *frameStream) Read(p []byte) (int, error) {
	// Skip empty-payload frames: they carry no bytes, and returning
	// (0, nil) for one would make the caller spin on empty reads.
	// Loop until a non-empty payload is buffered or the stream errors.
	for len(f.leftover) == 0 {
		var fr nexusv1.RelayFrame
		if err := ReadFrame(f.s, &fr); err != nil {
			return 0, err
		}
		f.leftover = fr.GetPayload()
	}
	n := copy(p, f.leftover)
	f.leftover = f.leftover[n:]
	return n, nil
}

func (f *frameStream) Write(p []byte) (int, error) {
	fr := &nexusv1.RelayFrame{
		TargetPeerId: append([]byte(nil), f.target[:]...),
		Payload:      append([]byte(nil), p...),
	}
	b, err := proto.Marshal(fr)
	if err != nil {
		return 0, err
	}
	if err := WriteRawFrame(f.s, b); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (f *frameStream) Close() error { return f.s.Close() }

// SetReadDeadline forwards a read deadline to the underlying stream when
// it supports one (real QUIC streams do; a frameStream over a bare
// io.ReadWriteCloser does not). It lets callers bound reads on a relayed
// connection exactly as on a direct one; without support it is a no-op.
func (f *frameStream) SetReadDeadline(t time.Time) error {
	if ds, ok := f.s.(readDeadliner); ok {
		return ds.SetReadDeadline(t)
	}
	return nil
}

// SetWriteDeadline forwards a write deadline to the underlying stream
// when it supports one (N5: the join handler bounds its response
// write, and on the relayed path that write travels through this
// adapter). Without support it is a no-op, like the read side.
func (f *frameStream) SetWriteDeadline(t time.Time) error {
	if ds, ok := f.s.(writeDeadliner); ok {
		return ds.SetWriteDeadline(t)
	}
	return nil
}

// Ensure PoolImpl satisfies Pool.
var _ Pool = (*PoolImpl)(nil)

// DialTransit dials target through a chain of relays (R132, Peer
// Transit): relays[0] is dialed first, each further relay is reached
// through a transit hop on the connection so far, and the final hop
// targets target. With one relay this is exactly DialVia; with zero
// relays it is an error (use a direct dial instead).
//
// The chain is capped by the connection config's MaxHops (R126);
// TransitAllowed=false refuses outright. A hop that fails aborts the
// whole dial — there is no partial chain to hand back — and the error
// names the hop that failed.
func (p *PoolImpl) DialTransit(ctx context.Context, relays []core.PeerID, target core.PeerID) (Conn, error) {
	cfg := p.ConnectionConfig()
	if !cfg.TransitAllowed {
		return nil, errors.New("relay: transit is disabled by the connection config")
	}
	if len(relays) == 0 {
		return nil, errors.New("relay: transit needs at least one relay")
	}
	if len(relays) > cfg.MaxHopsEffective() {
		return nil, fmt.Errorf("relay: transit chain of %d relays exceeds max hops %d", len(relays), cfg.MaxHopsEffective())
	}
	// First hop: dial relays[0], targeting relays[1] (or the target
	// when there is only one relay).
	next := target
	if len(relays) > 1 {
		next = relays[1]
	}
	conn, err := p.DialVia(relays[0], next)
	if err != nil {
		return nil, fmt.Errorf("relay: transit hop 1 via %x: %w", relays[0], err)
	}
	// Further hops: each is a transit hop on the connection so far.
	for i := 1; i < len(relays); i++ {
		hopTarget := target
		if i+1 < len(relays) {
			hopTarget = relays[i+1]
		}
		conn, err = transitHop(ctx, conn, hopTarget)
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("relay: transit hop %d via %x: %w", i+1, relays[i], err)
		}
	}
	return conn, nil
}

// transitHop turns an established relayed connection (whose far end is
// a relay) into one reaching target: it opens a 0x05 stream on the
// connection, writes the transit kind byte plus an establishment frame
// for target, and waits for the far relay's ack. The far relay's
// control endpoint (kind 0x05) forwards the stream on to target, so
// the returned Conn behaves exactly like a DialVia Conn — one logical
// stream, framed — with one more relay in the chain.
func transitHop(ctx context.Context, conn Conn, target core.PeerID) (Conn, error) {
	stream, err := conn.OpenStream(transport.StreamRelay)
	if err != nil {
		return nil, fmt.Errorf("relay: transit open stream: %w", err)
	}
	if err := WriteKind(stream, byte(transport.StreamRelay)); err != nil {
		stream.Close()
		return nil, fmt.Errorf("relay: transit write kind: %w", err)
	}
	fr := &nexusv1.RelayFrame{TargetPeerId: append([]byte(nil), target[:]...)}
	if err := WriteFrame(stream, fr); err != nil {
		stream.Close()
		return nil, fmt.Errorf("relay: transit write establishment frame: %w", err)
	}
	setReadDeadline(stream, time.Now().Add(dialTimeout))
	_, err = ReadStatusFrame(stream)
	clearReadDeadline(stream)
	if err != nil {
		stream.Close()
		return nil, fmt.Errorf("relay: transit target %x refused: %w", target, err)
	}
	// The stream just established is the new relayed connection's
	// single stream; wrap it so OpenStream hands out framed streams
	// to target. conn is the underlying (previous-hop) connection.
	rc, ok := conn.(*relayConn)
	if !ok {
		stream.Close()
		return nil, errors.New("relay: transit needs a relayed connection")
	}
	return &relayConn{conn: rc.conn, stream: stream, relay: rc.relay, target: target}, nil
}
