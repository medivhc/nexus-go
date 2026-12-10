// Real tier: the production QUIC/relay stack (internal/transport +
// internal/relay) running on the virtual network (vnet.go).
//
// What runs for real, per node: transport.New (real quic-go over the
// virtual PacketConn, real TLS with ed25519 PeerID binding, real
// app-level Handshake with capability exchange) + relay.Server (the
// daemon's real dispatcher: kind-byte routing, revocation defence in
// depth, Forwarder for 0x05 relay streams) + relay.Pool (real
// DialVia with signed originator stamps, real roster admission).
// The client side dials, opens real terminal streams, and echoes
// real bytes. Nothing in internal/transport or internal/relay is
// stubbed, forked, or test-doubled here.
//
// Fixtures (not protocol logic): simCredentials (fresh ed25519 key +
// self-signed cert per node per run — the same shape as the
// transport tests), simStore (an in-memory identity.Store over a
// shared roster, using the production relay.SignRosterEntry /
// VerifyRosterEntry), and the echo handler (io.Copy, as in the
// relay tests). The roster is shared state: the sim models a
// converged roster, so a Revoke is visible to every node at once —
// roster SYNC itself is not what these scenarios test; the fault
// (what a roster change does to live dials and relayed streams) is.
//
// Transcript discipline: a scenario writes every line into the
// world's transcript, in phase order, from the main goroutine
// (between pumps) or from pump event functions — never from an
// application goroutine. The transcript contains ONLY what is
// reproducible: the header, application outcome lines, unstamped
// fault lines, and the done line. It contains NO per-edge packet
// counts and NO virtual-clock stamps, because neither is
// reproducible with a real concurrent stack (proven by frame-level
// tracing during development — see vnet.go): quic-go's delayed ACK
// may piggyback on the next data packet or go standalone, a PTO
// retransmit may or may not fire (the 25ms delayed ACK races a
// ~30ms PTO), frames may pack differently, and a retransmit adds a
// round that moves the phase-boundary clock. Per-edge counts stay
// available as RealResult.Stats for test invariants (dropped > 0,
// delivered < sent) and debugging, but they never enter the
// transcript. No line is ever stamped from a goroutine-observed
// clock, which is what makes the transcript byte-deterministic.
// See vnet.go for the full trade-off.
//
// Approximations (see also vnet.go; the report carries the full list):
//
//   - quic-go's timers are wall clock. A virtual clock jump does not
//     age a connection (RealClockJump proves the stack keeps working
//     across one); the jump is a sim-layer event.
//   - The sim's QUIC config disables keepalive and stretches the idle
//     timeout to 5m (sim-only Options on the same production
//     transport code — no production semantics changed): a keepalive
//     PING is wall-timer traffic the transcript must not depend on.
//   - Originator stamps are signed with wall-clock time (their
//     ±120s freshness window is wall clock, as in production).
//   - Certificates use wall-clock validity (NotBefore/NotAfter); only
//     their lengths enter the wire, and those are fixed.
//   - Transcript lines carry no per-packet timestamps (vnet.go) and
//     no byte totals (quic-go picks a random Initial DCID length,
//     8..20 bytes, so packet sizes vary run to run). Counts and
//     outcomes only.
package sim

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
	"io"
	"math/big"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/transport"
	"github.com/quic-go/quic-go"
)

// simQUICConfig is the sim-only QUIC config: datagrams on (as in
// production), keepalive off and idle timeout stretched (wall-timer
// traffic the transcript must not depend on). The transport code
// path is the production one; only Options differ, as in tests.
func simQUICConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams: true,
		MaxIdleTimeout:  5 * time.Minute,
		KeepAlivePeriod: 0,
	}
}

// --- credentials ---

// simCredentials is a fresh ed25519 identity + self-signed cert,
// the same shape as the transport tests' testCredentials. Keys are
// random per run (crypto/rand); only fixed-length values ever enter
// the wire, so the randomness cannot change the transcript.
type simCredentials struct {
	cert tls.Certificate
	peer core.PeerID
	priv ed25519.PrivateKey
}

func newSimCredentials() (*simCredentials, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	var id core.PeerID
	copy(id[:], pub)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "nexus-sim"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{hex.EncodeToString(pub)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &simCredentials{
		cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf},
		peer: id,
		priv: priv,
	}, nil
}

func (c *simCredentials) Certificate() (tls.Certificate, error) { return c.cert, nil }

func (c *simCredentials) PeerIDFromCertificate(cert *x509.Certificate) (core.PeerID, error) {
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return core.PeerID{}, errors.New("sim creds: certificate key is not ed25519")
	}
	var id core.PeerID
	copy(id[:], pub)
	return id, nil
}

// --- roster ---

// rosterState is the shared roster for one world: the members, the
// revocation set, and the root key (held in memory only, generated
// fresh per world, never persisted). One simStore per node reads
// this state; a Revoke is therefore visible to every node at once
// (converged-roster model, see the package note).
type rosterState struct {
	mu      sync.Mutex
	root    identity.RootKey
	members map[core.PeerID]core.Device
	revoked map[core.PeerID]bool
	version uint64
}

func newRosterState() (*rosterState, error) {
	id, priv, err := identity.GenerateKey()
	if err != nil {
		return nil, err
	}
	_ = id
	return &rosterState{
		root:    identity.RootKey{Public: ed25519.PublicKey(id[:]), Private: priv},
		members: map[core.PeerID]core.Device{},
		revoked: map[core.PeerID]bool{},
	}, nil
}

func (s *rosterState) add(d core.Device, sig []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !relay.VerifyRosterEntry(s.root.Public, d, sig) {
		return errors.New("sim roster: bad root signature on roster entry")
	}
	s.members[d.PeerID] = d
	s.version++
	return nil
}

func (s *rosterState) revoke(peer core.PeerID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.members, peer)
	s.revoked[peer] = true
	s.version++
}

func (s *rosterState) isRevoked(peer core.PeerID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revoked[peer]
}

func (s *rosterState) roster() []core.Device {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]core.Device, 0, len(s.members))
	for _, d := range s.members {
		out = append(out, d)
	}
	// Deterministic order: Roster() feeds Pool.Candidates and the
	// Forwarder's membership checks, and map order would leak into
	// them. PeerID bytes are the stable key.
	sort.Slice(out, func(i, j int) bool {
		return hex.EncodeToString(out[i].PeerID[:]) < hex.EncodeToString(out[j].PeerID[:])
	})
	return out
}

// simStore is a per-node identity.Store over the shared rosterState.
// It also implements relay.RevocationChecker (IsRevoked) and
// relay.RosterVersioner (RosterVersion), so the transport's Revoked
// callback and the server's defence-in-depth check both read the
// same revocation set.
type simStore struct {
	self  core.PeerID
	priv  ed25519.PrivateKey
	state *rosterState
}

func (s *simStore) Self() (core.PeerID, ed25519.PrivateKey) { return s.self, s.priv }

func (s *simStore) Root() (identity.RootKey, error) { return s.state.root, nil }

func (s *simStore) Roster() ([]core.Device, error) { return s.state.roster(), nil }

func (s *simStore) AddDevice(d core.Device, sig []byte) error { return s.state.add(d, sig) }

func (s *simStore) Revoke(peer core.PeerID) error {
	s.state.revoke(peer)
	return nil
}

func (s *simStore) IsRevoked(peer core.PeerID) bool { return s.state.isRevoked(peer) }

func (s *simStore) RosterVersion() (uint64, error) {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	return s.state.version, nil
}

// --- nodes ---

// echoHandler terminates a terminal stream by echoing its payload
// back (io.Copy, as in the relay tests' echoEndpoint). It serves
// both direct 0x02 streams and relayed 0x02 streams: the kind byte
// is already consumed by the dispatcher in both cases.
func echoHandler(_ context.Context, _ core.PeerID, stream relay.Stream) {
	_, _ = io.Copy(stream, stream)
}

// RealNode is one simulated node running the production stack.
type RealNode struct {
	ID     string
	PeerID core.PeerID
	Addr   netip.AddrPort
	creds  *simCredentials
	store  *simStore
	tr     transport.Transport
	srv    *relay.Server
	pool   *relay.PoolImpl
	vc     *virtualConn
	ctx    context.Context
	cancel context.CancelFunc
}

func newRealNode(vnet *VirtualNet, state *rosterState, id string) (*RealNode, error) {
	creds, err := newSimCredentials()
	if err != nil {
		return nil, err
	}
	vc := vnet.AddVirtualNode(id)
	addr, err := netip.ParseAddrPort(vc.LocalAddr().String())
	if err != nil {
		return nil, fmt.Errorf("sim: virtual addr %q: %w", vc.LocalAddr(), err)
	}
	store := &simStore{self: creds.peer, priv: creds.priv, state: state}
	tr, err := transport.New(transport.Options{
		Credentials: creds,
		PacketConn:  vc,
		Version:     "0.1.0",
		DeviceName:  id,
		QUICConfig:  simQUICConfig(),
		Revoked:     store.IsRevoked,
	})
	if err != nil {
		return nil, err
	}
	adapted := relay.AdaptTransport(tr)
	srv := &relay.Server{
		Transport:        adapted,
		Store:            store,
		Self:             creds.peer,
		OnTerminalStream: echoHandler,
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &RealNode{
		ID: id, PeerID: creds.peer, Addr: addr,
		creds: creds, store: store, tr: tr, srv: srv,
		pool: relay.NewPool(adapted, store, creds.peer),
		vc:   vc, ctx: ctx, cancel: cancel,
	}, nil
}

// Start listens and serves (the relay.Server Accept loop runs in
// the background; it is not application work — it never completes).
func (n *RealNode) Start() error {
	if err := n.tr.Listen(n.Addr); err != nil {
		return err
	}
	go func() { _ = n.srv.Serve(n.ctx) }()
	return nil
}

// Close stops the server and the transport, then the virtual UDP
// endpoint (releasing the quic-go listen loop).
func (n *RealNode) Close() {
	n.cancel()
	_ = n.tr.Close()
	_ = n.vc.Close()
}

// --- world ---

// RealWorld is a whole simulated network: the virtual net, the
// shared roster, and one RealNode per id.
type RealWorld struct {
	VNet   *VirtualNet
	Nodes  map[string]*RealNode
	order  []string
	roster *rosterState
	seed   int64
}

// NewRealWorld builds nodes ids (in order — the order fixes virtual
// addresses and transcript order), admits them all to the shared
// roster with valid root signatures, meshes every pair with the
// given latency/loss, and starts every node. Nodes are named by id
// ("a", "b", "r", ...).
func NewRealWorld(seed int64, ids []string, latency time.Duration, loss float64) (*RealWorld, error) {
	vnet := NewVirtualNet(seed)
	state, err := newRosterState()
	if err != nil {
		return nil, err
	}
	w := &RealWorld{VNet: vnet, Nodes: map[string]*RealNode{}, order: append([]string(nil), ids...), roster: state, seed: seed}
	devs := make([]core.Device, 0, len(ids))
	for _, id := range ids {
		nd, err := newRealNode(vnet, state, id)
		if err != nil {
			return nil, err
		}
		w.Nodes[id] = nd
		devs = append(devs, core.Device{
			PeerID:   nd.PeerID,
			Name:     core.NodeID(id),
			Addrs:    []netip.AddrPort{nd.Addr},
			Caps:     map[string]string{"relay": "1"},
			Version:  "0.1.0",
			LastSeen: time.Now(),
			Online:   true,
		})
	}
	for _, d := range devs {
		sig, err := relay.SignRosterEntry(state.root, d)
		if err != nil {
			return nil, err
		}
		if err := state.add(d, sig); err != nil {
			return nil, err
		}
	}
	for _, a := range ids {
		for _, b := range ids {
			if a != b {
				vnet.SetLink(a, b, Link{Latency: latency, Loss: loss})
			}
		}
	}
	for _, id := range ids {
		if err := w.Nodes[id].Start(); err != nil {
			return nil, err
		}
	}
	return w, nil
}

// Close tears every node down.
func (w *RealWorld) Close() {
	for _, id := range w.order {
		w.Nodes[id].Close()
	}
}

// Revoke removes peer from the shared roster (fault injection:
// roster change / revocation, visible to every node at once).
func (w *RealWorld) Revoke(id string) {
	w.roster.revoke(w.Nodes[id].PeerID)
}

// Pump drains the event queue with the given settle window (see
// VirtualNet.Pump). settle100ms is the lossless settle (covers the
// 25ms delayed ACK); settle500ms is the loss settle (covers a
// first PTO at 200ms).
func (w *RealWorld) Pump(settle time.Duration) bool {
	return w.VNet.Pump(settle, 60*time.Second)
}

// GoOp starts one finite application operation in the background
// and registers it as pump application work. fn must not call Pump
// itself.
func (w *RealWorld) GoOp(fn func()) {
	w.VNet.BeginAppWork()
	go func() {
		defer w.VNet.EndAppWork()
		fn()
	}()
}

// AppendLine appends one unstamped transcript line. Scenarios call
// this only from the main goroutine (between pumps), so lines land
// in scenario order.
func (w *RealWorld) AppendLine(format string, args ...any) {
	w.VNet.AppendLine(fmt.Sprintf(format, args...))
}

// faultPartition cuts both directions between a and b and logs the
// fault as an unstamped line (see the package note: no clock
// stamps in the real tier).
func (w *RealWorld) faultPartition(a, b string) {
	w.VNet.setDown(a, b, true)
	w.AppendLine("partition %s<->%s", a, b)
}

// faultHeal restores both directions between a and b and logs the
// fault as an unstamped line.
func (w *RealWorld) faultHeal(a, b string) {
	w.VNet.setDown(a, b, false)
	w.AppendLine("heal %s<->%s", a, b)
}

// faultDownNode drops every edge touching id and logs the fault as
// an unstamped line.
func (w *RealWorld) faultDownNode(id string) {
	w.VNet.downNode(id)
	w.AppendLine("node-down %s", id)
}

// Header appends the scenario header line (no timestamp: the
// header is scenario input, not an event).
func (w *RealWorld) Header(name string, latency time.Duration, loss float64) {
	w.AppendLine("scenario real-%s seed=%d nodes=%v latency=%s loss=%.2f stack=real-quic", name, w.seed, w.order, latency, loss)
}

// --- application operations ---

// opResult is one finite operation's outcome. reason classifies a
// failure for the transcript ("revoked", "handshake", "timeout",
// "refused", "error"); the raw error stays out of the transcript
// (its text can carry wall-clock details) and is returned to the
// caller for test diagnostics instead.
type opResult struct {
	dialOK bool // the (QUIC or relayed) connection was established
	ok     bool // the full echo exchange completed
	reason string
	err    error
}

func classifyErr(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "revoked"):
		return "revoked"
	case strings.Contains(s, "handshake"):
		return "handshake"
	case strings.Contains(s, "context deadline exceeded"),
		strings.Contains(s, "timeout"),
		strings.Contains(s, "i/o timeout"):
		return "timeout"
	case strings.Contains(s, "refused"), strings.Contains(s, "refuse"):
		return "refused"
	default:
		return "error"
	}
}

// dialEcho dials to over the real transport, opens a terminal
// stream, writes kind + payload, and reads the echo back.
func (w *RealWorld) dialEcho(from, to *RealNode, payload string, timeout time.Duration) opResult {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := from.tr.Dial(ctx, to.PeerID, []netip.AddrPort{to.Addr})
	if err != nil {
		return opResult{reason: classifyErr(err), err: err}
	}
	defer conn.Close()
	st, err := conn.OpenStream(transport.StreamTerminal)
	if err != nil {
		return opResult{dialOK: true, reason: classifyErr(err), err: err}
	}
	defer st.Close()
	_ = st.SetWriteDeadline(time.Now().Add(timeout))
	_ = st.SetReadDeadline(time.Now().Add(timeout))
	// One Write: kind + payload as a single frame batch. Two
	// back-to-back Writes may or may not be packed into one packet,
	// depending on run-loop scheduling — the count would vary.
	frame := append([]byte{byte(transport.StreamTerminal)}, []byte(payload)...)
	if _, err := st.Write(frame); err != nil {
		return opResult{dialOK: true, reason: classifyErr(err), err: err}
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(st, buf); err != nil {
		return opResult{dialOK: true, reason: classifyErr(err), err: err}
	}
	if string(buf) != payload {
		return opResult{dialOK: true, reason: "mismatch", err: fmt.Errorf("echo = %q, want %q", buf, payload)}
	}
	return opResult{dialOK: true, ok: true}
}

// relayEcho dials to via relayNode over the real relay stack
// (Pool.DialVia: roster lookup, QUIC dial to the relay, signed
// originator stamp, establishment frame, Forwarder admission and
// forwarding), opens the single relayed stream, writes kind +
// payload as one frame, and reads the echo back.
func (w *RealWorld) relayEcho(from, relayNode, to *RealNode, payload string, timeout time.Duration) opResult {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	rc, err := from.pool.DialViaContext(ctx, relayNode.PeerID, to.PeerID)
	if err != nil {
		return opResult{reason: classifyErr(err), err: err}
	}
	defer rc.Close()
	st, err := rc.OpenStream(transport.StreamTerminal)
	if err != nil {
		return opResult{dialOK: true, reason: classifyErr(err), err: err}
	}
	defer st.Close()
	// One Write: the kind byte is the first byte of the deframed
	// byte stream (the relay only sees RelayFrames). relay.Stream
	// has no deadlines, so the read runs in a goroutine under a
	// wall timeout (a silent relay must fail the op, not hang the
	// pump); closing the stream on return unblocks the read.
	frame := append([]byte{byte(transport.StreamTerminal)}, []byte(payload)...)
	if _, err := st.Write(frame); err != nil {
		return opResult{dialOK: true, reason: classifyErr(err), err: err}
	}
	buf := make([]byte, len(payload))
	type readRes struct {
		err error
	}
	done := make(chan readRes, 1)
	go func() {
		_, err := io.ReadFull(st, buf)
		done <- readRes{err}
	}()
	select {
	case res := <-done:
		if res.err != nil {
			return opResult{dialOK: true, reason: classifyErr(res.err), err: res.err}
		}
	case <-time.After(timeout):
		return opResult{dialOK: true, reason: "timeout", err: errors.New("sim: relay echo read timed out")}
	}
	if string(buf) != payload {
		return opResult{dialOK: true, reason: "mismatch", err: fmt.Errorf("echo = %q, want %q", buf, payload)}
	}
	return opResult{dialOK: true, ok: true}
}

// dialOnly dials to and closes again (no stream): the roster test's
// fail-fast probe.
func (w *RealWorld) dialOnly(from, to *RealNode, timeout time.Duration) opResult {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := from.tr.Dial(ctx, to.PeerID, []netip.AddrPort{to.Addr})
	if err != nil {
		return opResult{reason: classifyErr(err), err: err}
	}
	_ = conn.Close()
	return opResult{dialOK: true, ok: true}
}

// --- results ---

// RealResult is one real-tier scenario run: the transcript (a copy
// of the world's, in phase order) plus the outcome counters the
// tests assert on, plus the per-edge packet counters. Stats is NOT
// part of the transcript and is NOT byte-compared: per-edge counts
// vary run to run with a real concurrent stack (ACK packing, PTO
// retransmits — see the package note). Tests assert invariants on
// Stats (e.g. loss happened, recovery worked), never exact values.
type RealResult struct {
	Transcript []string
	Handshakes int
	EchoesOK   int
	EchoesFail int
	Stats      []EdgeStat
}

func (r *RealResult) Bytes() []byte {
	return []byte(strings.Join(r.Transcript, "\n") + "\n")
}

// runOp runs one op as pump application work and returns a channel
// for its result. It must be called before Pump (the op runs
// concurrently with the pump); the caller reads the channel after
// Pump returns (Pump waits for application work, so the result is
// ready by then).
func (w *RealWorld) runOp(fn func() opResult) <-chan opResult {
	ch := make(chan opResult, 1)
	w.GoOp(func() { ch <- fn() })
	return ch
}

// tally folds op results into the result counters and appends one
// outcome line per op ("echo a->b ok" / "echo a->b fail (reason)")
// to the world transcript. Lines are appended in the scenario's
// fixed call order (pairs), not in completion order — completion
// order is wall-clock dependent and must never reach the transcript.
func (w *RealWorld) tally(r *RealResult, label string, results []opResult, pairs [][2]string) {
	for i, res := range results {
		if res.dialOK {
			r.Handshakes++
		}
		if res.ok {
			r.EchoesOK++
			w.AppendLine("%s %s->%s ok", label, pairs[i][0], pairs[i][1])
		} else {
			r.EchoesFail++
			w.AppendLine("%s %s->%s fail (%s)", label, pairs[i][0], pairs[i][1], res.reason)
		}
	}
}

// tallyOpen records a connection-open outcome: it counts only the
// handshake (an open is not an echo) and appends one line.
func (w *RealWorld) tallyOpen(r *RealResult, label string, res opResult, pair [2]string) {
	if res.dialOK {
		r.Handshakes++
	}
	if res.ok {
		w.AppendLine("%s %s->%s ok", label, pair[0], pair[1])
	} else {
		r.EchoesFail++
		w.AppendLine("%s %s->%s fail (%s)", label, pair[0], pair[1], res.reason)
	}
}

// finish copies the world's transcript into the result, snapshots
// the per-edge counters (for invariant assertions, not for the
// transcript), and appends the done line.
func (w *RealWorld) finish(r *RealResult, name string) *RealResult {
	w.AppendLine("done %s handshakes=%d echoes-ok=%d echoes-fail=%d", name, r.Handshakes, r.EchoesOK, r.EchoesFail)
	r.Transcript = append([]string(nil), w.VNet.Transcript...)
	r.Stats = w.VNet.EdgeStatsSnapshot()
	return r
}
