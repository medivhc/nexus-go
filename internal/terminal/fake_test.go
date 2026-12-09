package terminal

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// ---- in-memory stream/conn ----

// memStream is a Stream over a net.Conn (net.Pipe in tests). Deadlines
// delegate; net.Pipe supports them.
type memStream struct{ net.Conn }

func (s *memStream) SetReadDeadline(t time.Time) error  { return s.Conn.SetReadDeadline(t) }
func (s *memStream) SetWriteDeadline(t time.Time) error { return s.Conn.SetWriteDeadline(t) }

type memConn struct {
	open  func(kind byte) (Stream, error)
	close func() error
}

func (c *memConn) OpenStream(kind byte) (Stream, error) { return c.open(kind) }
func (c *memConn) Close() error {
	if c.close != nil {
		return c.close()
	}
	return nil
}

// ---- fake roster ----

type fakeRoster struct {
	mu      sync.Mutex
	byName  map[core.NodeID]core.Device
	byPeer  map[core.PeerID]core.Device
	revoked map[core.PeerID]bool
}

func newFakeRoster(devs ...core.Device) *fakeRoster {
	r := &fakeRoster{
		byName:  map[core.NodeID]core.Device{},
		byPeer:  map[core.PeerID]core.Device{},
		revoked: map[core.PeerID]bool{},
	}
	for _, d := range devs {
		r.byName[d.Name] = d
		r.byPeer[d.PeerID] = d
	}
	return r
}

func (r *fakeRoster) LookupName(name core.NodeID) (core.Device, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.byName[name]
	return d, ok
}

func (r *fakeRoster) LookupPeer(peer core.PeerID) (core.Device, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.byPeer[peer]
	return d, ok
}

func (r *fakeRoster) IsRevoked(peer core.PeerID) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.revoked[peer]
}

func (r *fakeRoster) revoke(peer core.PeerID) {
	r.mu.Lock()
	r.revoked[peer] = true
	r.mu.Unlock()
}

// ---- fake executor: scripted session handles ----

type fakeHandle struct {
	outCh   chan chunk
	done    chan struct{}
	mu      sync.Mutex
	input   bytes.Buffer
	resize  []struct{ cols, rows int }
	killed  bool
	hungup  bool
	waitErr error
	once    sync.Once
}

func newFakeHandle() *fakeHandle {
	return &fakeHandle{outCh: make(chan chunk, 16), done: make(chan struct{})}
}

// emit queues one output chunk for the session pump to read.
func (h *fakeHandle) emit(stream string, data string) {
	h.outCh <- chunk{Stream: stream, Data: []byte(data)}
}

// exit closes the output channel, simulating process exit.
func (h *fakeHandle) exit() {
	h.once.Do(func() { close(h.outCh); close(h.done) })
}

func (h *fakeHandle) Out() <-chan chunk { return h.outCh }

func (h *fakeHandle) WriteInput(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.input.Write(p)
}

func (h *fakeHandle) Resize(cols, rows int) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.resize = append(h.resize, struct{ cols, rows int }{cols, rows})
	return nil
}

func (h *fakeHandle) Kill() error {
	h.mu.Lock()
	h.killed = true
	h.mu.Unlock()
	h.exit()
	return nil
}

// Hangup records the hangup without exiting: a fake has no real
// process to SIGHUP, so the test decides when the process "exits" by
// calling exit() itself.
func (h *fakeHandle) Hangup() error {
	h.mu.Lock()
	h.hungup = true
	h.mu.Unlock()
	return nil
}

func (h *fakeHandle) Wait() error {
	<-h.done
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.waitErr
}

func (h *fakeHandle) Done() <-chan struct{} { return h.done }

func (h *fakeHandle) inputString() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.input.String()
}

type fakeExecutor struct {
	mu       sync.Mutex
	handles  []*fakeHandle
	execFunc func(ctx context.Context, argv []string, env map[string]string, timeout time.Duration) (ExecResult, error)
	// streamFunc, when set, is RunExecStream: it must deliver output
	// through onChunk as it goes and honour ctx cancellation (the
	// real executor kills the process group when ctx ends). Tests
	// use it for execs that emit slowly, so a mid-exec blackhole
	// lands between ticks.
	streamFunc func(ctx context.Context, argv []string, env map[string]string, timeout time.Duration, onChunk func(stream string, data []byte)) (ExecResult, error)
	startErr   error
}

func (e *fakeExecutor) StartSession(ctx context.Context, command string, cols, rows int) (SessionHandle, error) {
	if e.startErr != nil {
		return nil, e.startErr
	}
	h := newFakeHandle()
	e.mu.Lock()
	e.handles = append(e.handles, h)
	e.mu.Unlock()
	return h, nil
}

func (e *fakeExecutor) RunExec(ctx context.Context, argv []string, env map[string]string, timeout time.Duration) (ExecResult, error) {
	if e.execFunc != nil {
		return e.execFunc(ctx, argv, env, timeout)
	}
	return ExecResult{Stdout: []byte("fake-exec"), ExitCode: 0}, nil
}

// RunExecStream is RunExec with the live callback: the fake has no
// live output, so it delivers the result lanes through onChunk at
// once — the same contract the real executor keeps (every output
// byte goes through onChunk exactly once; the returned lanes are the
// bounded totals).
func (e *fakeExecutor) RunExecStream(ctx context.Context, argv []string, env map[string]string, timeout time.Duration, onChunk func(stream string, data []byte)) (ExecResult, error) {
	if e.streamFunc != nil {
		return e.streamFunc(ctx, argv, env, timeout, onChunk)
	}
	res, err := e.RunExec(ctx, argv, env, timeout)
	if err != nil || onChunk == nil {
		return res, err
	}
	if len(res.Stdout) > 0 {
		onChunk("stdout", res.Stdout)
	}
	if len(res.Stderr) > 0 {
		onChunk("stderr", res.Stderr)
	}
	return res, nil
}

func (e *fakeExecutor) lastHandle() *fakeHandle {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.handles) == 0 {
		return nil
	}
	return e.handles[len(e.handles)-1]
}

// ---- silent-loss (blackhole) test double ----

// errBlackholeTimeout is what a blackholed Read returns when the
// reader's deadline fires. The client code does not distinguish read
// error kinds — any error means the stream died — so the exact value
// does not matter, only that it is an error.
var errBlackholeTimeout = fmt.Errorf("blackhole: read deadline exceeded")

// blackholeConn wraps one end of a pipe pair and, once armed, drops
// every inbound byte: Read blocks until the read deadline set by the
// reader (the client's rolling liveness deadline) and then fails.
// Writes pass through — the far side's writes land in the pipe and
// block (net.Pipe is unbuffered), exactly like a QUIC stream whose
// peer stopped reading, except the bytes are never delivered. This
// models INPUT-DROP: the writer sees no error, the reader sees
// nothing. Unlike linkHub.Cut, a blackholed pair can be re-dialed
// around — new pairs are unaffected — and the blackhole can be lifted.
type blackholeConn struct {
	net.Conn
	mu        sync.Mutex
	blackhole bool
	deadline  time.Time
	closed    chan struct{}
}

func newBlackholeConn(c net.Conn) *blackholeConn {
	return &blackholeConn{Conn: c, closed: make(chan struct{})}
}

func (b *blackholeConn) SetReadDeadline(t time.Time) error {
	b.mu.Lock()
	b.deadline = t
	b.mu.Unlock()
	return b.Conn.SetReadDeadline(t)
}

func (b *blackholeConn) setBlackhole(v bool) {
	b.mu.Lock()
	b.blackhole = v
	b.mu.Unlock()
}

func (b *blackholeConn) Read(p []byte) (int, error) {
	b.mu.Lock()
	bh := b.blackhole
	dl := b.deadline
	b.mu.Unlock()
	if !bh {
		return b.Conn.Read(p)
	}
	// Silent loss: never deliver a byte. Wake on the read deadline
	// (the reader's liveness timeout) or on Close.
	if dl.IsZero() {
		<-b.closed
		return 0, fmt.Errorf("blackhole: stream closed")
	}
	d := time.Until(dl)
	if d <= 0 {
		return 0, errBlackholeTimeout
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return 0, errBlackholeTimeout
	case <-b.closed:
		return 0, fmt.Errorf("blackhole: stream closed")
	}
}

func (b *blackholeConn) Close() error {
	b.mu.Lock()
	select {
	case <-b.closed:
	default:
		close(b.closed)
	}
	b.mu.Unlock()
	return b.Conn.Close()
}

// ---- two-manager link hub (session recovery sim) ----

// linkHub connects a client Manager to a server Manager over
// net.Pipe pairs. Dial creates a fresh pair and serves it on the
// server side; Cut closes every live pair, simulating a severed
// network path (direct or relay alike — the client cannot tell which
// path a stream came over, only that it died).
type linkHub struct {
	mu     sync.Mutex
	server *Manager
	peer   core.PeerID // the server's peer, as the client sees it
	live   []linkPair
	cuts   int
	// failDial, when set, makes every new dial fail: the path is
	// down and stays down (a cut link that never comes back). Tests
	// use it to hold the remote pump in its re-dial loop.
	failDial bool
	// blackholed is the client end of the most recent pair, wrapped
	// so a test can arm silent loss on it mid-exchange.
	blackholed *blackholeConn
}

type linkPair struct {
	client net.Conn
	server net.Conn
}

// blackholeCurrent arms (or lifts) silent loss on the client side of
// the most recent pair: reads block until the reader's deadline, no
// byte is ever delivered. New pairs dialed afterwards are unaffected.
func (h *linkHub) blackholeCurrent(v bool) {
	h.mu.Lock()
	bc := h.blackholed
	h.mu.Unlock()
	if bc != nil {
		bc.setBlackhole(v)
	}
}

// dialer returns a Dialer whose Direct dials the server over a fresh
// pipe pair. (RelayCandidates is nil: the link is one path; the
// relay-fallback shape is covered by dialer_test.go with stubbed
// functions instead.)
// setFailDial makes every new dial fail (the path is down and stays
// down). Locked: pipeConn reads the flag under the same mutex, so
// tests must use this instead of assigning the field directly.
func (h *linkHub) setFailDial(v bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.failDial = v
}

func (h *linkHub) dialer() *Dialer {
	return &Dialer{
		Direct: func(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (Conn, error) {
			return h.pipeConn(ctx)
		},
	}
}

// newPipeConn builds a Conn whose single OpenStream returns the client
// end of a fresh pipe pair, and serves the server end on h.server.
// The server side reads the kind byte (0x02) first, then serves —
// mirroring relay.Server.handleStream's dispatch.
//
// The server side runs on context.Background(), NOT the dial ctx: in
// production the server's ServeStream runs on the daemon's lifetime
// context, and the dialer's context ends when Dial returns (the
// Dialer cancels its derived context on return). Passing the dial
// ctx through would tear serveAttach down the moment Dial returned,
// so the server would close the stream right after "resumed" and
// the client could never send input on it — a harness artifact,
// not production behaviour (found while testing the input queue,
// 2026-12-09).
func (h *linkHub) pipeConn(ctx context.Context) (Conn, error) {
	h.mu.Lock()
	failDial := h.failDial
	h.mu.Unlock()
	if failDial {
		return nil, fmt.Errorf("linkHub: dial failed (path down)")
	}
	c, s := net.Pipe()
	// The client end is wrapped so a test can arm silent loss on it
	// mid-exchange (blackholeCurrent). The server end stays raw:
	// its writes block in the pipe while the client is blackholed,
	// which is the harness's stand-in for QUIC flow-control
	// buffering — the test never waits on those writes, and
	// t.Cleanup closes the pair and unblocks them.
	bc := newBlackholeConn(c)
	h.mu.Lock()
	h.live = append(h.live, linkPair{client: bc, server: s})
	h.blackholed = bc
	h.mu.Unlock()
	// The server side: read the kind byte (0x02), then serve. This
	// mirrors relay.Server.handleStream's dispatch.
	go func() {
		var kind [1]byte
		if _, err := readFull(s, kind[:]); err != nil {
			return
		}
		if kind[0] != 0x02 {
			_ = s.Close()
			return
		}
		h.server.ServeStream(context.Background(), h.peer, &memStream{s})
	}()
	return &memConn{
		open: func(k byte) (Stream, error) {
			return &memStream{bc}, nil
		},
		close: func() error { return bc.Close() },
	}, nil
}

// Cut closes every live pipe pair (both ends): the network path is
// severed. Later dials still work — the path can be re-established.
func (h *linkHub) Cut() {
	h.mu.Lock()
	pairs := h.live
	h.live = nil
	h.cuts++
	h.mu.Unlock()
	for _, p := range pairs {
		_ = p.client.Close()
		_ = p.server.Close()
	}
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// testPeer returns a deterministic PeerID for tests: 32 bytes of n.
// It is only an identity, never a real key.
func testPeer(n byte) core.PeerID {
	var p core.PeerID
	for i := range p {
		p[i] = n
	}
	return p
}

// netPipe returns a connected pair of net.Conns (net.Pipe), closed
// automatically when the test ends.
func netPipe(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	c, s := net.Pipe()
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	return c, s
}

func testManager(t *testing.T, dir string, selfName core.NodeID, selfPeer core.PeerID, roster Roster, exec Executor, dialer *Dialer) *Manager {
	t.Helper()
	m := NewManager(dir, selfName, selfPeer, roster, exec, dialer)
	t.Cleanup(func() { _ = m.Close() })
	return m
}

var errTestTimeout = fmt.Errorf("test timed out waiting for condition")

// waitFor polls cond until it is true or the deadline passes.
func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal(errTestTimeout)
}
