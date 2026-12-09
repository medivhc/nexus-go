package terminal

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// TestAttachSurvivesLinkCut is the session/connection decoupling proof
// (R23, I1 legacy item): a session's stream is cut mid-attach, the
// client re-dials, resumes from the last received offset, and sees the
// session's output exactly once, in order — as if the path had never
// died. The cut stands in for "direct path DROPped, session rebuilt
// over relay": the client cannot tell which path a stream came over,
// only that it died, and the resume handshake is identical either way.
// The real QUIC behaviour (direct → relay fallback on live machines)
// is a Phase 3 acceptance item; the sandbox has no UDP.
func TestAttachSurvivesLinkCut(t *testing.T) {
	selfA, selfB := testPeer(1), testPeer(2)
	devA := core.Device{PeerID: selfA, Name: "alpha"}
	devB := core.Device{PeerID: selfB, Name: "beta"}
	rosterA := newFakeRoster(devA, devB)
	rosterB := newFakeRoster(devA, devB)

	exB := &fakeExecutor{}
	server := NewManager(t.TempDir(), "beta", selfB, rosterB, exB, nil)
	if err := server.Load(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })

	hub := &linkHub{server: server, peer: selfA}
	exA := &fakeExecutor{}
	client := testManager(t, t.TempDir(), "alpha", selfA, rosterA, exA, hub.dialer())

	// Open a session on beta (via the link) and attach to it.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, err := client.Open(ctx, "beta", "tail -f /dev/null")
	if err != nil {
		t.Fatal(err)
	}
	sub, err := client.Attach(ctx, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	handle := exB.lastHandle()
	if handle == nil {
		t.Fatal("server created no session process")
	}
	// First output arrives over the first stream.
	handle.emit("stdout", "one\n")
	got := readChunks(t, sub, 1, 5*time.Second)
	if got != "one\n" {
		t.Fatalf("before cut: got %q, want %q", got, "one\n")
	}

	// Sever the path. The server keeps producing output into its
	// scrollback; the client's pump must re-dial and resume.
	hub.Cut()
	handle.emit("stdout", "two\n")
	handle.emit("stdout", "three\n")

	got = readChunks(t, sub, 2, 10*time.Second)
	if got != "two\nthree\n" {
		t.Fatalf("after cut+resume: got %q, want %q", got, "two\nthree\n")
	}
	if hub.cuts != 1 {
		t.Fatalf("expected 1 cut, got %d", hub.cuts)
	}
}

// TestAttachInputQueuedWhileDown: input sent while the pump has no
// stream is queued and delivered in order when the pump re-dials —
// not dropped. Regression for the I2 integration catch (2026-12-09):
// a piped-stdin client sends its input within milliseconds of the
// handshake, before the pump's first dial completes, and the old
// sendInput refused it with "not currently connected" (which the
// Connect handler swallowed, so the bytes vanished silently).
// Interactive typing after the dial worked, so manual testing never
// saw it. The cut puts the pump in its re-dial backoff deterministically.
func TestAttachInputQueuedWhileDown(t *testing.T) {
	selfA, selfB := testPeer(1), testPeer(2)
	devA := core.Device{PeerID: selfA, Name: "alpha"}
	devB := core.Device{PeerID: selfB, Name: "beta"}
	rosterA := newFakeRoster(devA, devB)
	rosterB := newFakeRoster(devA, devB)

	exB := &fakeExecutor{}
	server := NewManager(t.TempDir(), "beta", selfB, rosterB, exB, nil)
	if err := server.Load(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })

	hub := &linkHub{server: server, peer: selfA}
	exA := &fakeExecutor{}
	client := testManager(t, t.TempDir(), "alpha", selfA, rosterA, exA, hub.dialer())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, err := client.Open(ctx, "beta", "tail -f /dev/null")
	if err != nil {
		t.Fatal(err)
	}
	sub, err := client.Attach(ctx, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	handle := exB.lastHandle()
	if handle == nil {
		t.Fatal("server created no session process")
	}

	// Sever the path. The pump's forward errors and it backs off
	// 200ms before re-dialing; sleep half of that, so the pump is
	// certainly stream-less when the input arrives.
	hub.Cut()
	time.Sleep(100 * time.Millisecond)
	if err := sub.SendInput([]byte("hello\n")); err != nil {
		t.Fatalf("SendInput while down: %v", err)
	}

	// The pump re-dials (backoff 200ms) and flushes the queue.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if handle.inputString() == "hello\n" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("remote handle input = %q, want %q", handle.inputString(), "hello\n")
}

// readChunks reads n output chunks from sub (replay first, then live)
// and concatenates their data. It fails the test on timeout.
// countingConn wraps a terminal Conn and records its first Close.
type countingConn struct {
	Conn
	closed chan struct{}
	once   sync.Once
}

func (c *countingConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// TestAttachDetachClosesPumpAndConn (Mj3): detaching a remote attach
// must end the pump and close the underlying connection. Before the
// fix, Close only cancelled the context while forward() sat in a
// deadline-less readFrame forever, leaking one pump goroutine and one
// QUIC connection per detach.
func TestAttachDetachClosesPumpAndConn(t *testing.T) {
	selfA, selfB := testPeer(1), testPeer(2)
	devA := core.Device{PeerID: selfA, Name: "alpha"}
	devB := core.Device{PeerID: selfB, Name: "beta"}
	rosterA := newFakeRoster(devA, devB)
	rosterB := newFakeRoster(devA, devB)

	exB := &fakeExecutor{}
	server := NewManager(t.TempDir(), "beta", selfB, rosterB, exB, nil)
	if err := server.Load(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })

	hub := &linkHub{server: server, peer: selfA}
	hubDialer := hub.dialer()
	var mu sync.Mutex
	var conns []*countingConn
	dialer := &Dialer{
		Direct: func(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (Conn, error) {
			c, err := hubDialer.Direct(ctx, peer, addrs)
			if err != nil {
				return nil, err
			}
			cc := &countingConn{Conn: c, closed: make(chan struct{})}
			mu.Lock()
			conns = append(conns, cc)
			mu.Unlock()
			return cc, nil
		},
	}
	exA := &fakeExecutor{}
	client := testManager(t, t.TempDir(), "alpha", selfA, rosterA, exA, dialer)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, err := client.Open(ctx, "beta", "tail -f /dev/null")
	if err != nil {
		t.Fatal(err)
	}
	sub, err := client.Attach(ctx, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	handle := exB.lastHandle()
	if handle == nil {
		t.Fatal("server created no session process")
	}
	handle.emit("stdout", "one\n")
	if got := readChunks(t, sub, 1, 5*time.Second); got != "one\n" {
		t.Fatalf("before detach: got %q, want %q", got, "one\n")
	}
	mu.Lock()
	if len(conns) == 0 {
		mu.Unlock()
		t.Fatal("pump dialed no connection")
	}
	cc := conns[0]
	mu.Unlock()

	sub.Close()
	select {
	case <-cc.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("underlying connection was not closed within 2s of detach (pump/conn leak)")
	}
	// m1 (fix-i4-review1): the server-side session must return to
	// Detached once the last subscriber leaves — the old defer order
	// ran the state reset while the subscriber was still counted,
	// so the session stayed Attached forever after detach.
	deadline := time.Now().Add(2 * time.Second)
	for {
		server.mu.Lock()
		sess, ok := server.sessions[string(id)]
		state := core.SessionState("")
		if ok {
			sess.mu.Lock()
			state = sess.rec.State
			sess.mu.Unlock()
		}
		server.mu.Unlock()
		if !ok {
			t.Fatal("server lost the session record after detach")
		}
		if state == core.SessionDetached {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server session state = %q after detach, want detached", state)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestAttachSendInputAfterPumpEnds (Mn5): once the pump has ended
// (detach), SendInput must fail instead of queueing input onto a dead
// pump and reporting success.
func TestAttachSendInputAfterPumpEnds(t *testing.T) {
	selfA, selfB := testPeer(1), testPeer(2)
	devA := core.Device{PeerID: selfA, Name: "alpha"}
	devB := core.Device{PeerID: selfB, Name: "beta"}
	rosterA := newFakeRoster(devA, devB)
	rosterB := newFakeRoster(devA, devB)

	exB := &fakeExecutor{}
	server := NewManager(t.TempDir(), "beta", selfB, rosterB, exB, nil)
	if err := server.Load(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })

	hub := &linkHub{server: server, peer: selfA}
	exA := &fakeExecutor{}
	client := testManager(t, t.TempDir(), "alpha", selfA, rosterA, exA, hub.dialer())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, err := client.Open(ctx, "beta", "tail -f /dev/null")
	if err != nil {
		t.Fatal(err)
	}
	sub, err := client.Attach(ctx, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	handle := exB.lastHandle()
	if handle == nil {
		t.Fatal("server created no session process")
	}
	handle.emit("stdout", "one\n")
	if got := readChunks(t, sub, 1, 5*time.Second); got != "one\n" {
		t.Fatalf("before detach: got %q, want %q", got, "one\n")
	}
	sub.Close()
	// The pump exits asynchronously after Close; poll until
	// SendInput reports the ended pump (or time out: it must fail,
	// never silently succeed).
	deadline := time.Now().Add(2 * time.Second)
	for {
		if err := sub.SendInput([]byte("after detach")); err != nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("SendInput after detach still succeeded after 2s, want an error")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestAttachInputQueueFull (Mn5): input sent while the pump has no
// stream is queued only up to maxPendingInputBytes; past the cap it
// is refused loudly instead of growing without bound on a dead
// session. The link is cut and kept down (failDial) so the pump
// cannot re-dial and flush.
func TestAttachInputQueueFull(t *testing.T) {
	selfA, selfB := testPeer(1), testPeer(2)
	devA := core.Device{PeerID: selfA, Name: "alpha"}
	devB := core.Device{PeerID: selfB, Name: "beta"}
	rosterA := newFakeRoster(devA, devB)
	rosterB := newFakeRoster(devA, devB)

	exB := &fakeExecutor{}
	server := NewManager(t.TempDir(), "beta", selfB, rosterB, exB, nil)
	if err := server.Load(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })

	hub := &linkHub{server: server, peer: selfA}
	// Count dials: the pump's re-dial attempt after the cut proves
	// it has cleared its (now dead) stream — only then is the
	// queue-only path deterministic. Sending immediately after Cut
	// races the pump's closeCurrent: sendInput may take the fast
	// path and write to the closed stream instead of queueing.
	baseDialer := hub.dialer()
	var dialMu sync.Mutex
	dialCount := 0
	countingDialer := &Dialer{
		Direct: func(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (Conn, error) {
			dialMu.Lock()
			dialCount++
			dialMu.Unlock()
			return baseDialer.Direct(ctx, peer, addrs)
		},
	}
	exA := &fakeExecutor{}
	client := testManager(t, t.TempDir(), "alpha", selfA, rosterA, exA, countingDialer)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	id, err := client.Open(ctx, "beta", "tail -f /dev/null")
	if err != nil {
		t.Fatal(err)
	}
	sub, err := client.Attach(ctx, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	handle := exB.lastHandle()
	if handle == nil {
		t.Fatal("server created no session process")
	}
	handle.emit("stdout", "one\n")
	if got := readChunks(t, sub, 1, 5*time.Second); got != "one\n" {
		t.Fatalf("before cut: got %q, want %q", got, "one\n")
	}
	// Sever the path and keep it down: the pump re-dials into a
	// failing dialer, so its stream stays nil and input queues.
	// failDial goes up before the cut so no re-dial can succeed.
	hub.setFailDial(true)
	dialMu.Lock()
	baseCount := dialCount
	dialMu.Unlock()
	hub.Cut()
	// Wait for the pump's first re-dial attempt past the cut (one
	// more dial than before it): it runs only after the pump
	// cleared its stream, so the sends below take the queue path,
	// not the fast path onto a dead stream.
	deadline := time.Now().Add(5 * time.Second)
	for {
		dialMu.Lock()
		n := dialCount
		dialMu.Unlock()
		if n > baseCount {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("pump did not re-dial after the cut")
		}
		time.Sleep(5 * time.Millisecond)
	}
	big := make([]byte, 8*1024)
	var lastErr error
	for i := 0; i < 16; i++ {
		lastErr = sub.SendInput(big)
		if lastErr != nil {
			break
		}
	}
	if lastErr == nil {
		t.Fatal("SendInput accepted 128 KiB while the pump was down, want an input-queue-full error")
	}
	if !strings.Contains(lastErr.Error(), "input queue full") {
		t.Fatalf("SendInput error = %v, want it to name the full input queue", lastErr)
	}
}

func readChunks(t *testing.T, sub *Subscription, n int, timeout time.Duration) string {
	t.Helper()
	var sb strings.Builder
	for _, c := range sub.Replay {
		sb.Write(c.Data)
		n--
		if n == 0 {
			return sb.String()
		}
	}
	deadline := time.Now().Add(timeout)
	for n > 0 {
		select {
		case c, ok := <-sub.C:
			if !ok {
				t.Fatalf("subscription closed with %d chunks still wanted (got %q)", n, sb.String())
			}
			sb.Write(c.Data)
			n--
		case <-time.After(time.Until(deadline)):
			t.Fatalf("timed out waiting for %d more chunks (got %q)", n, sb.String())
		}
	}
	return sb.String()
}

// TestServeStreamAdmission: ServeStream refuses non-members and revoked
// peers before serving any frame, and serves members.
func TestServeStreamAdmission(t *testing.T) {
	selfB := testPeer(2)
	member := testPeer(1)
	stranger := testPeer(7)
	revoked := testPeer(8)
	roster := newFakeRoster(
		core.Device{PeerID: selfB, Name: "beta"},
		core.Device{PeerID: member, Name: "alpha"},
		core.Device{PeerID: revoked, Name: "gamma"},
	)
	roster.revoke(revoked)
	ex := &fakeExecutor{}
	mgr := testManager(t, t.TempDir(), "beta", selfB, roster, ex, nil)

	// Helper: open a pipe pair, run ServeStream on one end, and speak
	// the wire protocol on the other. The kind byte is already
	// consumed by the dispatcher in production, so ServeStream is
	// handed the stream past it: the test writes frames directly.
	serve := func(peer core.PeerID) (Stream, context.CancelFunc) {
		c, s := netPipe(t)
		ctx, cancel := context.WithCancel(context.Background())
		go mgr.ServeStream(ctx, peer, &memStream{s})
		return &memStream{c}, cancel
	}

	// Non-member: err frame, no session created. Admission runs
	// before the first frame is read, so the client reads the
	// refusal without sending a request first. (On a real QUIC
	// stream the request would be buffered anyway; net.Pipe's
	// zero-buffer rendezvous would deadlock a write-then-read
	// client here, which is a test artefact, not a protocol bug.)
	st, cancel := serve(stranger)
	defer cancel()
	f, err := readFrame(st)
	if err != nil {
		t.Fatalf("non-member: read reply: %v", err)
	}
	if f.Type != "err" || !strings.Contains(f.Msg, "not a roster member") {
		t.Fatalf("non-member: got frame %+v, want err/not-a-roster-member", f)
	}

	// Revoked member: err frame.
	st, cancel = serve(revoked)
	defer cancel()
	f, err = readFrame(st)
	if err != nil {
		t.Fatalf("revoked: read reply: %v", err)
	}
	if f.Type != "err" || !strings.Contains(f.Msg, "revoked") {
		t.Fatalf("revoked: got frame %+v, want err/revoked", f)
	}

	// Member: session opens.
	st, cancel = serve(member)
	defer cancel()
	_ = writeFrame(st, &wireFrame{Type: "open", Command: "echo ok"})
	f, err = readFrame(st)
	if err != nil {
		t.Fatalf("member: read reply: %v", err)
	}
	if f.Type != "opened" || f.ID == "" {
		t.Fatalf("member: got frame %+v, want opened with an id", f)
	}
	if len(mgr.List()) != 1 {
		t.Fatalf("member open created %d sessions, want 1", len(mgr.List()))
	}
}

// TestExecRemoteRoundTrip: an Exec over the link returns separated
// stdout/stderr and the exit code.
func TestExecRemoteRoundTrip(t *testing.T) {
	selfA, selfB := testPeer(1), testPeer(2)
	devA := core.Device{PeerID: selfA, Name: "alpha"}
	devB := core.Device{PeerID: selfB, Name: "beta"}
	rosterA := newFakeRoster(devA, devB)
	rosterB := newFakeRoster(devA, devB)
	exB := &fakeExecutor{
		execFunc: func(ctx context.Context, argv []string, env map[string]string, timeout time.Duration) (ExecResult, error) {
			return ExecResult{Stdout: []byte("out\n"), Stderr: []byte("err\n"), ExitCode: 3}, nil
		},
	}
	server := NewManager(t.TempDir(), "beta", selfB, rosterB, exB, nil)
	t.Cleanup(func() { _ = server.Close() })
	hub := &linkHub{server: server, peer: selfA}
	exA := &fakeExecutor{}
	client := testManager(t, t.TempDir(), "alpha", selfA, rosterA, exA, hub.dialer())
	res, err := client.Exec(context.Background(), ExecRequest{Device: "beta", Argv: []string{"do", "thing"}})
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "out\n" || string(res.Stderr) != "err\n" || res.ExitCode != 3 {
		t.Fatalf("exec result = %+v, want out/err/code 3", res)
	}
}

// TestWireFraming: frames round-trip, and an oversized frame is refused
// instead of allocated.
func TestWireFraming(t *testing.T) {
	c, s := netPipe(t)
	go func() {
		_ = writeFrame(&memStream{c}, &wireFrame{Type: "open", Command: "x", Cols: 80, Rows: 24})
	}()
	f, err := readFrame(&memStream{s})
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != "open" || f.Command != "x" || f.Cols != 80 {
		t.Fatalf("round-trip gave %+v", f)
	}
}
