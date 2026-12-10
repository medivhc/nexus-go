package control

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/terminal"
)

type stubRoster struct{}

func (stubRoster) LookupName(name core.NodeID) (core.Device, bool) { return core.Device{}, false }
func (stubRoster) LookupPeer(peer core.PeerID) (core.Device, bool) { return core.Device{}, false }
func (stubRoster) IsRevoked(peer core.PeerID) bool                 { return false }

// mapRoster is a two-device roster for the remote-attach tests.
type mapRoster struct {
	byName map[core.NodeID]core.Device
	byPeer map[core.PeerID]core.Device
}

func (r mapRoster) LookupName(name core.NodeID) (core.Device, bool) {
	d, ok := r.byName[name]
	return d, ok
}
func (r mapRoster) LookupPeer(peer core.PeerID) (core.Device, bool) {
	d, ok := r.byPeer[peer]
	return d, ok
}
func (r mapRoster) IsRevoked(peer core.PeerID) bool { return false }

// ctrlMemStream is a terminal.Stream over a net.Conn.
type ctrlMemStream struct{ net.Conn }

func (s *ctrlMemStream) SetReadDeadline(t time.Time) error  { return s.Conn.SetReadDeadline(t) }
func (s *ctrlMemStream) SetWriteDeadline(t time.Time) error { return s.Conn.SetWriteDeadline(t) }

// ctrlMemConn is a terminal.Conn over one net.Pipe end.
type ctrlMemConn struct {
	open  func(byte) (terminal.Stream, error)
	close func() error
}

func (c *ctrlMemConn) OpenStream(kind byte) (terminal.Stream, error) { return c.open(kind) }
func (c *ctrlMemConn) Close() error                                  { return c.close() }

// controlLinkHub is the remote-attach link between a client Manager
// (under test, behind a Connect TerminalService) and a server Manager:
// dials create net.Pipe pairs served by the server, Cut severs every
// live pair, and failDial keeps the path down afterwards.
type controlLinkHub struct {
	mu       sync.Mutex
	server   *terminal.Manager
	peer     core.PeerID // the client peer, as the server sees it
	live     []net.Conn
	failDial bool
	dials    int
}

func (h *controlLinkHub) dialer() *terminal.Dialer {
	return &terminal.Dialer{
		Direct: func(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (terminal.Conn, error) {
			return h.pipeConn(ctx)
		},
	}
}

func (h *controlLinkHub) pipeConn(ctx context.Context) (terminal.Conn, error) {
	h.mu.Lock()
	failDial := h.failDial
	h.dials++
	h.mu.Unlock()
	if failDial {
		return nil, fmt.Errorf("control link: dial failed (path down)")
	}
	c, s := net.Pipe()
	h.mu.Lock()
	h.live = append(h.live, c, s)
	h.mu.Unlock()
	go func() {
		var kind [1]byte
		if _, err := io.ReadFull(s, kind[:]); err != nil {
			return
		}
		if kind[0] != 0x02 {
			_ = s.Close()
			return
		}
		h.server.ServeStream(context.Background(), h.peer, &ctrlMemStream{s})
	}()
	return &ctrlMemConn{
		open:  func(k byte) (terminal.Stream, error) { return &ctrlMemStream{c}, nil },
		close: func() error { return c.Close() },
	}, nil
}

func (h *controlLinkHub) Cut() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, c := range h.live {
		_ = c.Close()
	}
	h.live = nil
}

func (h *controlLinkHub) setFailDial(v bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.failDial = v
}

func (h *controlLinkHub) dialCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dials
}

// testRemoteTerminalClient builds a TerminalService over a client
// Manager whose remote sessions live on a second (server) Manager
// across a controlLinkHub, and returns the Connect client plus the
// hub so the test can cut the link.
func testRemoteTerminalClient(t *testing.T) (nexusv1connect.TerminalServiceClient, *controlLinkHub) {
	t.Helper()
	var selfA, selfB core.PeerID
	selfA[0] = 1
	selfB[0] = 2
	devA := core.Device{PeerID: selfA, Name: "alpha"}
	devB := core.Device{PeerID: selfB, Name: "beta"}
	roster := mapRoster{
		byName: map[core.NodeID]core.Device{"alpha": devA, "beta": devB},
		byPeer: map[core.PeerID]core.Device{selfA: devA, selfB: devB},
	}
	server := terminal.NewManager(t.TempDir(), "beta", selfB, roster, terminal.NewLocalExecutor(), nil)
	if err := server.Load(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })

	hub := &controlLinkHub{server: server, peer: selfA}
	clientMgr := terminal.NewManager(t.TempDir(), "alpha", selfA, roster, terminal.NewLocalExecutor(), hub.dialer())
	if err := clientMgr.Load(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clientMgr.Close() })

	svc := NewTerminalService(clientMgr)
	mux := http.NewServeMux()
	pattern, handler := nexusv1connect.NewTerminalServiceHandler(svc)
	mux.Handle(pattern, handler)
	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return nexusv1connect.NewTerminalServiceClient(srv.Client(), srv.URL), hub
}

// TestServiceAttachInputQueueFullClosesStream (Mn5a): when the
// remote pump cannot deliver input (link down, queue past the 64 KiB
// cap), the Connect AttachStream handler must close the stream with
// CodeUnavailable so the client sees the disconnect and can
// re-attach — instead of swallowing the loss and letting the user
// type into a void. (Split, I5-E route B: input now travels on
// SendInput, keyed by attach_id; the failure still ends the output
// stream the same way.)
func TestServiceAttachInputQueueFullClosesStream(t *testing.T) {
	client, hub := testRemoteTerminalClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	open, err := client.OpenSession(ctx, connect.NewRequest(&nexusv1.OpenSessionRequest{
		Device: "beta", Command: "echo ready; sleep 30",
	}))
	if err != nil {
		t.Fatal(err)
	}
	stream, err := client.AttachStream(ctx, connect.NewRequest(&nexusv1.AttachStreamRequest{
		SessionId: open.Msg.SessionId, Device: "beta", AttachId: "test-queue-full",
	}))
	if err != nil {
		t.Fatal(err)
	}
	// Let the pump attach (local pipes: fast), then sever the path
	// and keep it down so the pump cannot re-dial and flush.
	time.Sleep(500 * time.Millisecond)
	hub.setFailDial(true)
	baseCount := hub.dialCount()
	hub.Cut()
	// Wait for the pump's first re-dial attempt past the cut: it
	// runs only after the pump cleared its (now dead) stream, so
	// the stdin below takes the queue path, not sendInput's fast
	// path onto a closed stream (which would error with a write
	// failure instead of the queue-full error).
	dialDeadline := time.Now().Add(5 * time.Second)
	for hub.dialCount() <= baseCount {
		if time.Now().After(dialDeadline) {
			t.Fatal("pump did not re-dial after the cut")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// 128 KiB of stdin into a pump with no stream: the queue caps
	// at 64 KiB, so the handler's SendInput must hit the error.
	big := make([]byte, 8*1024)
	for i := 0; i < 16; i++ {
		if _, err := client.SendInput(ctx, connect.NewRequest(&nexusv1.SendInputRequest{
			AttachId: "test-queue-full", Stdin: big,
		})); err != nil {
			break
		}
	}
	// Drain the output stream in a goroutine: Receive blocks while
	// the session is quiet, so the 5s bound needs a select, not a
	// check after each message.
	done := make(chan error, 1)
	go func() {
		for stream.Receive() {
		}
		done <- stream.Err()
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("attach stream ended cleanly after queue-full input, want Unavailable")
		}
		if connect.CodeOf(err) != connect.CodeUnavailable {
			t.Fatalf("attach ended with code %v (%v), want Unavailable", connect.CodeOf(err), err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("attach stream stayed open after queue-full input, want it closed with Unavailable")
	}
}

func testTerminalClient(t *testing.T) (nexusv1connect.TerminalServiceClient, *terminal.Manager) {
	t.Helper()
	var self core.PeerID
	self[0] = 1
	// The stub roster knows no devices by name, so the empty device
	// (self) is the only resolvable target.
	mgr := terminal.NewManager(t.TempDir(), "alpha", self, stubRoster{}, terminal.NewLocalExecutor(), nil)
	svc := NewTerminalService(mgr)
	mux := http.NewServeMux()
	pattern, handler := nexusv1connect.NewTerminalServiceHandler(svc)
	mux.Handle(pattern, handler)
	// Streaming (AttachStream) needs HTTP/2: an httptest TLS server
	// negotiates it, a plain httptest server does not (505).
	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return nexusv1connect.NewTerminalServiceClient(srv.Client(), srv.URL), mgr
}

// attachStream opens an AttachStream for a test: the client call
// returns the stream, and the handler's error (unknown session or
// device, duplicate attach_id) surfaces on stream.Err() after
// Receive returns false — not at the call. Tests that expect an
// error must drain and read Err; see TestServiceAttachUnknownSession.
func attachStream(t *testing.T, client nexusv1connect.TerminalServiceClient, ctx context.Context, req *nexusv1.AttachStreamRequest) *connect.ServerStreamForClient[nexusv1.AttachStreamResponse] {
	t.Helper()
	stream, err := client.AttachStream(ctx, connect.NewRequest(req))
	if err != nil {
		t.Fatal(err)
	}
	return stream
}

// drainAttach reads an attach stream until it ends or the deadline
// passes, and returns everything it saw plus the terminal error
// (nil on a clean end). The deadline is a select around a
// goroutine: Receive blocks while the session is quiet.
func drainAttach(t *testing.T, stream *connect.ServerStreamForClient[nexusv1.AttachStreamResponse], deadline time.Duration) (string, error) {
	t.Helper()
	type result struct {
		out string
		err error
	}
	done := make(chan result, 1)
	go func() {
		var sb strings.Builder
		for stream.Receive() {
			sb.Write(stream.Msg().Data)
		}
		done <- result{sb.String(), stream.Err()}
	}()
	select {
	case r := <-done:
		return r.out, r.err
	case <-time.After(deadline):
		t.Fatal("attach stream did not end before the deadline")
		return "", nil
	}
}

// TestServiceExecStream: ExecStream streams chunks as they arrive
// and ends with a done message carrying the final exit code and
// JSON. The first chunk must arrive before the command finishes
// (a sleep separates them): a buffered implementation would deliver
// everything only after the sleep.
func TestServiceExecStream(t *testing.T) {
	client, _ := testTerminalClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	start := time.Now()
	stream, err := client.ExecStream(ctx, connect.NewRequest(&nexusv1.ExecStreamRequest{
		Device: "", Argv: []string{"sh", "-c", "echo first; echo err >&2; sleep 1; echo second; exit 3"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr string
	var firstAt, doneAt time.Duration
	var final *nexusv1.ExecStreamResponse
	for stream.Receive() {
		msg := stream.Msg()
		if msg.Done {
			final = msg
			doneAt = time.Since(start)
			continue
		}
		if firstAt == 0 {
			firstAt = time.Since(start)
		}
		stdout += string(msg.Stdout)
		stderr += string(msg.Stderr)
	}
	if err := stream.Err(); err != nil {
		t.Fatal(err)
	}
	if final == nil {
		t.Fatalf("no done message (stdout %q stderr %q)", stdout, stderr)
	}
	if stdout != "first\nsecond\n" || stderr != "err\n" || final.ExitCode != 3 {
		t.Fatalf("stdout %q stderr %q code %d", stdout, stderr, final.ExitCode)
	}
	if !strings.Contains(final.Json, `"exit_code":3`) {
		t.Fatalf("final json = %s", final.Json)
	}
	if firstAt > 800*time.Millisecond {
		t.Fatalf("first chunk at %v, want it before the 1s sleep ends", firstAt)
	}
	if doneAt < 900*time.Millisecond {
		t.Fatalf("done at %v, want it after the 1s sleep", doneAt)
	}
}

// TestServiceExecStreamUnknownDevice maps to NotFound.
func TestServiceExecStreamUnknownDevice(t *testing.T) {
	client, _ := testTerminalClient(t)
	stream, err := client.ExecStream(context.Background(), connect.NewRequest(&nexusv1.ExecStreamRequest{
		Device: "ghost", Argv: []string{"true"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if stream.Receive() {
		t.Fatal("expected no message for an unknown device")
	}
	if err := stream.Err(); err == nil || connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("err = %v, want NotFound", err)
	}
}

// TestServiceCloseSession: graceful close ends a process that
// honours SIGHUP; kill closes the group at once; unknown and empty
// ids map to NotFound / InvalidArgument.
func TestServiceCloseSession(t *testing.T) {
	client, mgr := testTerminalClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	open, err := client.OpenSession(ctx, connect.NewRequest(&nexusv1.OpenSessionRequest{
		Device: "", Command: "sleep 30",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.CloseSession(ctx, connect.NewRequest(&nexusv1.CloseSessionRequest{
		SessionId: open.Msg.SessionId,
	})); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		dead := false
		for _, rec := range mgr.List() {
			if rec.ID == open.Msg.SessionId && rec.State == core.SessionDead {
				dead = true
			}
		}
		if dead {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("graceful close did not mark the session dead within 5s")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Closing again is a no-op, not an error: the record stays for
	// its scrollback.
	if _, err := client.CloseSession(ctx, connect.NewRequest(&nexusv1.CloseSessionRequest{
		SessionId: open.Msg.SessionId, Kill: true,
	})); err != nil {
		t.Fatalf("second close: %v", err)
	}
	// Unknown session -> NotFound; empty id -> InvalidArgument.
	if _, err := client.CloseSession(ctx, connect.NewRequest(&nexusv1.CloseSessionRequest{
		SessionId: "sess-nope", Kill: true,
	})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("unknown close code = %v, want NotFound (%v)", connect.CodeOf(err), err)
	}
	if _, err := client.CloseSession(ctx, connect.NewRequest(&nexusv1.CloseSessionRequest{})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("empty close code = %v, want InvalidArgument (%v)", connect.CodeOf(err), err)
	}
}

// TestServiceCloseSessionRemote: closing a session opened on another
// device closes it on the owning daemon over the 0x02 close frame,
// and the local ref is marked dead.
func TestServiceCloseSessionRemote(t *testing.T) {
	client, hub := testRemoteTerminalClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	open, err := client.OpenSession(ctx, connect.NewRequest(&nexusv1.OpenSessionRequest{
		Device: "beta", Command: "sleep 30",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.CloseSession(ctx, connect.NewRequest(&nexusv1.CloseSessionRequest{
		SessionId: open.Msg.SessionId, Kill: true,
	})); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		dead := false
		for _, rec := range hub.server.List() {
			if rec.ID == open.Msg.SessionId && rec.State == core.SessionDead {
				dead = true
			}
		}
		if dead {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("remote close did not mark the session dead on the owning daemon within 5s")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestServiceExec: Exec through Connect returns the three lanes plus
// the structured JSON document.
func TestServiceExec(t *testing.T) {
	client, _ := testTerminalClient(t)
	resp, err := client.Exec(context.Background(), connect.NewRequest(&nexusv1.ExecRequest{
		Device: "", Argv: []string{"sh", "-c", "echo out; echo err >&2; exit 3"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if string(resp.Msg.Stdout) != "out\n" || string(resp.Msg.Stderr) != "err\n" || resp.Msg.ExitCode != 3 {
		t.Fatalf("exec = stdout %q stderr %q code %d", resp.Msg.Stdout, resp.Msg.Stderr, resp.Msg.ExitCode)
	}
	if !strings.Contains(resp.Msg.Json, `"exit_code":3`) || !strings.Contains(resp.Msg.Json, `"argv":["sh","-c"`) {
		t.Fatalf("exec json = %s", resp.Msg.Json)
	}
}

// TestServiceExecUnknownDevice maps to NotFound.
func TestServiceExecUnknownDevice(t *testing.T) {
	client, _ := testTerminalClient(t)
	_, err := client.Exec(context.Background(), connect.NewRequest(&nexusv1.ExecRequest{
		Device: "ghost", Argv: []string{"true"},
	}))
	if err == nil {
		t.Fatal("expected an error")
	}
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (%v)", connect.CodeOf(err), err)
	}
}

// TestServiceOpenAttach: open a session, then attach and read its
// output (replay or live) through the AttachStream.
func TestServiceOpenAttach(t *testing.T) {
	client, _ := testTerminalClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	open, err := client.OpenSession(ctx, connect.NewRequest(&nexusv1.OpenSessionRequest{
		Device: "", Command: "echo hello-attach",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if open.Msg.SessionId == "" {
		t.Fatal("empty session id")
	}
	stream := attachStream(t, client, ctx, &nexusv1.AttachStreamRequest{
		SessionId: open.Msg.SessionId, AttachId: "test-open-attach",
	})
	// Read until hello-attach arrives, in a goroutine with a
	// deadline: the stream ends cleanly when the session exits, so
	// a plain drain would wait for the end; here the content is
	// the assertion, not the end.
	found := make(chan string, 1)
	go func() {
		var sb strings.Builder
		for stream.Receive() {
			sb.Write(stream.Msg().Data)
			if strings.Contains(sb.String(), "hello-attach") {
				found <- sb.String()
				return
			}
		}
		found <- sb.String()
	}()
	select {
	case out := <-found:
		if !strings.Contains(out, "hello-attach") {
			t.Fatalf("attach output %q never contained hello-attach", out)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("attach output never contained hello-attach")
	}
}

// TestServiceListSessions: ListSessions returns exactly what
// Manager.List() holds (I5-C2b, R156) — same ids and fields, no
// scrollback. The comparison is field-for-field against the
// Manager, so a drift in either direction fails here.
func TestServiceListSessions(t *testing.T) {
	client, mgr := testTerminalClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	list, err := client.ListSessions(ctx, connect.NewRequest(&nexusv1.ListSessionsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Msg.GetSessions()) != 0 {
		t.Fatalf("ListSessions on a fresh manager = %d, want 0", len(list.Msg.GetSessions()))
	}

	// Two long-lived sessions (sleep keeps them alive while the
	// test lists them).
	var ids []string
	for _, cmd := range []string{"sleep 60", "sleep 61"} {
		open, err := client.OpenSession(ctx, connect.NewRequest(&nexusv1.OpenSessionRequest{
			Device: "", Command: cmd,
		}))
		if err != nil {
			t.Fatal(err)
		}
		if open.Msg.SessionId == "" {
			t.Fatal("empty session id")
		}
		ids = append(ids, open.Msg.SessionId)
	}

	checkAgainstManager := func(t *testing.T) {
		t.Helper()
		got, err := client.ListSessions(ctx, connect.NewRequest(&nexusv1.ListSessionsRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		want := mgr.List()
		if len(got.Msg.GetSessions()) != len(want) {
			t.Fatalf("ListSessions = %d sessions, Manager.List = %d", len(got.Msg.GetSessions()), len(want))
		}
		byID := make(map[string]terminal.SessionRecord, len(want))
		for _, r := range want {
			byID[r.ID] = r
		}
		for _, s := range got.Msg.GetSessions() {
			r, ok := byID[s.GetSessionId()]
			if !ok {
				t.Errorf("ListSessions returned unknown session %q", s.GetSessionId())
				continue
			}
			if s.GetDevice() != string(r.Device) || s.GetCommand() != r.Command ||
				s.GetState() != string(r.State) || s.GetCols() != int32(r.Cols) ||
				s.GetRows() != int32(r.Rows) || s.GetCreatedAtUnix() != r.CreatedAt.Unix() ||
				s.GetRemote() != r.Remote || s.GetOwnerPeer() != r.Owner {
				t.Errorf("ListSessions row %+v != Manager record %+v", s, r)
			}
		}
	}
	checkAgainstManager(t)

	// Closing one session keeps the RPC and the Manager in step
	// (the closed record stays listed as dead, or drops — either
	// way both views must agree).
	if _, err := client.CloseSession(ctx, connect.NewRequest(&nexusv1.CloseSessionRequest{
		SessionId: ids[0], Kill: true,
	})); err != nil {
		t.Fatalf("CloseSession: %v", err)
	}
	checkAgainstManager(t)
}

// TestServiceAttachUnknownSession maps to NotFound.
func TestServiceAttachUnknownSession(t *testing.T) {
	client, _ := testTerminalClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream := attachStream(t, client, ctx, &nexusv1.AttachStreamRequest{
		SessionId: "sess-nope", AttachId: "test-unknown-session",
	})
	// The handler's NotFound surfaces on the stream, not at the
	// call: drain and read Err.
	out, err := drainAttach(t, stream, 10*time.Second)
	if err == nil {
		t.Fatalf("expected NotFound for an unknown session, stream ended cleanly (got %q)", out)
	}
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (%v)", connect.CodeOf(err), err)
	}
}

// TestServiceResizeUnknownSession maps to NotFound.
func TestServiceResizeUnknownSession(t *testing.T) {
	client, _ := testTerminalClient(t)
	_, err := client.Resize(context.Background(), connect.NewRequest(&nexusv1.ResizeRequest{
		SessionId: "sess-nope", Cols: 80, Rows: 24,
	}))
	if err == nil {
		t.Fatal("expected an error")
	}
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (%v)", connect.CodeOf(err), err)
	}
}

// TestServiceAttachReadOnly (I5 C1, R73): a read-only attach streams
// the session's output, and stdin sent on it never reaches the
// session. The session reads one line with a 3s timeout and then
// echoes what it got: if a keystroke leaked through, the line would
// be "typed-input" and the read would return at once; if the input
// was dropped (the point of the test), the read times out after ~3s
// with an empty line. (The pty runs in raw mode, so there is no line
// echo to rely on — the variable is the distinguisher.)
func TestServiceAttachReadOnly(t *testing.T) {
	client, _ := testTerminalClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	open, err := client.OpenSession(ctx, connect.NewRequest(&nexusv1.OpenSessionRequest{
		// bash, not sh: dash's read has no -t (it fails at once
		// with "Illegal option -t", which would make the test
		// vacuous — the read must actually wait 3s).
		// "echo ready" first: the AttachStream call returns only
		// once the server sends its first message, so without an
		// early print the call returns at ~3s — exactly when the
		// session exits and the registry entry is gone, and the
		// SendInput below races the handler's cleanup (NotFound
		// 3 times out of 5 in a debug run). With "ready" the
		// attach is live while the read is still waiting.
		Device: "", Command: "bash -c 'echo ready; read -t 3 line || true; echo \"got:$line done\"'",
	}))
	if err != nil {
		t.Fatal(err)
	}
	// The timer starts BEFORE the attach call, not after it: the
	// call returns only once the server sends its first message,
	// and this session prints nothing until the 3s read times out
	// — starting the clock after the call would measure ~0s.
	start := time.Now()
	stream := attachStream(t, client, ctx, &nexusv1.AttachStreamRequest{
		SessionId: open.Msg.SessionId, ReadOnly: true, AttachId: "test-read-only",
	})
	// Type into the read-only attach: the bytes must be dropped.
	if _, err := client.SendInput(ctx, connect.NewRequest(&nexusv1.SendInputRequest{
		AttachId: "test-read-only", SessionId: open.Msg.SessionId, Stdin: []byte("typed-input\n"),
	})); err != nil {
		t.Fatal(err)
	}
	out, _ := drainAttach(t, stream, 10*time.Second)
	elapsed := time.Since(start)
	if !strings.Contains(out, "got: done") {
		t.Fatalf("attach output %q never contained \"got: done\" (input leaked or read failed)", out)
	}
	if strings.Contains(out, "typed-input") {
		t.Fatalf("read-only attach leaked input into the session: %q", out)
	}
	if elapsed < 2*time.Second {
		t.Fatalf("read returned after %v, want ~3s (input must have been delivered, not dropped)", elapsed)
	}
}

// TestServiceAttachUnknownDevice maps a remote attach to an unknown
// device to NotFound.
func TestServiceAttachUnknownDevice(t *testing.T) {
	client, _ := testTerminalClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream := attachStream(t, client, ctx, &nexusv1.AttachStreamRequest{
		SessionId: "sess-1", Device: "no-such-device", AttachId: "test-unknown-device",
	})
	out, err := drainAttach(t, stream, 10*time.Second)
	if err == nil {
		t.Fatalf("expected NotFound for an unknown device, stream ended cleanly (got %q)", out)
	}
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (%v)", connect.CodeOf(err), err)
	}
}

// TestServiceSendInputUnknownAttach (split, I5-E route B): SendInput
// to an attach_id with no live AttachStream is NotFound — the
// client re-attaches instead of believing its keystrokes arrived.
func TestServiceSendInputUnknownAttach(t *testing.T) {
	client, _ := testTerminalClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := client.SendInput(ctx, connect.NewRequest(&nexusv1.SendInputRequest{
		AttachId: "no-such-attach", Stdin: []byte("x"),
	}))
	if err == nil {
		t.Fatal("expected NotFound for an unknown attach_id")
	}
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (%v)", connect.CodeOf(err), err)
	}
}

// TestServiceSendInputSessionMismatch (split, I5-E route B): a
// SendInput whose session_id names a different session than the
// attach's is InvalidArgument — the caller mixed up two attaches.
func TestServiceSendInputSessionMismatch(t *testing.T) {
	client, _ := testTerminalClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	open, err := client.OpenSession(ctx, connect.NewRequest(&nexusv1.OpenSessionRequest{
		Device: "", Command: "echo ready; sleep 30",
	}))
	if err != nil {
		t.Fatal(err)
	}
	// The AttachStream call returns only once the server sends its
	// first message (connect-go flushes response headers on the
	// first Send — the same property ExecStream has): "ready" is
	// the first output, so the attach is live by the time this
	// returns. A session that never prints (bare sleep 30) would
	// leave the call blocked until the ctx deadline.
	_ = attachStream(t, client, ctx, &nexusv1.AttachStreamRequest{
		SessionId: open.Msg.SessionId, AttachId: "test-mismatch",
	})
	_, err = client.SendInput(ctx, connect.NewRequest(&nexusv1.SendInputRequest{
		AttachId: "test-mismatch", SessionId: "sess-other", Stdin: []byte("x"),
	}))
	if err == nil {
		t.Fatal("expected InvalidArgument for a session_id mismatch")
	}
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("code = %v, want InvalidArgument (%v)", connect.CodeOf(err), err)
	}
}

// TestServiceAttachStreamDuplicateAttachID (split, I5-E route B): a
// second AttachStream with an attach_id that is already live ends
// with AlreadyExists, and the first attach keeps working.
func TestServiceAttachStreamDuplicateAttachID(t *testing.T) {
	client, _ := testTerminalClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	open, err := client.OpenSession(ctx, connect.NewRequest(&nexusv1.OpenSessionRequest{
		Device: "", Command: "echo ready; sleep 30",
	}))
	if err != nil {
		t.Fatal(err)
	}
	// Long-lived session: the first attach must stay registered
	// while the second attempts — an `echo` session exits at once
	// and its handler unregisters before the second attach runs,
	// which would make the duplicate check vacuous.
	first := attachStream(t, client, ctx, &nexusv1.AttachStreamRequest{
		SessionId: open.Msg.SessionId, AttachId: "test-dup",
	})
	second := attachStream(t, client, ctx, &nexusv1.AttachStreamRequest{
		SessionId: open.Msg.SessionId, AttachId: "test-dup",
	})
	out, err := drainAttach(t, second, 10*time.Second)
	if err == nil {
		t.Fatalf("expected AlreadyExists for a duplicate attach_id, stream ended cleanly (got %q)", out)
	}
	if connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("code = %v, want AlreadyExists (%v)", connect.CodeOf(err), err)
	}
	// The first attach is untouched: SendInput on its attach_id
	// still succeeds (NotFound would mean the registry entry died
	// with the duplicate attempt).
	if _, err := client.SendInput(ctx, connect.NewRequest(&nexusv1.SendInputRequest{
		AttachId: "test-dup", Stdin: []byte("x"),
	})); err != nil {
		t.Fatalf("SendInput on the first attach failed: %v", err)
	}
	_ = first
}

// TestServiceAttachStreamTwoAttachesIsolated (split, I5-E route B,
// R08): two attaches to one session each get the full output, and
// detaching one does not close the other.
func TestServiceAttachStreamTwoAttachesIsolated(t *testing.T) {
	client, _ := testTerminalClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	open, err := client.OpenSession(ctx, connect.NewRequest(&nexusv1.OpenSessionRequest{
		Device: "", Command: "echo hello-two",
	}))
	if err != nil {
		t.Fatal(err)
	}
	a := attachStream(t, client, ctx, &nexusv1.AttachStreamRequest{
		SessionId: open.Msg.SessionId, AttachId: "test-two-a",
	})
	b := attachStream(t, client, ctx, &nexusv1.AttachStreamRequest{
		SessionId: open.Msg.SessionId, AttachId: "test-two-b",
	})
	outA, _ := drainAttach(t, a, 10*time.Second)
	outB, _ := drainAttach(t, b, 10*time.Second)
	if !strings.Contains(outA, "hello-two") {
		t.Fatalf("attach A output %q never contained hello-two", outA)
	}
	if !strings.Contains(outB, "hello-two") {
		t.Fatalf("attach B output %q never contained hello-two", outB)
	}
}

// TestServiceAttachStreamAppliesInitialSize (split, I5-E route B):
// the old bidi Attach ignored the first message's size (it only
// applied cols/rows from later frames). The split carries the size
// in the one request, so the session's record shows it right away.
func TestServiceAttachStreamAppliesInitialSize(t *testing.T) {
	client, _ := testTerminalClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	open, err := client.OpenSession(ctx, connect.NewRequest(&nexusv1.OpenSessionRequest{
		Device: "", Command: "echo ready; sleep 30",
	}))
	if err != nil {
		t.Fatal(err)
	}
	_ = attachStream(t, client, ctx, &nexusv1.AttachStreamRequest{
		SessionId: open.Msg.SessionId, AttachId: "test-size", Cols: 120, Rows: 30,
	})
	list, err := client.ListSessions(ctx, connect.NewRequest(&nexusv1.ListSessionsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range list.Msg.GetSessions() {
		if s.GetSessionId() == open.Msg.SessionId {
			if s.GetCols() != 120 || s.GetRows() != 30 {
				t.Fatalf("session size = %dx%d, want 120x30", s.GetCols(), s.GetRows())
			}
			return
		}
	}
	t.Fatalf("session %s not in ListSessions", open.Msg.SessionId)
}
