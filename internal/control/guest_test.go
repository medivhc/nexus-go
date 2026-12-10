package control

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/coder/websocket"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/share"
)

// lockedBuf is a byte buffer whose Write and String serialise: the
// pump's two goroutines can log concurrently, and the test reads the
// captured log after the pump returns.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func testGuestHandler(t *testing.T, svc *ShareService) (*GuestHandler, string) {
	t.Helper()
	g := &GuestHandler{
		Shares:        svc,
		Engine:        svc.engine,
		LoopbackToken: func() string { return "test-loopback-token" },
	}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	return g, srv.URL
}

func TestGuestFileDownload(t *testing.T) {
	svc, _, _ := testShareService(t)
	_, base := testGuestHandler(t, svc)
	ctx := context.Background()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "hello.txt"), []byte("hello guest"), 0o644); err != nil {
		t.Fatal(err)
	}
	created, err := svc.CreateShare(ctx, connect.NewRequest(&nexusv1.CreateShareRequest{
		Kind: "file", Target: root, TtlSeconds: 3600, MaxUses: 1,
	}))
	if err != nil {
		t.Fatal(err)
	}
	token := created.Msg.Token
	// First download works.
	resp, err := http.Get(base + "/share/" + token + "/f/hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello guest" {
		t.Fatalf("download = %d %q, want 200 hello guest", resp.StatusCode, body)
	}
	// The single use is spent: the second download is 404.
	resp2, err := http.Get(base + "/share/" + token + "/f/hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != 404 {
		t.Fatalf("second download = %d, want 404 (use exhausted)", resp2.StatusCode)
	}
	// An unknown token is 404 too (indistinguishable).
	resp3, err := http.Get(base + "/share/sh_00000000000000000000000000000000/f/hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != 404 {
		t.Fatalf("unknown token = %d, want 404", resp3.StatusCode)
	}
	// The bare share URL redirects to the console share page.
	client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	created2, err := svc.CreateShare(ctx, connect.NewRequest(&nexusv1.CreateShareRequest{
		Kind: "file", Target: root, TtlSeconds: 3600, MaxUses: 0,
	}))
	if err != nil {
		t.Fatal(err)
	}
	resp4, err := client.Get(base + "/share/" + created2.Msg.Token + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp4.Body.Close()
	if resp4.StatusCode != 302 || !strings.Contains(resp4.Header.Get("Location"), "/#/share/") {
		t.Fatalf("bare share = %d %q, want a redirect to /#/share/", resp4.StatusCode, resp4.Header.Get("Location"))
	}
}

// fakeRFBServer is a minimal VNC server for the WS proxy test: it
// speaks the None-auth handshake, then records the typed client
// messages it receives and answers FramebufferUpdateRequest with a
// one-byte fake update.
type fakeRFBServer struct {
	t        *testing.T
	ln       net.Listener
	received chan byte // type byte of each typed client message
}

func newFakeRFBServer(t *testing.T) *fakeRFBServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeRFBServer{t: t, ln: ln, received: make(chan byte, 16)}
	go s.serve()
	return s
}

func (s *fakeRFBServer) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *fakeRFBServer) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 4096)
	// Client version (12).
	if _, err := io.ReadFull(c, buf[:12]); err != nil {
		return
	}
	if string(buf[:12]) != "RFB 003.008\n" {
		return
	}
	// Server security list: 1 type, None.
	if _, err := c.Write([]byte{0x01, 0x01}); err != nil {
		return
	}
	// Client selection (1).
	if _, err := io.ReadFull(c, buf[:1]); err != nil {
		return
	}
	// SecurityResult OK.
	if _, err := c.Write([]byte{0x00, 0x00, 0x00, 0x00}); err != nil {
		return
	}
	// ClientInit (1).
	if _, err := io.ReadFull(c, buf[:1]); err != nil {
		return
	}
	// ServerInit: 24 fixed + 4-byte name length + name.
	init := make([]byte, 28)
	binary.BigEndian.PutUint32(init[24:28], 4)
	init = append(init, []byte("test")...)
	if _, err := c.Write(init); err != nil {
		return
	}
	// Typed messages: read type byte, then the fixed rest.
	for {
		if _, err := io.ReadFull(c, buf[:1]); err != nil {
			return
		}
		typ := buf[0]
		var rest int
		switch typ {
		case 0:
			rest = 19
		case 2:
			if _, err := io.ReadFull(c, buf[1:4]); err != nil {
				return
			}
			rest = 4 * int(binary.BigEndian.Uint16(buf[2:4]))
			// Already read 3 of the 4 header bytes (type + pad +
			// 2 count); the loop below reads the encodings.
			if rest > 0 {
				if _, err := io.ReadFull(c, buf[:rest]); err != nil {
					return
				}
			}
			s.received <- typ
			continue
		case 3:
			rest = 9
		case 4:
			rest = 7
		case 5:
			rest = 5
		case 6:
			if _, err := io.ReadFull(c, buf[1:8]); err != nil {
				return
			}
			rest = int(binary.BigEndian.Uint32(buf[4:8]))
			if rest > 0 {
				if _, err := io.ReadFull(c, buf[:rest]); err != nil {
					return
				}
			}
			s.received <- typ
			continue
		default:
			return
		}
		if rest > 0 {
			if _, err := io.ReadFull(c, buf[:rest]); err != nil {
				return
			}
		}
		s.received <- typ
		if typ == 3 {
			// Fake framebuffer update: message type 0, 1 rect.
			_, _ = c.Write([]byte{0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00})
		}
	}
}

func TestGuestVNCWSReadOnly(t *testing.T) {
	svc, e, _ := testShareService(t)
	// Publish the fake VNC server as vnc (replace the echo listener
	// from testShareService: republish on the fake's port).
	fake := newFakeRFBServer(t)
	defer fake.ln.Close()
	_ = e
	// The test engine already published vnc on the echo listener's
	// port; publish the fake under a second name is not possible
	// (same service name). Instead rebuild: revoke + republish.
	ctx := context.Background()
	if err := e.RevokeService("vnc.xc-pc-linux.internal"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	// Re-publish requires a probeable port: the fake answers TCP
	// connects, which is the whole tcp probe.
	if err := e.Publish(core.Service{
		Name: "vnc.xc-pc-linux.internal", Device: "xc-pc-linux",
		Proto: "tcp", Port: fake.ln.Addr().(*net.TCPAddr).Port,
	}); err != nil {
		t.Fatalf("publish fake vnc: %v", err)
	}
	_, base := testGuestHandler(t, svc)
	created, err := svc.CreateShare(ctx, connect.NewRequest(&nexusv1.CreateShareRequest{
		Kind: "tcp", Target: "vnc", TtlSeconds: 3600, MaxUses: 0,
	}))
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}
	wsURL := strings.Replace(base, "http://", "ws://", 1) +
		"/vnc/ws?service=vnc.xc-pc-linux.internal&share=" + created.Msg.Token
	ws, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer ws.Close(websocket.StatusNormalClosure, "")
	// Drive the RFB handshake through the proxy.
	writeWS := func(b []byte) {
		t.Helper()
		if err := ws.Write(ctx, websocket.MessageBinary, b); err != nil {
			t.Fatalf("ws write: %v", err)
		}
	}
	readWS := func() []byte {
		t.Helper()
		_, b, err := ws.Read(ctx)
		if err != nil {
			t.Fatalf("ws read: %v", err)
		}
		return b
	}
	writeWS([]byte("RFB 003.008\n"))
	// Security list: 1 type, None (2 bytes).
	if got := readWS(); len(got) != 2 || got[0] != 0x01 || got[1] != 0x01 {
		t.Fatalf("security list = %x, want 0101", got)
	}
	writeWS([]byte{0x01}) // select None
	// SecurityResult OK (4 bytes).
	if got := readWS(); len(got) != 4 {
		t.Fatalf("security result = %x, want 4 bytes", got)
	}
	writeWS([]byte{0x01}) // ClientInit (shared)
	// ServerInit (24 fixed + 4 length + 4 name = 32 bytes).
	if got := readWS(); len(got) != 32 {
		t.Fatalf("server init = %d bytes, want 32", len(got))
	}
	// Typed: SetPixelFormat (allowed) + KeyEvent (dropped) +
	// FramebufferUpdateRequest (allowed).
	writeWS(make([]byte, 20))
	writeWS([]byte{0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x61})
	writeWS([]byte{0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	// The fake answers the FUR with a framebuffer update.
	_ = readWS()
	// The fake must have seen types 0 and 3, never 4.
	seen := map[byte]bool{}
	deadline := time.Now().Add(5 * time.Second)
	for len(seen) < 2 && time.Now().Before(deadline) {
		select {
		case typ := <-fake.received:
			seen[typ] = true
		case <-time.After(100 * time.Millisecond):
		}
	}
	if seen[4] {
		t.Fatal("fake VNC server received a KeyEvent through a read-only share")
	}
	if !seen[0] || !seen[3] {
		t.Fatalf("fake VNC server saw types %v, want 0 and 3", seen)
	}
	// A wrong share token is refused before the upgrade.
	wsURL2 := strings.Replace(base, "http://", "ws://", 1) +
		"/vnc/ws?service=vnc.xc-pc-linux.internal&share=sh_00000000000000000000000000000000"
	if _, _, err := websocket.Dial(ctx, wsURL2, nil); err == nil {
		t.Fatal("dial with an unknown share token must fail")
	}
}

// TestGuestVNCPumpLogsFilterError pins the round-5 diagnostics: when
// the filter refuses a client message, the pump logs the direction
// and the filter's state, then logs exactly one close line. Without
// these lines the round-5 failure (the filter refusing the
// ClientFence) left no daemon-side trace at all, and nothing per
// frame is logged either.
func TestGuestVNCPumpLogsFilterError(t *testing.T) {
	fake := newFakeRFBServer(t)
	defer fake.ln.Close()
	var logs lockedBuf
	g := &GuestHandler{Logger: log.New(&logs, "", 0)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: []string{"*"}})
		if err != nil {
			return
		}
		defer ws.Close(websocket.StatusNormalClosure, "")
		conn, err := net.Dial("tcp", fake.ln.Addr().String())
		if err != nil {
			return
		}
		defer conn.Close()
		pump := newSharePump(&share.Share{Kind: share.KindTCP, Target: "vnc", ReadOnly: true})
		g.pumpWS(r.Context(), ws, conn, pump, "vnc")
	}))
	defer srv.Close()
	ctx := context.Background()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	defer ws.Close(websocket.StatusNormalClosure, "")
	writeWS := func(b []byte) {
		t.Helper()
		if err := ws.Write(ctx, websocket.MessageBinary, b); err != nil {
			t.Fatalf("ws write %x: %v", b, err)
		}
	}
	readWS := func() []byte {
		t.Helper()
		_, b, err := ws.Read(ctx)
		if err != nil {
			t.Fatalf("ws read: %v", err)
		}
		return b
	}
	// Drive the None-auth handshake so the filter reaches stTyped.
	writeWS([]byte("RFB 003.008\n"))
	if got := readWS(); len(got) != 2 || got[0] != 0x01 || got[1] != 0x01 {
		t.Fatalf("security list = %x, want 0101", got)
	}
	writeWS([]byte{0x01})
	if got := readWS(); len(got) != 4 {
		t.Fatalf("security result = %x, want 4 bytes", got)
	}
	writeWS([]byte{0x01})
	if got := readWS(); len(got) != 32 {
		t.Fatalf("server init = %d bytes, want 32", len(got))
	}
	// An unparsable client message (type 77) makes the filter fail
	// closed; the pump must log it with direction and state.
	writeWS([]byte{77, 0x00})
	readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, _, err := ws.Read(readCtx); err == nil {
		t.Fatal("ws read after the filter error must fail (pump closed the connection)")
	}
	out := logs.String()
	if !strings.Contains(out, "filter error (client->server, state typed)") {
		t.Fatalf("log does not carry the filter error with direction and state:\n%s", out)
	}
	if !strings.Contains(out, "closing:") {
		t.Fatalf("log does not carry the close reason:\n%s", out)
	}
	if got := strings.Count(out, "filter error"); got != 1 {
		t.Fatalf("filter error logged %d times, want 1:\n%s", got, out)
	}
	if got := strings.Count(out, "closing:"); got != 1 {
		t.Fatalf("close logged %d times, want 1:\n%s", got, out)
	}
	if got := len(strings.Split(strings.TrimSpace(out), "\n")); got != 2 {
		t.Fatalf("pump logged %d lines, want 2 (one filter error, one close):\n%s", got, out)
	}
}

func TestGuestHTTPProxyReadOnly(t *testing.T) {
	svc, e, _ := testShareService(t)
	// A tiny HTTP service answering GET /hello.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			fmt.Fprint(w, "posted")
			return
		}
		fmt.Fprintf(w, "hello %s", r.URL.Path)
	}))
	defer backend.Close()
	backendPort := backend.Listener.Addr().(*net.TCPAddr).Port
	if err := e.Publish(core.Service{
		Name: "web.xc-pc-linux.internal", Device: "xc-pc-linux",
		Proto: "http", Port: backendPort,
	}); err != nil {
		t.Fatalf("publish web: %v", err)
	}
	_, base := testGuestHandler(t, svc)
	ctx := context.Background()
	created, err := svc.CreateShare(ctx, connect.NewRequest(&nexusv1.CreateShareRequest{
		Kind: "http", Target: "web", TtlSeconds: 3600, MaxUses: 0,
	}))
	if err != nil {
		t.Fatalf("CreateShare: %v", err)
	}
	token := created.Msg.Token
	resp, err := http.Get(base + "/share/" + token + "/hello")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello /hello" {
		t.Fatalf("proxied GET = %d %q, want 200 hello /hello", resp.StatusCode, body)
	}
	// POST is refused on a read-only share before reaching the backend.
	resp2, err := http.Post(base+"/share/"+token+"/hello", "text/plain", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != 403 {
		t.Fatalf("proxied POST = %d, want 403", resp2.StatusCode)
	}
}
