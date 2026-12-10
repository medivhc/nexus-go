package webnode

import (
	"bufio"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

// testTarget is a real HTTP app behind the proxy: echo, SSE,
// big chunked body, and a websocket echo — the R114/R115 shapes.
func testTarget(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Backend sets a cross-service cookie with persistence
		// attributes; the proxy must rewrite it (R71).
		http.SetCookie(w, &http.Cookie{
			Name: "app-session", Value: "backend-value", Path: "/",
			Domain: "example.com", MaxAge: 3600, Secure: true,
		})
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "echo cookie=%q body=%q path=%s", r.Header.Get("Cookie"), string(body), r.URL.Path)
	})
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		fl, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "no flush", 500)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		for i := 0; i < 3; i++ {
			fmt.Fprintf(w, "data: event-%d\n\n", i)
			fl.Flush()
			time.Sleep(50 * time.Millisecond)
		}
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		fl, _ := w.(http.Flusher)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		chunk := strings.Repeat("x", 64*1024)
		for i := 0; i < 80; i++ { // 5 MiB
			_, _ = io.WriteString(w, chunk)
			if fl != nil {
				fl.Flush()
			}
		}
	})
	mux.HandleFunc("/ws", websocket.Handler(func(ws *websocket.Conn) {
		defer ws.Close()
		var msg string
		for {
			if err := websocket.Message.Receive(ws, &msg); err != nil {
				return
			}
			if err := websocket.Message.Send(ws, "echo:"+msg); err != nil {
				return
			}
		}
	}).ServeHTTP)
	return httptest.NewServer(mux)
}

func proxyTestHandler(t *testing.T, target *httptest.Server) *Handler {
	t.Helper()
	targetAddr := strings.TrimPrefix(target.URL, "http://")
	_, port, err := net.SplitHostPort(targetAddr)
	if err != nil {
		t.Fatalf("target addr: %v", err)
	}
	var portInt int
	if _, err := fmt.Sscanf(port, "%d", &portInt); err != nil {
		t.Fatalf("target port: %v", err)
	}
	dir := t.TempDir()
	h, err := New(Config{
		Dir:           dir,
		ValidLoopback: func(tok string) bool { return tok == "loopback-token" },
		ResolveService: func(ctx context.Context, name string) (ServiceInfo, error) {
			if name == "demo" || name == "demo.testbox.internal" {
				return ServiceInfo{Name: "demo.testbox.internal", Device: "testbox", Proto: "http", Port: portInt}, nil
			}
			return ServiceInfo{}, fmt.Errorf("unknown service %q", name)
		},
		DialService: func(ctx context.Context, name string, port int, proto string) (io.ReadWriteCloser, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return h
}

func TestProxyBootstrapCookieAndRewrite(t *testing.T) {
	target := testTarget(t)
	defer target.Close()
	h := proxyTestHandler(t, target)
	srv := httptest.NewServer(h)
	defer srv.Close()

	// Navigation with ?token= mints a session cookie and strips
	// the token from the URL.
	client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Get(srv.URL + "/svc/demo/?token=loopback-token")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("bootstrap: got %d, want 302", resp.StatusCode)
	}
	var sessCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == SessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatalf("no session cookie set: %v", resp.Header)
	}
	if sessCookie.Path != "/svc/demo/" {
		t.Fatalf("cookie path %q, want /svc/demo/", sessCookie.Path)
	}
	if sessCookie.MaxAge != 0 || !sessCookie.Expires.IsZero() {
		t.Fatalf("cookie is not memory-only: maxage=%d expires=%v", sessCookie.MaxAge, sessCookie.Expires)
	}
	loc := resp.Header.Get("Location")
	if strings.Contains(loc, "token=") {
		t.Fatalf("redirect keeps the token in the URL: %q", loc)
	}

	// With the cookie, the proxied app answers, its Set-Cookie is
	// rewritten to this service's scope, and the browser's cookies
	// never reach the backend.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/svc/demo/hello", nil)
	req.AddCookie(sessCookie)
	req.AddCookie(&http.Cookie{Name: "other-service", Value: "leak-me"})
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("proxied get: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("proxied get: %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), `cookie=""`) {
		t.Fatalf("backend saw browser cookies: %s", body)
	}
	if !strings.Contains(string(body), "path=/hello") {
		t.Fatalf("path not forwarded: %s", body)
	}
	var appCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "app-session" {
			appCookie = c
		}
	}
	if appCookie == nil {
		t.Fatal("backend Set-Cookie was dropped")
	}
	if appCookie.Domain != "" || appCookie.Secure || appCookie.MaxAge != 0 || !appCookie.Expires.IsZero() {
		t.Fatalf("cookie not rewritten to memory-only: %+v", appCookie)
	}
	if appCookie.Path != "/svc/demo/" {
		t.Fatalf("cookie path %q, want /svc/demo/", appCookie.Path)
	}

	// Without any credential the proxy refuses.
	resp, err = client.Get(srv.URL + "/svc/demo/")
	if err != nil {
		t.Fatalf("anon get: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anon: got %d, want 401", resp.StatusCode)
	}
	// Unknown service is a 502, not a hang.
	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/svc/nope/", nil)
	req.AddCookie(sessCookie)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("unknown get: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("unknown: got %d, want 502", resp.StatusCode)
	}
}

func TestProxySSEStreamsIncrementally(t *testing.T) {
	target := testTarget(t)
	defer target.Close()
	h := proxyTestHandler(t, target)
	srv := httptest.NewServer(h)
	defer srv.Close()

	sess, err := h.Mint("loopback")
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/svc/demo/sse", nil)
	req.Header.Set(SessionTokenHeader, sess.Token)
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("sse get: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sse: %d", resp.StatusCode)
	}
	// R115: the first event must arrive well before the stream
	// ends (the backend spaces events 50ms apart).
	br := bufio.NewReader(resp.Body)
	first := make(chan string, 1)
	go func() {
		line, _ := br.ReadString('\n')
		first <- line
	}()
	select {
	case line := <-first:
		if !strings.Contains(line, "event-0") {
			t.Fatalf("first SSE line: %q", line)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first SSE event did not arrive incrementally")
	}
	rest, _ := io.ReadAll(br)
	if !strings.Contains(string(rest), "event-2") {
		t.Fatalf("SSE tail missing event-2: %q", rest)
	}
}

func TestProxyBigFileStreamsIncrementally(t *testing.T) {
	target := testTarget(t)
	defer target.Close()
	h := proxyTestHandler(t, target)
	srv := httptest.NewServer(h)
	defer srv.Close()

	sess, _ := h.Mint("loopback")
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/svc/demo/big", nil)
	req.Header.Set(SessionTokenHeader, sess.Token)
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("big get: %v", err)
	}
	defer resp.Body.Close()
	// First bytes must arrive before the whole 5 MiB is read.
	head := make([]byte, 1024)
	if _, err := io.ReadFull(resp.Body, head); err != nil {
		t.Fatalf("first 1 KiB: %v", err)
	}
	hash := sha256.New()
	hash.Write(head)
	n, err := io.Copy(hash, resp.Body)
	if err != nil {
		t.Fatalf("copy rest: %v", err)
	}
	if n+1024 != 5*1024*1024 {
		t.Fatalf("total bytes %d, want %d", n+1024, 5*1024*1024)
	}
	want := sha256.Sum256([]byte(strings.Repeat("x", 5*1024*1024)))
	if fmt.Sprintf("%x", hash.Sum(nil)) != fmt.Sprintf("%x", want) {
		t.Fatal("big file hash mismatch")
	}
}

func TestProxyWebSocketEcho(t *testing.T) {
	target := testTarget(t)
	defer target.Close()
	h := proxyTestHandler(t, target)
	srv := httptest.NewServer(h)
	defer srv.Close()

	sess, _ := h.Mint("loopback")
	origin := srv.URL
	cfg, err := websocket.NewConfig(strings.Replace(srv.URL, "http://", "ws://", 1)+"/svc/demo/ws", origin)
	if err != nil {
		t.Fatalf("ws config: %v", err)
	}
	cfg.Header.Set("Cookie", SessionCookieName+"="+sess.Token)
	ws, err := websocket.DialConfig(cfg)
	if err != nil {
		t.Fatalf("ws dial through proxy: %v", err)
	}
	defer ws.Close()
	if err := websocket.Message.Send(ws, "hello"); err != nil {
		t.Fatalf("ws send: %v", err)
	}
	var msg string
	ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err := websocket.Message.Receive(ws, &msg); err != nil {
		t.Fatalf("ws receive: %v", err)
	}
	if msg != "echo:hello" {
		t.Fatalf("ws echo: %q, want echo:hello", msg)
	}
}
