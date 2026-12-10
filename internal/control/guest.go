package control

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/routing"
	"github.com/medivhc/nexus-go/internal/share"
)

// GuestHandler is the loopback HTTP guest surface (R73/R78/R160):
// the browser-facing side of shares and the VNC viewer proxy. It
// serves only the guest's own daemon loopback — a guest browser
// reaches its own daemon, and the bytes cross the network over
// Nexus (DialService / the origin's ShareService), never over a
// plaintext bridge. The share token in the URL is the capability;
// no loopback token is needed on guest paths. The owner path
// (/vnc/ws without a share token) requires the loopback token.
//
// Paths:
//
//	/share/<token>/            kind dispatch (see serveShare)
//	/share/<token>/f/<rel...>  file download (one use per GET)
//	/vnc/ws?service=<name>[&share=<token>|&token=<loopback>]
//	                            RFB over WebSocket (R78)
type GuestHandler struct {
	Shares *ShareService
	Engine *routing.Engine
	// LoopbackToken returns the daemon's current R158 loopback
	// token (owner mode for /vnc/ws). Nil means owner mode is off.
	LoopbackToken func() string
	// Logger is the daemon's (redacting) logger for VNC pump
	// diagnostics: filter errors and pump close reasons. Nil
	// means silent. Round 5 had zero daemon-side evidence of a
	// guest failure — the only trace was the VNC server's log —
	// so the pump logs its one filter error and its one close
	// line per connection, and nothing per frame.
	Logger *log.Logger

	mu       sync.Mutex
	sessions map[string]map[string]time.Time // token -> session id -> last seen
}

func (g *GuestHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasPrefix(r.URL.Path, "/vnc/ws"):
		g.serveVNCWS(w, r)
	case strings.HasPrefix(r.URL.Path, "/share/"):
		g.serveShare(w, r)
	default:
		http.NotFound(w, r)
	}
}

// --- share dispatch ---

func (g *GuestHandler) serveShare(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/share/")
	token, tail, _ := strings.Cut(rest, "/")
	if token == "" {
		http.NotFound(w, r)
		return
	}
	res, err := g.Shares.resolveAnywhere(r.Context(), token, true)
	if err != nil {
		// Unknown, expired, exhausted, revoked: all 404.
		http.NotFound(w, r)
		return
	}
	sh := res.share
	if res.remote {
		sh = protoToShare(res.remoteResolve.GetShare())
	}
	switch sh.Kind {
	case share.KindFile:
		if strings.HasPrefix(tail, "f/") {
			g.serveFileDownload(w, r, token, res, sh, strings.TrimPrefix(tail, "f/"))
			return
		}
		http.Redirect(w, r, "/#/share/"+token, http.StatusFound)
	case share.KindHTTP:
		g.serveHTTPProxy(w, r, token, res, sh, tail)
	case share.KindTCP:
		if share.IsVNCService(sh.Target) {
			http.Redirect(w, r, "/#/desktop?share="+token+"&service="+sh.Target, http.StatusFound)
			return
		}
		http.Redirect(w, r, "/#/share/"+token, http.StatusFound)
	default: // terminal and anything else: the share page explains
		http.Redirect(w, r, "/#/share/"+token, http.StatusFound)
	}
}

// serveFileDownload serves one file download: one use per GET, then
// the bytes (local disk, or chunked from the origin).
func (g *GuestHandler) serveFileDownload(w http.ResponseWriter, r *http.Request, token string, res *resolvedShare, sh *share.Share, rel string) {
	if _, err := g.Shares.consumeAnywhere(r.Context(), token); err != nil {
		http.NotFound(w, r)
		return
	}
	path, err := share.ResolveRel(sh.Target, rel)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if res.remote {
		g.serveRemoteFile(w, r, res, token, rel)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.IsDir() {
		http.NotFound(w, r)
		return
	}
	http.ServeContent(w, r, fi.Name(), fi.ModTime(), f)
}

func (g *GuestHandler) serveRemoteFile(w http.ResponseWriter, r *http.Request, res *resolvedShare, token, rel string) {
	// Only an open-ended Range is honoured remotely; anything else
	// serves the whole file from the start.
	var offset int64
	if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=") {
		rest := strings.TrimPrefix(rng, "bytes=")
		if i := strings.Index(rest, "-"); i > 0 {
			if n, err := strconv.ParseInt(rest[:i], 10, 64); err == nil && n >= 0 {
				offset = n
			}
		}
	}
	ctx := r.Context()
	// First chunk learns the total size.
	first, err := g.fetchRemoteChunk(ctx, res, token, rel, offset, share.MaxChunk)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Length", strconv.FormatInt(first.TotalSize-offset, 10))
	if offset > 0 {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, first.TotalSize-1, first.TotalSize))
		w.WriteHeader(http.StatusPartialContent)
	}
	if _, err := w.Write(first.Data); err != nil {
		return
	}
	off := offset + int64(len(first.Data))
	for off < first.TotalSize {
		chunk, err := g.fetchRemoteChunk(ctx, res, token, rel, off, share.MaxChunk)
		if err != nil || len(chunk.Data) == 0 {
			return
		}
		if _, err := w.Write(chunk.Data); err != nil {
			return
		}
		off += int64(len(chunk.Data))
	}
}

func (g *GuestHandler) fetchRemoteChunk(ctx context.Context, res *resolvedShare, token, rel string, offset, length int64) (*nexusv1.FetchShareFileChunkResponse, error) {
	pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return g.Shares.Remote.FetchShareFileChunk(pctx, res.peer, token, rel, offset, length)
}

// --- http share proxy ---

// serveHTTPProxy proxies a web-service share (R73): the guest
// browser talks to its own daemon, which dials the service through
// Nexus. Read-only shares allow GET/HEAD/OPTIONS only. One use is
// consumed per guest session (a random session id in a cookie, kept
// server-side; a client without cookies consumes per request —
// curl without -b is the honest case of that).
func (g *GuestHandler) serveHTTPProxy(w http.ResponseWriter, r *http.Request, token string, res *resolvedShare, sh *share.Share, tail string) {
	if sh.ReadOnly && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
		http.Error(w, "read-only share: GET/HEAD only", http.StatusForbidden)
		return
	}
	if !g.consumeSession(r, w, token) {
		http.NotFound(w, r)
		return
	}
	conn, err := g.Shares.dialShareTarget(r.Context(), sh)
	if err != nil {
		http.Error(w, "service unreachable: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer conn.Close()
	// Forward the request over the service stream, then copy the
	// response back. The backend sees its own path (the /share/
	// prefix is stripped) and the service name as Host; the guest
	// session cookie and any loopback token never leave this daemon.
	fwd := r.Clone(r.Context())
	fwd.URL = &url.URL{Path: "/" + tail, RawQuery: r.URL.RawQuery}
	fwd.RequestURI = ""
	fwd.Host = sh.Target
	// The guest session cookie never leaves this daemon; the
	// backend's own cookies (its app session) pass through.
	var keep []string
	for _, c := range fwd.Cookies() {
		if c.Name != "nexus-share-session" {
			keep = append(keep, c.String())
		}
	}
	fwd.Header.Del("Cookie")
	for _, cs := range keep {
		fwd.Header.Add("Cookie", cs)
	}
	fwd.Header.Del("X-Nexus-Loopback-Token")
	if err := fwd.Write(conn); err != nil {
		http.Error(w, "write to service: "+err.Error(), http.StatusBadGateway)
		return
	}
	// The response is copied verbatim (status line, headers, body).
	// ReadResponse wraps the same buffered reader, so body bytes
	// the reader prefetched are not lost.
	resp, err := http.ReadResponse(bufio.NewReader(conn), fwd)
	if err != nil {
		http.Error(w, "read from service: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// consumeSession consumes one use per guest session for http shares.
// It returns false when the share cannot be used (expired,
// exhausted, revoked — all 404 upstream).
func (g *GuestHandler) consumeSession(r *http.Request, w http.ResponseWriter, token string) bool {
	cookie, _ := r.Cookie("nexus-share-session")
	g.mu.Lock()
	if g.sessions == nil {
		g.sessions = map[string]map[string]time.Time{}
	}
	if cookie != nil {
		if byToken, ok := g.sessions[token]; ok {
			if _, ok := byToken[cookie.Value]; ok {
				byToken[cookie.Value] = time.Now()
				g.mu.Unlock()
				return true
			}
		}
	}
	g.mu.Unlock()
	if _, err := g.Shares.consumeAnywhere(r.Context(), token); err != nil {
		return false
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return true // consumed, but no session cookie: next request consumes again
	}
	id := hex.EncodeToString(b[:])
	g.mu.Lock()
	if g.sessions[token] == nil {
		g.sessions[token] = map[string]time.Time{}
	}
	g.sessions[token][id] = time.Now()
	g.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: "nexus-share-session", Value: id, Path: "/share/" + token,
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	return true
}

// --- VNC viewer proxy (R78) ---

// serveVNCWS proxies RFB over WebSocket: the browser (noVNC) talks
// to its own daemon, which dials the VNC service through Nexus.
// Owner mode (?token=<loopback>) is read-write; share mode
// (?share=<token>) consumes one use at the origin and enforces the
// share's read-only filter (RFB-aware for VNC).
func (g *GuestHandler) serveVNCWS(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	service := r.URL.Query().Get("service")
	if service == "" {
		http.Error(w, "service is required", http.StatusBadRequest)
		return
	}
	var pump *sharePump
	if token := r.URL.Query().Get("share"); token != "" {
		res, err := g.Shares.resolveAnywhere(ctx, token, true)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		sh := res.share
		if res.remote {
			sh = protoToShare(res.remoteResolve.GetShare())
		}
		if sh.Kind != share.KindTCP || !share.IsVNCService(sh.Target) {
			http.Error(w, "share is not a VNC share", http.StatusBadRequest)
			return
		}
		// The requested service must be the shared one (compare
		// resolved full names, so "vnc" matches
		// "vnc.<device>.internal" and "desktop-xc" matches
		// "desktop-xc.<device>.internal").
		if !sameService(ctx, g.Engine, service, sh.Target) {
			http.Error(w, "service does not match the share", http.StatusForbidden)
			return
		}
		if _, err := g.Shares.consumeAnywhere(ctx, token); err != nil {
			http.NotFound(w, r)
			return
		}
		pump = newSharePumpAuth(sh, g.daemonVNCPassword(sh.Target))
	} else {
		// Owner mode: the loopback token gates it.
		if g.LoopbackToken == nil || subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("token")), []byte(g.LoopbackToken())) != 1 {
			http.Error(w, "missing or invalid loopback token", http.StatusUnauthorized)
			return
		}
		pump = newSharePump(&share.Share{Kind: share.KindTCP, Target: service, ReadOnly: false})
	}
	conn, err := g.dialVNCService(ctx, service)
	if err != nil {
		http.Error(w, "dial service: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer conn.Close()
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: []string{"*"}})
	if err != nil {
		return
	}
	defer ws.Close(websocket.StatusNormalClosure, "")
	g.pumpWS(ctx, ws, conn, pump, service)
}

func (g *GuestHandler) dialVNCService(ctx context.Context, service string) (io.ReadWriteCloser, error) {
	res, err := g.Engine.Resolve(service)
	if err != nil {
		return nil, err
	}
	return g.Engine.DialService(ctx, service, res.Service.Port, "tcp")
}

// daemonVNCPassword returns this daemon's VNC password for
// daemon-side guest auth (I5-E route B round 3), or nil when the
// filter must stay plain. It is non-nil only when this daemon
// hosts the service — the password file lives on the hosting
// machine, so a remote service can never be answered from here —
// and the local password file reads. Nil is the safe fallback:
// the plain filter fails closed on VeNCrypt, as before, and the
// guest simply cannot connect. The password never leaves this
// daemon: it is only used to compute DES responses inside the
// filter.
func (g *GuestHandler) daemonVNCPassword(service string) []byte {
	if g.Engine == nil {
		return nil
	}
	res, err := g.Engine.Resolve(service)
	if err != nil || res.Device.PeerID != g.Engine.Self {
		return nil
	}
	pw, err := share.LoadHostVNCPassword()
	if err != nil {
		return nil
	}
	return pw
}

// pumpWS copies WebSocket binary messages <-> conn, applying the
// pump's read-only filter. It returns when either side ends.
// pumpWS pumps a browser websocket against a VNC service conn
// through the read-only filter. Either pump goroutine can write
// to either sink (one filter feed can produce output in both
// directions, see share.RFBOut); the two writes go through
// pump.forward, which serialises them on the pump's wmu. It
// returns on ctx.Done or the first error; the caller then closes
// ws and conn, which unblocks both goroutines' Reads. A forward
// still in flight at return races the ws close the same way the
// downstream goroutine's ws.Write already did (coder's writeMu
// serialises the two writers; a Write racing Close fails cleanly).
//
// Diagnostics (round 5): a filter error is logged with the
// direction and the filter's state, and the pump's close is logged
// with the side that ended it — one line per connection, nothing
// per frame. Without these lines the round-5 failure (the filter
// refusing the ClientFence) left no daemon-side trace at all.
func (g *GuestHandler) pumpWS(ctx context.Context, ws *websocket.Conn, conn io.ReadWriteCloser, pump *sharePump, service string) {
	errCh := make(chan error, 2)
	sendWS := func(b []byte) error { return ws.Write(ctx, websocket.MessageBinary, b) }
	logf := func(format string, args ...any) {
		if g.Logger != nil {
			g.Logger.Printf("vnc pump %s: "+format, append([]any{service}, args...)...)
		}
	}
	go func() {
		for {
			_, msg, err := ws.Read(ctx)
			if err != nil {
				errCh <- fmt.Errorf("ws read: %w", err)
				return
			}
			out, ferr := pump.filterUp(msg)
			if ferr != nil {
				logf("filter error (client->server, state %s): %v", pump.filterState(), ferr)
				errCh <- fmt.Errorf("filter up: %w", ferr)
				return
			}
			if werr := pump.forward(out, conn, sendWS); werr != nil {
				errCh <- fmt.Errorf("forward up: %w", werr)
				return
			}
		}
	}()
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				out, ferr := pump.filterDown(buf[:n])
				if ferr != nil {
					logf("filter error (server->client, state %s): %v", pump.filterState(), ferr)
					errCh <- fmt.Errorf("filter down: %w", ferr)
					return
				}
				if werr := pump.forward(out, conn, sendWS); werr != nil {
					errCh <- fmt.Errorf("forward down: %w", werr)
					return
				}
			}
			if err != nil {
				errCh <- fmt.Errorf("conn read: %w", err)
				return
			}
		}
	}()
	select {
	case <-ctx.Done():
		logf("closing: context done")
	case err := <-errCh:
		logf("closing: %v", err)
	}
}

// sameService reports whether two service names resolve to the same
// published service (short vs full names).
func sameService(ctx context.Context, engine *routing.Engine, a, b string) bool {
	if a == b {
		return true
	}
	ra, errA := engine.Resolve(a)
	rb, errB := engine.Resolve(b)
	if errA != nil || errB != nil {
		return false
	}
	return ra.Service.Name == rb.Service.Name
}
