package webnode

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"strings"
	"time"
)

// Service proxy (R71/R114/R115): GET /svc/<service-name>/path...
// serves a published service's HTTP(S) surface through the daemon's
// loopback listener, over routing.Engine.DialService — the same dial
// path the SOCKS/HTTP entry uses, so remote services arrive over
// QUIC exactly like any other service dial.
//
// Auth: a navigation carries ?token=<loopback-or-session>; the proxy
// mints/validates a session and answers with a per-service session
// cookie (Path=/svc/<name>/, no Max-Age/Expires — memory-only, R71)
// plus a redirect that strips the token from the address bar.
// Subresource requests then authenticate by that cookie; API-style
// callers may use the X-Nexus-Web-Session / X-Nexus-Loopback-Token
// headers instead.
//
//   - WebSocket (R114): an Upgrade request is answered 101 and the
//     two byte streams are copied raw until either side closes.
//   - Streaming (R115): the response body is copied in chunks with
//     a Flush after every chunk — SSE, chunked logs and large
//     files start rendering before the body completes; nothing is
//     buffered whole.
//   - Cookies (R71): the browser's cookies are stripped on the way
//     in (a backend never sees another service's cookies), and the
//     backend's Set-Cookie is rewritten to a session cookie scoped
//     to this service's /svc/<name>/ prefix (Domain/Expires/Max-Age/
//     Secure dropped — Secure would stop the browser sending it back
//     over the loopback http:// origin at all).
//
// Only http/tcp services are proxied: a udp service has no HTTP
// surface to proxy, and the proxy says so (400) instead of hanging.

var hopHeaders = map[string]bool{
	"Connection":          true,
	"Proxy-Connection":    true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

func isWebSocketUpgrade(r *http.Request) bool {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return false
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade")
}

func (h *Handler) handleServiceProxy(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/svc")
	rest = strings.TrimPrefix(rest, "/")
	if rest == "" {
		writeErr(w, http.StatusBadRequest, "usage: /svc/<service-name>/path (service name like code-server.xc-pc-linux.internal, or a short local label)")
		return
	}
	parts := strings.SplitN(rest, "/", 2)
	name := parts[0]
	subPath := "/"
	if len(parts) == 2 {
		subPath = "/" + parts[1]
	}

	// Auth: header session, cookie, or ?token= bootstrap. A valid
	// ?token= sets the per-service session cookie and redirects to
	// the same URL without the token, so the token does not linger
	// in the address bar or history.
	if tok := r.URL.Query().Get("token"); tok != "" {
		sessToken, err := h.sessionFromBootstrapToken(tok)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "missing or invalid token")
			return
		}
		setServiceCookie(w, name, sessToken)
		u := *r.URL
		q := u.Query()
		q.Del("token")
		u.RawQuery = q.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
		return
	}
	if !h.authorize(r) {
		writeErr(w, http.StatusUnauthorized, "missing or invalid session or loopback token")
		return
	}

	if h.cfg.ResolveService == nil || h.cfg.DialService == nil {
		writeErr(w, http.StatusServiceUnavailable, "service proxy is not wired on this daemon")
		return
	}
	svc, err := h.cfg.ResolveService(r.Context(), name)
	if err != nil {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("cannot resolve service %q: %v", name, err))
		return
	}
	if svc.Proto == "udp" {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("service %q is udp; the web proxy only serves http/tcp services", svc.Name))
		return
	}
	if svc.Port == 0 {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("service %q has no known port (its device's registry did not answer); try again when the device is reachable", svc.Name))
		return
	}
	proto := svc.Proto
	if proto == "" {
		proto = "tcp"
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	stream, err := h.cfg.DialService(ctx, svc.Name, svc.Port, proto)
	if err != nil {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("cannot reach service %q: %v", svc.Name, err))
		return
	}
	defer stream.Close()

	// Forward the request over the service stream.
	out, err := http.NewRequestWithContext(r.Context(), r.Method, "http://"+svc.Name+subPath, r.Body)
	if err != nil {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("cannot build proxied request: %v", err))
		return
	}
	if r.URL.RawQuery != "" {
		out.URL.RawQuery = r.URL.RawQuery
	}
	// Preserve the inbound body's length when known; an unknown
	// length stays chunked (Request.Write handles it).
	out.ContentLength = r.ContentLength
	copyHeadersForProxy(out.Header, r.Header)
	out.Header.Del("Cookie") // R71: no browser cookie reaches the backend
	if isWebSocketUpgrade(r) {
		// copyHeadersForProxy strips hop-by-hop headers, which
		// includes Upgrade/Connection — but a websocket upgrade
		// IS those two headers. Restore them for the backend.
		out.Header.Set("Upgrade", "websocket")
		out.Header.Set("Connection", "Upgrade")
	}
	out.Host = svc.Name
	out.RequestURI = ""
	if err := out.Write(stream); err != nil {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("cannot write proxied request: %v", err))
		return
	}
	br := bufio.NewReader(stream)
	resp, err := http.ReadResponse(br, out)
	if err != nil {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("cannot read service response: %v", err))
		return
	}
	defer resp.Body.Close()

	if isWebSocketUpgrade(r) && resp.StatusCode == http.StatusSwitchingProtocols {
		h.proxyWebSocket(w, r, resp, br, stream)
		return
	}

	// Rewrite Set-Cookie: session-only, scoped to this service.
	// copyHeadersForProxy skips Set-Cookie (it is re-added
	// rewritten here); the raw backend values never reach the
	// browser.
	copyHeadersForProxy(w.Header(), resp.Header)
	w.Header().Del("Set-Cookie")
	for _, c := range resp.Cookies() {
		w.Header().Add("Set-Cookie", rewriteServiceCookie(c, name))
	}
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush() // R115: stream, never buffer whole
			}
		}
		if err != nil {
			return
		}
	}
}

// sessionFromBootstrapToken turns a ?token= value into a web
// session token: a live session token passes through; a loopback
// token mints a fresh session (the console bootstrap, R28).
func (h *Handler) sessionFromBootstrapToken(tok string) (string, error) {
	if h.ValidateSession(tok) {
		return tok, nil
	}
	if tok != "" && h.cfg.ValidLoopback(tok) {
		s, err := h.Mint("loopback")
		if err != nil {
			return "", err
		}
		return s.Token, nil
	}
	return "", fmt.Errorf("invalid token")
}

func setServiceCookie(w http.ResponseWriter, service, token string) {
	c := &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/svc/" + service + "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		// No Max-Age, no Expires: a session cookie — memory only.
	}
	http.SetCookie(w, c)
}

// rewriteServiceCookie scopes a backend cookie to one service and
// makes it memory-only (R71).
func rewriteServiceCookie(c *http.Cookie, service string) string {
	nc := *c
	nc.Domain = ""
	nc.Expires = time.Time{}
	nc.MaxAge = 0
	nc.Secure = false
	nc.Path = "/svc/" + service + "/"
	nc.HttpOnly = true
	if nc.SameSite == 0 {
		nc.SameSite = http.SameSiteLaxMode
	}
	return nc.String()
}

func copyHeadersForProxy(dst, src http.Header) {
	for k, vs := range src {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		if hopHeaders[ck] || ck == "Set-Cookie" {
			continue
		}
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

// proxyWebSocket completes a 101 upgrade: the 101 headers go out,
// then the client connection and the service stream are copied raw
// in both directions until either side closes (R114).
//
// NOTE: http.ReadResponse returns an empty Body for 101 (no body
// is allowed for 1xx by the transfer rules), so the service->client
// copy reads from br — the bufio.Reader over the stream, which holds
// any bytes buffered past the headers plus all later frames. Reading
// resp.Body here would EOF immediately and drop the connection.
func (h *Handler) proxyWebSocket(w http.ResponseWriter, r *http.Request, resp *http.Response, br *bufio.Reader, stream io.ReadWriteCloser) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "websocket upgrade needs a hijackable connection")
		return
	}
	for k, vs := range resp.Header {
		if hopHeaders[textproto.CanonicalMIMEHeaderKey(k)] {
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("Connection", "Upgrade")
	w.Header().Set("Upgrade", "websocket")
	w.WriteHeader(http.StatusSwitchingProtocols)
	conn, bufrw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	// Push the 101 out now: the copy goroutines below buffer
	// through bufrw, and a delayed 101 would stall the handshake.
	_ = bufrw.Flush()
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(stream, bufrw)
		_ = stream.Close()
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(flushingWriter{bufrw}, br)
		done <- struct{}{}
	}()
	<-done
}

// flushingWriter flushes after every Write, so websocket frames
// are not held back by bufio buffering.
type flushingWriter struct{ w *bufio.ReadWriter }

func (f flushingWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	_ = f.w.Flush()
	return n, err
}
