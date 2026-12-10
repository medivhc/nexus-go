// Package webnode is the I5-C2 web-node plane (R28/R29/R30/R32/R34/R69/
// R71/R114/R115): the browser as a temporary node.
//
// It is deliberately NOT part of the frozen M3 proto contract: no proto
// file changes, so no coordinator proposal was needed. Everything here
// is plain HTTP on the daemon's loopback listener only — the QUIC
// bridge (control.Server.ServeStream) never serves it, so a network
// peer can never reach it. The loopback listener mounts it at /web/*
// (session + passkey + service-group/network endpoints) and /svc/*
// (the published-service HTTP proxy). The M3 Connect API keeps its
// own auth; a web session token is accepted there as an equivalent
// bearer (control.Server.SetWebNodeHandler wires the validator).
//
// Trust model (SCOPE §1: no per-action authorization inside the
// network): a web session has the same access as the local console
// (the R158 loopback token it was exchanged from, or a registered
// passkey). The session is the trust boundary, not a permission:
//   - it lives only in memory (server store + browser JS memory),
//     never in localStorage, never in a file, never in a log;
//   - it expires after 12h (R31's login expiry, configurable via
//     Config.SessionTTL);
//   - closing the page revokes it (R32): the console sends a beacon
//     on pagehide, and the server drops it; a stale token is useless
//     after a daemon restart because the store is in-memory.
//   - the loopback token is only a bootstrap: the console exchanges
//     ?token=<loopback> for a web session once, then strips ?token
//     from the URL, so the long-lived loopback token does not linger
//     in browser history.
//
// Passkeys (R29) are WebAuthn, subset documented in passkey.go:
// the server stores only public keys (passkeys.json, 0600, in the
// state dir); private keys never leave the authenticator.
//
// Service proxy (R71/R114/R115) dials published services through
// routing.Engine.DialService — the same path SOCKS/HTTP entry uses —
// so a remote service is reached over QUIC exactly like any other
// service dial. Cookies are per-service and memory-only: the proxy
// strips the browser's cookies on the way in and rewrites the
// backend's Set-Cookie to a session cookie scoped to /svc/<name>/.
package webnode

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// DefaultSessionTTL is the browser login expiry (R31): a web session
// lives at most 12 hours, and closing the page ends it sooner (R32).
const DefaultSessionTTL = 12 * time.Hour

// SessionTokenHeader carries a web session token on API calls.
const SessionTokenHeader = "X-Nexus-Web-Session"

// SessionCookieName is the per-service proxy cookie (R71): a session
// cookie (no Max-Age/Expires), scoped to one /svc/<name>/ prefix, so
// cookies never persist to disk and never leak across services.
const SessionCookieName = "nexus-web-session"

// ServiceInfo is one published service as the web plane sees it. It
// mirrors core.Service plus the R159 publish group. Since I5-C2b the
// proto Service message also carries group, so /web/services is a
// compatibility endpoint — the console reads groups through the RPC
// list calls instead.
type ServiceInfo struct {
	Name   string `json:"name"`
	Device string `json:"device"`
	Proto  string `json:"proto"`
	Port   int    `json:"port"`
	Health string `json:"health"`
	Group  string `json:"group,omitempty"`
}

// NetworkInfo is the R157 network-parameters page's daemon-side data:
// the values no M3 RPC exposes (entry ports, listen/control addrs,
// TUN outcome). Everything else on that page comes from the existing
// RoutingService/DoctorService RPCs.
type NetworkInfo struct {
	Version       string `json:"version"`
	StartedAtUnix int64  `json:"started_at_unix"`
	ListenAddr    string `json:"listen_addr"`
	ControlAddr   string `json:"control_addr"`
	EntryOK       bool   `json:"entry_ok"`
	EntryError    string `json:"entry_error,omitempty"`
	// ControllerOK/ControllerError/ControllerAddr are the mihomo
	// external-controller's start-time status (I5-D6, M7 note),
	// read from daemon.json like EntryOK. ControllerOK nil means
	// no controller was configured (or a daemon predating the
	// field); false means it did not answer /version at start.
	ControllerOK    *bool  `json:"controller_ok,omitempty"`
	ControllerError string `json:"controller_error,omitempty"`
	ControllerAddr  string `json:"controller_addr,omitempty"`
	SOCKS5Port      int    `json:"socks5_port"`
	HTTPPort        int    `json:"http_port"`
	InternalPort    int    `json:"internal_port"`
	UpstreamSOCKS   string `json:"upstream_socks5,omitempty"`
	TUNName         string `json:"tun_name,omitempty"`
	TUNAddr         string `json:"tun_addr,omitempty"`
	TUNOK           *bool  `json:"tun_ok,omitempty"`
	TUNError        string `json:"tun_error,omitempty"`
}

// Config wires the web plane to the daemon. Every function is a thin
// adapter the daemon builds (cmd/nexus/daemon.go); webnode owns no
// daemon internals and never imports internal/routing or
// internal/control (that would be a layering cycle: control mounts
// this handler).
type Config struct {
	// Dir is the state directory holding passkeys.json (0600).
	Dir string
	// ValidLoopback reports whether tok is this daemon run's R158
	// loopback token. Required: it is the bootstrap credential.
	ValidLoopback func(tok string) bool
	// ResolveService resolves a service name to its dial target.
	// name may be a full <service>.<device>.internal name or a
	// short local label; a remote service whose registry did not
	// answer (port 0) is an error, not a guess.
	ResolveService func(ctx context.Context, name string) (ServiceInfo, error)
	// DialService opens a byte stream to a service (routing
	// Engine.DialService): local loopback dial or a QUIC 0x03
	// service stream, direct first with relay fallback.
	DialService func(ctx context.Context, name string, port int, proto string) (io.ReadWriteCloser, error)
	// ListLocalServices lists this device's published services
	// (with groups) for /web/services.
	ListLocalServices func() ([]ServiceInfo, error)
	// PublishService publishes a local service (with group); it
	// returns the full <service>.<device>.internal name.
	PublishService func(ctx context.Context, svc ServiceInfo) (string, error)
	// RevokeService withdraws a local publication.
	RevokeService func(ctx context.Context, name string) error
	// Network returns the daemon-side network parameters.
	Network func() NetworkInfo
	// SessionTTL overrides DefaultSessionTTL (0 = default).
	SessionTTL time.Duration
	// Now overrides time.Now in tests.
	Now func() time.Time
}

// Session is one browser login (R28): an in-memory bearer, minted
// from the loopback token (nexus ui bootstrap) or a passkey
// assertion (R29 login), revoked on page close (R32) or expiry.
type Session struct {
	Token     string
	CreatedAt time.Time
	ExpiresAt time.Time
	Via       string // "loopback" | "passkey"
}

// Handler serves /web/* and /svc/* on the loopback listener.
type Handler struct {
	cfg      Config
	mu       sync.Mutex
	sessions map[string]*Session
	passkeys *passkeyStore
	now      func() time.Time
}

// New builds a Handler. ValidLoopback is required; the service
// adapters may be nil only in tests that never touch the proxy.
func New(cfg Config) (*Handler, error) {
	if cfg.ValidLoopback == nil {
		return nil, errors.New("webnode: ValidLoopback is required")
	}
	if cfg.Dir == "" {
		return nil, errors.New("webnode: Dir is required")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	h := &Handler{
		cfg:      cfg,
		sessions: map[string]*Session{},
		now:      now,
	}
	pk, err := loadPasskeys(cfg.Dir)
	if err != nil {
		return nil, err
	}
	h.passkeys = pk
	return h, nil
}

func (h *Handler) ttl() time.Duration {
	if h.cfg.SessionTTL > 0 {
		return h.cfg.SessionTTL
	}
	return DefaultSessionTTL
}

// Mint creates a session. via is "loopback" or "passkey".
func (h *Handler) Mint(via string) (*Session, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	now := h.now()
	s := &Session{
		Token:     hex.EncodeToString(b[:]),
		CreatedAt: now,
		ExpiresAt: now.Add(h.ttl()),
		Via:       via,
	}
	h.mu.Lock()
	h.sessions[s.Token] = s
	h.mu.Unlock()
	return s, nil
}

// ValidateSession reports whether tok is a live web session token.
// control.Server uses it to accept web sessions on the M3 API paths.
func (h *Handler) ValidateSession(tok string) bool {
	if tok == "" {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sessions[tok]
	if !ok {
		return false
	}
	if h.now().After(s.ExpiresAt) {
		delete(h.sessions, tok)
		return false
	}
	return true
}

// SessionInfo returns the session for tok, or nil.
func (h *Handler) SessionInfo(tok string) *Session {
	if tok == "" {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sessions[tok]
	if !ok || h.now().After(s.ExpiresAt) {
		if ok {
			delete(h.sessions, tok)
		}
		return nil
	}
	return s
}

// Revoke drops a session. Unknown tokens are not an error: revoke
// is best-effort by design (pagehide beacon, R32).
func (h *Handler) Revoke(tok string) {
	if tok == "" {
		return
	}
	h.mu.Lock()
	delete(h.sessions, tok)
	h.mu.Unlock()
}

// sessionTokenFrom extracts a web session token from the request:
// header first, then the per-service session cookie (proxy tabs),
// then ?token= (navigation bootstrap; the proxy strips it after
// minting a cookie).
func (h *Handler) sessionTokenFrom(r *http.Request) string {
	if t := r.Header.Get(SessionTokenHeader); t != "" {
		return t
	}
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	return r.URL.Query().Get("token")
}

// authorize reports whether the request carries a live web session
// or the loopback token (header or ?token=). The loopback token is
// accepted here so `nexus open` and curl can use the same endpoints
// without a prior exchange.
func (h *Handler) authorize(r *http.Request) bool {
	if h.ValidateSession(h.sessionTokenFrom(r)) {
		return true
	}
	tok := r.Header.Get("X-Nexus-Loopback-Token")
	if tok == "" {
		tok = r.URL.Query().Get("token")
	}
	return tok != "" && h.cfg.ValidLoopback(tok)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	return dec.Decode(v)
}

func bearerToken(b string) string {
	return strings.TrimSpace(strings.TrimPrefix(b, "Bearer "))
}
