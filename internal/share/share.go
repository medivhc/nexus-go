// Package share implements temporary shares (R73/R160/R161, I5 C1):
// a share is a capability, not an identity. Whoever holds the token
// may use it within its own limits — TTL, max uses, read-only — and
// nothing else. Shares never grant an action permission (SCOPE §2:
// inside the network there are no gates; the TTL/uses/read-only are
// properties of the share itself, not of the guest).
//
// Use accounting: resolving a token is free (it only returns the
// share and the guest guidance); opening the data plane consumes
// one use — one per guest session (a WebSocket view, an OpenShare
// stream, a file download, a terminal attach). Browsing a file
// share's listing is free; downloading costs. A share that is
// expired, exhausted, or revoked resolves to ErrNotFound — a guest
// cannot tell which of the three it was.
//
// The token is shown once, at creation. Only its SHA-256 is stored.
package share

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Kinds (R73).
const (
	KindFile     = "file"
	KindHTTP     = "http"
	KindTerminal = "terminal"
	KindTCP      = "tcp"
)

// Statuses. Status is computed, never stored — the stored facts are
// Revoked, ExpiresAt, and Uses/MaxUses.
const (
	StatusActive    = "active"
	StatusExpired   = "expired"
	StatusExhausted = "exhausted"
	StatusRevoked   = "revoked"
)

// ErrNotFound is returned for unknown, expired, exhausted, or revoked
// shares alike: a guest cannot distinguish them.
var ErrNotFound = errors.New("share: unknown or unusable share")

// ErrKnownUnusable marks a token that matches a share this store owns
// which is no longer usable (expired, exhausted, or revoked). It is
// NOT a public answer: Resolve/UseToken/Use still return ErrNotFound
// for these shares, so a guest cannot tell them from unknown tokens.
// It exists only as the inter-daemon signal behind
// control.resolveAnywhere (O1, I5-D6): the origin answers a
// remote-marked resolve with it, so a guest's fan-out can tell "the
// origin knows this share is dead" apart from "no peer here has it"
// — and a dial failure on a stale member must not mask that answer.
// Which of expired/exhausted/revoked it was is still not exposed.
var ErrKnownUnusable = errors.New("share: share is known but unusable")

// ErrNotImplemented is returned when a share kind needs a capability
// the daemon was built without (none in V1; kept for the file-kind
// remote path if it ever splits).
var ErrNotImplemented = errors.New("share: not implemented")

// Share is one temporary share. TokenHash is never exposed; the
// token itself exists only in the Create response.
type Share struct {
	ID         string    `json:"id"`
	TokenHash  string    `json:"token_hash"`
	Kind       string    `json:"kind"`
	Target     string    `json:"target"`
	Device     string    `json:"device"`
	TTLSeconds int64     `json:"ttl_seconds"`
	MaxUses    int64     `json:"max_uses"`
	Uses       int64     `json:"uses"`
	ReadOnly   bool      `json:"read_only"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Revoked    bool      `json:"revoked"`
}

// Status computes the share's current status from the stored facts.
func (s *Share) Status(now time.Time) string {
	if s.Revoked {
		return StatusRevoked
	}
	if !s.ExpiresAt.IsZero() && !now.Before(s.ExpiresAt) {
		return StatusExpired
	}
	if s.MaxUses > 0 && s.Uses >= s.MaxUses {
		return StatusExhausted
	}
	return StatusActive
}

// Usable reports whether the share can be opened right now.
func (s *Share) Usable(now time.Time) bool { return s.Status(now) == StatusActive }

// Store persists shares under dir/shares.json (0600, atomic rename).
// All methods are safe for concurrent use.
type Store struct {
	dir    string
	device string

	mu     sync.Mutex
	shares map[string]*Share // by id
	byHash map[string]*Share // by token hash
}

// NewStore builds a store over dir, loading any persisted shares.
// A corrupt file is refused loudly, never silently dropped: shares
// are capabilities, and losing them silently would strand guests.
func NewStore(dir, device string) (*Store, error) {
	s := &Store{dir: dir, device: device, shares: map[string]*Share{}, byHash: map[string]*Share{}}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("share: create dir: %w", err)
	}
	raw, err := os.ReadFile(s.path())
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, fmt.Errorf("share: read store: %w", err)
	}
	var list []*Share
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("share: corrupt store %s: %w", s.path(), err)
	}
	for _, sh := range list {
		s.shares[sh.ID] = sh
		s.byHash[sh.TokenHash] = sh
	}
	return s, nil
}

func (s *Store) path() string { return filepath.Join(s.dir, "shares.json") }

func (s *Store) saveLocked() error {
	list := make([]*Share, 0, len(s.shares))
	for _, sh := range s.shares {
		list = append(list, sh)
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return fmt.Errorf("share: marshal: %w", err)
	}
	tmp := s.path() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("share: write store: %w", err)
	}
	if err := os.Rename(tmp, s.path()); err != nil {
		return fmt.Errorf("share: commit store: %w", err)
	}
	return nil
}

func newToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("share: random token: %w", err)
	}
	return "sh_" + hex.EncodeToString(b[:]), nil
}

func newID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("share: random id: %w", err)
	}
	return "shr-" + hex.EncodeToString(b[:]), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ValidateTarget checks the target shape for a kind. Existence of a
// service or a terminal session is checked by the caller (it owns
// the engine/manager); the file target is checked here because the
// store owns the jail.
func ValidateTarget(kind, target string) error {
	switch kind {
	case KindFile:
		if !filepath.IsAbs(target) {
			return fmt.Errorf("share: file target must be an absolute path, got %q", target)
		}
		fi, err := os.Stat(target)
		if err != nil {
			return fmt.Errorf("share: file target %q: %w", target, err)
		}
		_ = fi
	case KindHTTP, KindTCP:
		if strings.TrimSpace(target) == "" {
			return fmt.Errorf("share: %s target must be a service name", kind)
		}
		if strings.ContainsAny(target, " \t/") {
			return fmt.Errorf("share: %s target %q must be a service name, not a path", kind, target)
		}
	case KindTerminal:
		parts := strings.SplitN(target, "/", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return fmt.Errorf("share: terminal target must be <device>/<session-id>, got %q", target)
		}
	default:
		return fmt.Errorf("share: unknown kind %q (file | http | terminal | tcp)", kind)
	}
	return nil
}

// Create mints a share and returns it with its token (shown once).
// ttlSeconds 0 means never expires by time; maxUses 0 means
// unlimited uses. Shares are read-only unless readWrite is set.
func (s *Store) Create(kind, target string, ttlSeconds, maxUses int64, readWrite bool) (*Share, string, error) {
	if err := ValidateTarget(kind, target); err != nil {
		return nil, "", err
	}
	if ttlSeconds < 0 || maxUses < 0 {
		return nil, "", fmt.Errorf("share: ttl and max-uses must not be negative")
	}
	token, err := newToken()
	if err != nil {
		return nil, "", err
	}
	id, err := newID()
	if err != nil {
		return nil, "", err
	}
	now := time.Now()
	sh := &Share{
		ID: id, TokenHash: hashToken(token), Kind: kind, Target: target,
		Device: s.device, TTLSeconds: ttlSeconds, MaxUses: maxUses,
		ReadOnly: !readWrite, CreatedAt: now,
	}
	if ttlSeconds > 0 {
		sh.ExpiresAt = now.Add(time.Duration(ttlSeconds) * time.Second)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.shares[sh.ID] = sh
	s.byHash[sh.TokenHash] = sh
	if err := s.saveLocked(); err != nil {
		delete(s.shares, sh.ID)
		delete(s.byHash, sh.TokenHash)
		return nil, "", err
	}
	return sh, token, nil
}

// List returns all shares, newest first, with computed status left
// to the caller (Status takes a clock).
func (s *Store) List() []*Share {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Share, 0, len(s.shares))
	for _, sh := range s.shares {
		out = append(out, sh)
	}
	// Newest first (CreatedAt desc, id as tiebreak for determinism).
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

// Get returns a share by id (owner view: no token needed).
func (s *Store) Get(id string) (*Share, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sh, ok := s.shares[id]
	if !ok {
		return nil, ErrNotFound
	}
	return sh, nil
}

// Revoke marks a share revoked. Revoking twice is an error: the
// first revoke stands, and the caller should know it already
// happened.
func (s *Store) Revoke(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sh, ok := s.shares[id]
	if !ok {
		return ErrNotFound
	}
	if sh.Revoked {
		return fmt.Errorf("share: %s is already revoked", id)
	}
	sh.Revoked = true
	return s.saveLocked()
}

// Resolve finds a share by token without consuming a use. Unknown,
// expired, exhausted, and revoked shares all answer ErrNotFound.
func (s *Store) Resolve(token string) (*Share, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sh, ok := s.byHash[hashToken(token)]
	if !ok {
		return nil, ErrNotFound
	}
	if !sh.Usable(time.Now()) {
		return nil, ErrNotFound
	}
	return sh, nil
}

// KnownUnusable reports whether token matches a share this store owns
// that is no longer usable (expired, exhausted, or revoked). Unknown
// tokens answer false, exactly like usable ones: the method only
// separates "the owner knows this share is dead" from "no such share
// here", which is what a resolving guest needs to prefer a definitive
// answer over a dial failure (O1, I5-D6). It never names the reason.
func (s *Store) KnownUnusable(token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	sh, ok := s.byHash[hashToken(token)]
	return ok && !sh.Usable(time.Now())
}

// UseToken consumes one use of the share identified by token,
// atomically with the usability check. It is the RPC form of Use
// (ConsumeShare): the caller holds a token, not an id.
func (s *Store) UseToken(token string) (*Share, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sh, ok := s.byHash[hashToken(token)]
	if !ok {
		return nil, ErrNotFound
	}
	if !sh.Usable(time.Now()) {
		return nil, ErrNotFound
	}
	sh.Uses++
	if err := s.saveLocked(); err != nil {
		sh.Uses--
		return nil, err
	}
	return sh, nil
}

// Use consumes one use of the share by id, atomically with the
// usability check: the check and the increment hold the same lock,
// so two racing guests cannot both take the last use. It returns
// the share after incrementing.
func (s *Store) Use(id string) (*Share, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sh, ok := s.shares[id]
	if !ok {
		return nil, ErrNotFound
	}
	if !sh.Usable(time.Now()) {
		return nil, ErrNotFound
	}
	sh.Uses++
	if err := s.saveLocked(); err != nil {
		sh.Uses--
		return nil, err
	}
	return sh, nil
}

// Guidance is the three-tier guest guidance (R161).
type Guidance struct {
	// BrowserPath is the guest-console path on the guest's own daemon
	// (prefix it with the guest console's origin), e.g. "/#/share/<token>".
	BrowserPath string
	// ConnectCommand is the tier-2 CLI guest command.
	ConnectCommand string
	// NativeHint is the tier-3 native-client guidance.
	NativeHint string
}

// IsVNCService reports whether a service target is a VNC server
// (R160): the service name is "vnc" or starts with "vnc.", or the
// service is a desktop service, named "desktop" or starting with
// "desktop-" / "desktop.". The same rule picks the RFB-aware filter
// (Guide's native hint uses it too) — one rule, one place.
//
// The rule is name-based because the share record carries only the
// target string: the service group ("desktop" in the registry,
// which is what the console's Services page filters on) is not
// available at every call site — Guide is a pure function on the
// Share, and newSharePump takes only the Share. Desktop services
// are named desktop-* by the project's convention (E4's desktop-xc),
// so the name rule and the group filter agree on what counts as a
// desktop/VNC service. The gate (serveVNCWS) and the filter
// (newSharePump) MUST agree — a share that passes the gate but gets
// drop=true would be read-only VNC with no input at all — which is
// why both call this one function.
func IsVNCService(target string) bool {
	return target == "vnc" || strings.HasPrefix(target, "vnc.") ||
		target == "desktop" || strings.HasPrefix(target, "desktop-") || strings.HasPrefix(target, "desktop.")
}

// Guide builds the three tiers for a share. The token is needed for
// tiers 1 and 2; the caller must have resolved it already.
func Guide(sh *Share, token string) Guidance {
	g := Guidance{
		BrowserPath:    "/#/share/" + token,
		ConnectCommand: "nexus connect --share " + token,
	}
	switch sh.Kind {
	case KindFile:
		g.NativeHint = "No install needed: the browser tier lists and downloads the files. " +
			"For a terminal download, run: " + g.ConnectCommand + " --download <path>."
	case KindHTTP:
		g.NativeHint = "Browser tier opens the service with no install. " +
			"To curl it instead, forward it first: " + g.ConnectCommand + " --listen 127.0.0.1:18080, then visit http://127.0.0.1:18080/."
	case KindTerminal:
		g.NativeHint = "Run `" + g.ConnectCommand + "` for a read-only live view of the session. " +
			"Input is dropped server-side; the session keeps running."
	case KindTCP:
		if IsVNCService(sh.Target) {
			g.NativeHint = "VNC, read-only: use the browser tier (no install), or forward it first: " +
				g.ConnectCommand + " --listen 127.0.0.1:15900, then point a VNC viewer at 127.0.0.1:15900. " +
				"Pointer and keyboard input is dropped by the Nexus side, never by the viewer."
		} else {
			g.NativeHint = "Forward it first: " + g.ConnectCommand + " --listen 127.0.0.1:<port>, " +
				"then connect a native client to 127.0.0.1:<port>."
		}
	default:
		g.NativeHint = "Use the browser tier, or `" + g.ConnectCommand + "`."
	}
	return g
}
