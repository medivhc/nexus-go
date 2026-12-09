// Package routing implements M5 (routing and exit) for I2: the minimal
// set defined in I2-TASK.md §2.
//
// I2 scope (do not expand without the coordinator):
//
//   - Service publish / access by name: <service>.<device>.internal and
//     <device>.internal (R37/R38/R39/R159). Published services are kept
//     in ~/.nexus/services.json (file store, same style as I1's identity
//     files; no SQLite).
//   - Unified entry: mihomo embedded as a library (SPK-3), mixed-port
//     SOCKS5 :1080 + HTTP :8080, bound to 127.0.0.1 only (R40). The
//     .internal suffix is intercepted by M5's own resolver and handed to
//     the internal SOCKS5 server; it is never sent to public DNS (R105).
//   - Access by name: service streams (0x03) dial direct first, relay
//     on failure, reusing the M1/M6 dial fallback shape.
//   - ExplainRoute (R41) and ListRules (built-in default rule only:
//     .internal -> direct). SetRule / Simulate are the I4 rule engine
//     and honestly return Unimplemented in I2.
//
// Explicitly NOT in I2 (I4): the rule engine (R150 four-layer priority,
// --domain-exact, shadowing/dead-rule checks, full Simulate), TUN, full
// exit policy (R42/R102/R107/R108), mihomo rule push/reload.
//
// Trust model (SCOPE §2): inside the network there are no gates. The
// only admission checks here are roster membership + revocation, which
// are about *who is in the network*, not roles or approvals.
package routing

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/observe"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/transport"
)

// Rule is one routing rule (DESIGN M5). In I2 the engine only ever
// holds the built-in default rule; SetRule is I4 and is refused.
type Rule struct {
	App      string
	Domain   string
	CIDR     string
	Action   Action
	Priority int
}

// Action is what a rule does with matching traffic.
type Action string

const (
	// ActionDirect sends traffic out directly.
	ActionDirect Action = "direct"
	// ActionVia sends traffic via a named exit.
	ActionVia Action = "via"
	// ActionBlock drops matching traffic.
	ActionBlock Action = "block"
)

// DefaultRule is the single built-in rule ListRules returns in I2:
// .internal names are resolved inside the network and never leave it
// (R105). Priority 0 marks it as built-in; user rules (I4) sort above
// it.
var DefaultRule = Rule{Domain: ".internal", Action: ActionDirect, Priority: 0}

// RouteExplanation is the result of Explain (R41): where a destination
// goes and why.
type RouteExplanation struct {
	Destination string
	Via         string // direct | relay | blocked (transit is I4)
	Reason      string
	// RTT is the measured round-trip to the destination device, set by
	// ExplainProbed only. It stays 0 when nothing was dialled: the
	// destination is local, blocked, public, or no Dialer is wired in
	// (plain Explain never probes).
	RTT time.Duration
}

// Resolved is the result of Resolve: the service (as known locally),
// the owning device, and the usable paths to it.
type Resolved struct {
	Service core.Service
	Device  core.Device
	Paths   []core.Path
	// Via is the first-choice path kind: direct | relay | blocked.
	Via string
	// Reason explains the choice (and, for a remote device, that the
	// service port is resolved at the target when the stream opens).
	Reason string
}

// RevocationChecker is the optional Store extension consulted for
// admission: a store that implements it (FileStore does, via
// IsRevoked) has its revocation list enforced. Mirrors the same
// interface in internal/relay; routing defines its own so it never
// depends on relay's unexported helpers.
type RevocationChecker interface {
	IsRevoked(core.PeerID) bool
}

// Dialer dials a peer: direct first, relayed on failure. It is the
// narrow interface Engine.DialService needs, so tests can fake the
// fallback without a QUIC network. The daemon supplies the real one
// (relay transport + relay pool); see DialerFunc / NewRelayDialer.
type Dialer interface {
	Dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (relay.Conn, error)
	DialViaAny(ctx context.Context, target core.PeerID) (relay.Conn, relay.RelayCandidate, error)
}

// relayDialer is the production Dialer: direct via the relay transport,
// relayed via the relay pool (same fallback shape as the join and
// roster-sync paths).
type relayDialer struct {
	tr   relay.Transport
	pool *relay.PoolImpl
}

// NewRelayDialer builds the production Dialer. pool may be nil, in
// which case a failed direct dial has no fallback (the error says so).
func NewRelayDialer(tr relay.Transport, pool *relay.PoolImpl) Dialer {
	return &relayDialer{tr: tr, pool: pool}
}

func (d *relayDialer) Dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (relay.Conn, error) {
	return d.tr.Dial(ctx, peer, addrs)
}

func (d *relayDialer) DialViaAny(ctx context.Context, target core.PeerID) (relay.Conn, relay.RelayCandidate, error) {
	if d.pool == nil {
		return nil, relay.RelayCandidate{}, errors.New("routing: no relay pool configured, cannot fall back to relay")
	}
	return d.pool.DialViaAny(ctx, target)
}

// Engine is the M5 routing engine (DESIGN M5, I2 minimal set). It owns
// the published-service registry, name resolution, route explanation
// and service dialing. It never touches the network itself except
// through the injected Dialer and the local loopback dial to a
// published service's port.
type Engine struct {
	// Dir is the state directory holding services.json.
	Dir string
	// Store is the identity store (roster reads, revocation checks).
	Store identity.Store
	// Self is this device's PeerID.
	Self core.PeerID
	// Dialer dials peers for service access (direct, relay fallback).
	Dialer Dialer
	// Logger, if non-nil, receives one line per publish/revoke.
	Logger interface {
		Printf(format string, args ...any)
	}
	// Observe, when set, receives M12 events (route decisions, DNS,
	// service health, rule changes). Nil means no observation.
	Observe observe.Observe

	mu sync.Mutex
}

// NewEngine builds an Engine. dir must already exist (the daemon
// passes identity.DefaultDir after opening the store).
func NewEngine(dir string, store identity.Store, self core.PeerID, d Dialer) *Engine {
	return &Engine{Dir: dir, Store: store, Self: self, Dialer: d}
}

func (e *Engine) logf(format string, args ...any) {
	if e.Logger != nil {
		e.Logger.Printf(format, args...)
	}
}

// observe returns the M12 observer, or the Nop when none is wired.
func (e *Engine) observe() observe.Observe {
	return observe.OrNop(e.Observe)
}

// --- .internal names ---

// internalName is a parsed .internal name.
type internalName struct {
	Service string // "" for a bare <device>.internal
	Device  string
	Full    string // normalised full name, lower-case
}

// ParseInternalName parses <service>.<device>.internal or
// <device>.internal. It returns ok=false for anything else (public
// names, bare IPs, malformed labels). Parsing is pure string work:
// no DNS is ever consulted for .internal names (R105).
func ParseInternalName(name string) (internalName, bool) {
	var out internalName
	n := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(name, ".")))
	if !strings.HasSuffix(n, ".internal") {
		return out, false
	}
	rest := strings.TrimSuffix(n, ".internal")
	if rest == "" {
		return out, false
	}
	parts := strings.Split(rest, ".")
	if len(parts) > 2 {
		return out, false
	}
	for _, p := range parts {
		if !validLabel(p) {
			return out, false
		}
	}
	if len(parts) == 2 {
		out.Service, out.Device = parts[0], parts[1]
	} else {
		out.Device = parts[0]
	}
	out.Full = n
	return out, true
}

// validLabel is a DNS-label check for one .internal component:
// lower-case letters, digits and hyphens, not empty, not starting or
// ending with a hyphen.
func validLabel(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	if s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

// SelfName returns this device's roster name ("" when the roster does
// not name us yet).
func (e *Engine) SelfName() string {
	roster, err := e.Store.Roster()
	if err != nil {
		return ""
	}
	for _, d := range roster {
		if d.PeerID == e.Self {
			return string(d.Name)
		}
	}
	return ""
}

// deviceByName finds a roster device by its .internal name
// (case-insensitive; names are stored lower-case).
func (e *Engine) deviceByName(name string) (core.Device, bool) {
	roster, err := e.Store.Roster()
	if err != nil {
		return core.Device{}, false
	}
	for _, d := range roster {
		if strings.EqualFold(string(d.Name), name) {
			return d, true
		}
	}
	return core.Device{}, false
}

// isMember reports whether peer is in the roster.
func (e *Engine) isMember(peer core.PeerID) bool {
	roster, err := e.Store.Roster()
	if err != nil {
		return false
	}
	for _, d := range roster {
		if d.PeerID == peer {
			return true
		}
	}
	return false
}

// isRevoked reports whether peer is revoked (false when the store
// does not expose a revocation list).
func (e *Engine) isRevoked(peer core.PeerID) bool {
	if rc, ok := e.Store.(RevocationChecker); ok {
		return rc.IsRevoked(peer)
	}
	return false
}

// --- published-service registry (services.json) ---

type servicesFile struct {
	Services []core.Service `json:"services"`
}

func (e *Engine) servicesPath() string {
	return filepath.Join(e.Dir, "services.json")
}

// loadServices reads the registry; a missing file means "none
// published yet" (not an error).
func (e *Engine) loadServices() ([]core.Service, error) {
	data, err := os.ReadFile(e.servicesPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("routing: read services registry: %w", err)
	}
	var f servicesFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("routing: services registry is corrupt: %w", err)
	}
	return f.Services, nil
}

// saveServices persists the registry atomically (temp file + rename,
// same style as the identity store).
func (e *Engine) saveServices(svcs []core.Service) error {
	data, err := json.Marshal(servicesFile{Services: svcs})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(e.Dir, ".services-*.tmp")
	if err != nil {
		return fmt.Errorf("routing: write services registry: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("routing: write services registry: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return fmt.Errorf("routing: write services registry: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("routing: write services registry: %w", err)
	}
	if err := os.Rename(tmpName, e.servicesPath()); err != nil {
		return fmt.Errorf("routing: write services registry: %w", err)
	}
	return nil
}

// ListServices returns the locally published services, sorted by name.
func (e *Engine) ListServices() ([]core.Service, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	svcs, err := e.loadServices()
	if err != nil {
		return nil, err
	}
	sort.Slice(svcs, func(i, j int) bool { return svcs[i].Name < svcs[j].Name })
	return svcs, nil
}

// LookupService returns a locally published service by full .internal
// name.
func (e *Engine) LookupService(name string) (core.Service, bool) {
	svcs, err := e.loadServices()
	if err != nil {
		return core.Service{}, false
	}
	for _, s := range svcs {
		if strings.EqualFold(s.Name, name) {
			return s, true
		}
	}
	return core.Service{}, false
}

// probeLocalPort checks whether something answers on 127.0.0.1:port
// (TCP). It only measures reachability; a published service that is
// temporarily down is still published, just reported unhealthy. The
// second return is the TCP connect latency (R119).
func probeLocalPort(port int) (core.Health, time.Duration) {
	start := time.Now()
	d := net.Dialer{Timeout: 500 * time.Millisecond}
	c, err := d.Dial("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
	if err != nil {
		return core.HealthUnknown, time.Since(start)
	}
	c.Close()
	return core.HealthOK, time.Since(start)
}

// Publish records a local service (R37). Only this device's own
// services may be published here: svc.Device must be this device's
// roster name, and svc.Name must be <service>.<device>.internal.
// Publishing a port that is not currently listening is allowed but
// recorded with health "unknown" — the daemon is not the service, and
// a service that starts later must not need a re-publish.
func (e *Engine) Publish(svc core.Service) error {
	if svc.Proto != "tcp" && svc.Proto != "udp" && svc.Proto != "http" {
		return fmt.Errorf("routing: publish: proto must be tcp, udp or http, got %q", svc.Proto)
	}
	if svc.Port < 1 || svc.Port > 65535 {
		return fmt.Errorf("routing: publish: port %d out of range", svc.Port)
	}
	parsed, ok := ParseInternalName(svc.Name)
	if !ok {
		return fmt.Errorf("routing: publish: %q is not a <service>.<device>.internal name", svc.Name)
	}
	if parsed.Service == "" {
		return fmt.Errorf("routing: publish: %q names a device, not a service", svc.Name)
	}
	selfName := e.SelfName()
	if selfName == "" {
		return errors.New("routing: publish: this device has no name in the roster yet (join or init first)")
	}
	if !strings.EqualFold(parsed.Device, selfName) {
		return fmt.Errorf("routing: publish: %q belongs to device %q, not this device (%s); only local services may be published here", svc.Name, parsed.Device, selfName)
	}
	if !strings.EqualFold(string(svc.Device), selfName) {
		return fmt.Errorf("routing: publish: service device %q does not match this device (%s)", svc.Device, selfName)
	}
	svc.Name = parsed.Full
	svc.Device = core.NodeID(selfName)
	health, latency := probeLocalPort(svc.Port)
	svc.Health = health

	e.mu.Lock()
	defer e.mu.Unlock()
	svcs, err := e.loadServices()
	if err != nil {
		return err
	}
	replaced := false
	for i := range svcs {
		if strings.EqualFold(svcs[i].Name, svc.Name) {
			svcs[i] = svc
			replaced = true
		}
	}
	if !replaced {
		svcs = append(svcs, svc)
	}
	if err := e.saveServices(svcs); err != nil {
		return err
	}
	e.logf("published service %s (%s :%d)", svc.Name, svc.Proto, svc.Port)
	e.observe().ServiceHealth(observe.ServiceHealthEvent{
		At: time.Now(), Service: svc.Name, Device: selfName,
		Health: string(health), LatencyMs: latency.Milliseconds(),
		Port: svc.Port, Proto: svc.Proto,
	})
	return nil
}

// RevokeService withdraws a published service (R37). It errors when
// nothing is published under that name.
func (e *Engine) RevokeService(name string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	svcs, err := e.loadServices()
	if err != nil {
		return err
	}
	kept := svcs[:0]
	found := false
	for _, s := range svcs {
		if strings.EqualFold(s.Name, name) {
			found = true
			continue
		}
		kept = append(kept, s)
	}
	if !found {
		return fmt.Errorf("routing: no published service named %q", name)
	}
	if err := e.saveServices(kept); err != nil {
		return err
	}
	e.logf("revoked service %s", name)
	return nil
}

// --- resolution ---

// pathsFor builds the candidate paths to a device: one direct path
// per roster address, then one relay path per relay-capable roster
// member (excluding self and the target). Scores come from
// transport.ScorePath (R108 inputs); RTTs are 0 (unmeasured) in I2 —
// the engine does not probe for Resolve, it reports candidates.
func (e *Engine) pathsFor(dev core.Device) []core.Path {
	var out []core.Path
	for _, a := range dev.Addrs {
		p := core.Path{
			ID:  "direct:" + a.String(),
			Via: core.PathDirect,
		}
		p.Score = transport.ScorePath(p)
		out = append(out, p)
	}
	roster, err := e.Store.Roster()
	if err == nil {
		for _, d := range roster {
			if d.PeerID == e.Self || d.PeerID == dev.PeerID {
				continue
			}
			if d.Caps["relay"] != "1" {
				continue
			}
			p := core.Path{
				ID:    "relay:" + hex.EncodeToString(d.PeerID[:4]),
				Via:   core.PathRelay,
				Relay: d.PeerID,
			}
			p.Score = transport.ScorePath(p)
			out = append(out, p)
		}
	}
	return out
}

// Resolve finds a service by name (R38/R39). The lookup is pure
// roster + local registry: no DNS is ever consulted, so a .internal
// name can never leak to a public resolver (R105).
//
//   - Local device + service part: the service must be published
//     locally; its port is known.
//   - Remote device: the daemon cannot know the remote daemon's
//     registry (service gossip is not in I2), so Resolve returns the
//     device and its paths with port 0; the port is resolved at the
//     target when the service stream opens (DialService sends the
//     requested port, the target checks it against its own published
//     services). The Reason says so.
//   - Bare <device>.internal (R159): resolves to the device itself
//     (port 0, empty service name).
//
// Resolve resolves an .internal name against the roster (never public
// DNS, R105/R106) and records the lookup as an M12 DNS event.
func (e *Engine) Resolve(name string) (Resolved, error) {
	start := time.Now()
	res, err := e.resolve(name)
	ev := observe.DNSEvent{
		At: time.Now(), Name: name, Source: "internal",
		LatencyMs: time.Since(start).Milliseconds(),
	}
	if err != nil {
		ev.Status = "failed"
		ev.Error = err.Error()
	} else {
		ev.Status = "ok"
		if len(res.Device.Addrs) > 0 {
			addrs := make([]string, 0, len(res.Device.Addrs))
			for _, ap := range res.Device.Addrs {
				addrs = append(addrs, ap.String())
			}
			ev.Result = strings.Join(addrs, ",")
		} else {
			ev.Result = res.Service.Name
		}
	}
	e.observe().DNS(ev)
	return res, err
}

func (e *Engine) resolve(name string) (Resolved, error) {
	parsed, ok := ParseInternalName(name)
	if !ok {
		return Resolved{}, fmt.Errorf("routing: %q is not an .internal name", name)
	}
	dev, ok := e.deviceByName(parsed.Device)
	if !ok {
		return Resolved{}, fmt.Errorf("routing: device %q is not in the roster", parsed.Device)
	}
	if e.isRevoked(dev.PeerID) {
		return Resolved{}, fmt.Errorf("routing: device %q is revoked", parsed.Device)
	}
	paths := e.pathsFor(dev)
	via := "direct"
	if len(dev.Addrs) == 0 {
		via = "relay"
	}
	if dev.PeerID == e.Self {
		via = "direct"
	}
	if parsed.Service == "" {
		return Resolved{
			Service: core.Service{Name: parsed.Full, Device: dev.Name, Health: core.HealthUnknown},
			Device:  dev,
			Paths:   paths,
			Via:     via,
			Reason:  "device address (R159): resolves to the device; a service port is chosen by the caller",
		}, nil
	}
	if dev.PeerID == e.Self {
		svc, ok := e.LookupService(parsed.Full)
		if !ok {
			return Resolved{}, fmt.Errorf("routing: service %q is not published on this device", parsed.Full)
		}
		return Resolved{
			Service: svc,
			Device:  dev,
			Paths:   paths,
			Via:     "direct",
			Reason:  "published on this device",
		}, nil
	}
	return Resolved{
		Service: core.Service{Name: parsed.Full, Device: dev.Name, Proto: "tcp", Health: core.HealthUnknown},
		Device:  dev,
		Paths:   paths,
		Via:     via,
		Reason:  "remote device: port is resolved at the target when the service stream opens (no service gossip in I2)",
	}, nil
}

// --- route explanation ---

// ListRules returns the rules in priority order. In I2 that is only
// the built-in default rule (.internal -> direct); user rules are the
// I4 rule engine.
func (e *Engine) ListRules() []Rule {
	return []Rule{DefaultRule}
}

// SetRule applies one rule change. V1 seam for the I4 rule engine
// (m5 track): the store does not exist yet, so every call is refused
// with Unimplemented — the control handler delegates here and maps
// the error to CodeUnimplemented, so the refusal behaviour is
// identical to I2. When the m5 track implements the store, the
// successful path must call e.recordRuleChange(rule, "add"/"update",
// actor) before returning nil: only a successful application is
// recorded, never an attempt. The live rule-change event in V1 is
// the entry applying its rule set at Start (see Entry.Start).
func (e *Engine) SetRule(rule Rule) error {
	return errors.New("routing: SetRule is not implemented in I2; the rule engine (R150) lands in I4")
}

// recordRuleChange emits one M12 rule-change event for an applied
// rule. Callers must only call it after the rule is stored.
func (e *Engine) recordRuleChange(rule Rule, action string, actor string) {
	e.observe().RuleChange(observe.RuleChange{
		At: time.Now(), RuleID: ruleKey(rule), Action: action,
		Summary: ruleSummary(rule), Actor: actor,
	})
}

// ruleKey identifies a rule for the record: domain, else CIDR, else app.
func ruleKey(rule Rule) string {
	if rule.Domain != "" {
		return rule.Domain
	}
	if rule.CIDR != "" {
		return rule.CIDR
	}
	return rule.App
}

// ruleSummary describes a rule without secrets (rules carry none,
// but the record is still redacted at write time).
func ruleSummary(rule Rule) string {
	return fmt.Sprintf("app=%s domain=%s cidr=%s action=%s priority=%d",
		rule.App, rule.Domain, rule.CIDR, rule.Action, rule.Priority)
}

// Explain says where a destination goes and why (R41), from the roster
// and the candidate paths only — it never dials. Via is direct, relay
// or blocked (transit is I4). RTT is always 0 here; a measured RTT
// comes from ExplainProbed, which dials the destination device.
// Explain says where a destination goes and why (R41), and records
// the decision as an M12 route-decision event (G05).
func (e *Engine) Explain(dst string) (RouteExplanation, error) {
	start := time.Now()
	ex, err := e.explain(dst)
	if err == nil {
		e.observe().RouteDecision(observe.RouteDecision{
			At: time.Now(), Destination: dst,
			MatchedRule: defaultRuleID, Action: routeAction(ex.Via),
			Via: ex.Via, Reason: ex.Reason,
			DurationMs: time.Since(start).Milliseconds(),
		})
	}
	return ex, err
}

// defaultRuleID names the single built-in rule ListRules returns in
// I2; user rules (I4) will carry their own ids.
const defaultRuleID = "default (.internal -> direct)"

// routeAction maps an Explain Via to the RouteDecision Action
// vocabulary: a blocked destination is an action, not a missing one.
func routeAction(via string) string {
	if via == "blocked" {
		return "block"
	}
	if via == "direct" || via == "relay" {
		return via
	}
	return via
}

func (e *Engine) explain(dst string) (RouteExplanation, error) {
	dst = strings.TrimSpace(dst)
	if dst == "" {
		return RouteExplanation{}, errors.New("routing: empty destination")
	}
	if parsed, ok := ParseInternalName(dst); ok {
		dev, found := e.deviceByName(parsed.Device)
		if !found {
			return RouteExplanation{
				Destination: dst, Via: "blocked",
				Reason: fmt.Sprintf("device %q is not in the roster; .internal names only resolve inside the network", parsed.Device),
			}, nil
		}
		if e.isRevoked(dev.PeerID) {
			return RouteExplanation{
				Destination: dst, Via: "blocked",
				Reason: fmt.Sprintf("device %q is revoked", parsed.Device),
			}, nil
		}
		if dev.PeerID == e.Self {
			// Local services are checked against the published
			// registry (services.json): naming a device that
			// exists does not mean the service exists. A name
			// with no service part (a bare device) still means
			// "the device itself" and stays direct.
			if parsed.Service != "" {
				if svc, ok := e.LookupService(parsed.Full); ok {
					return RouteExplanation{
						Destination: dst, Via: "direct",
						Reason: fmt.Sprintf("service %q is published on this device (%s :%d)", parsed.Full, svc.Proto, svc.Port),
					}, nil
				}
				return RouteExplanation{
					Destination: dst, Via: "blocked",
					Reason: fmt.Sprintf("service %q is not published on this device (device %q exists, but no such service)", parsed.Full, parsed.Device),
				}, nil
			}
			return RouteExplanation{
				Destination: dst, Via: "direct",
				Reason: "local device: served without leaving this machine",
			}, nil
		}
		if len(dev.Addrs) > 0 {
			return RouteExplanation{
				Destination: dst, Via: "direct",
				Reason: fmt.Sprintf("roster member %q with %d direct address(es); service dial tries direct first and falls back to a relay on failure (whether the service exists is checked at the target when the service stream opens — no service gossip in I2)", parsed.Device, len(dev.Addrs)),
			}, nil
		}
		// No direct addresses: relay is the only way in.
		relayCount := 0
		for _, p := range e.pathsFor(dev) {
			if p.Via == core.PathRelay {
				relayCount++
			}
		}
		if relayCount > 0 {
			return RouteExplanation{
				Destination: dst, Via: "relay",
				Reason: fmt.Sprintf("roster member %q has no direct addresses; %d relay candidate(s) available", parsed.Device, relayCount),
			}, nil
		}
		return RouteExplanation{
			Destination: dst, Via: "blocked",
			Reason: fmt.Sprintf("roster member %q has no direct addresses and no relay candidate is available", parsed.Device),
		}, nil
	}
	if _, err := netip.ParseAddr(dst); err == nil {
		return RouteExplanation{
			Destination: dst, Via: "direct",
			Reason: "IP literal: default direct exit (I2 has no exit policy yet; the address is used as given)",
		}, nil
	}
	// A public name: I2's only exit is direct (mihomo MATCH,DIRECT).
	// Note this is not an .internal name, so no roster lookup applies.
	return RouteExplanation{
		Destination: dst, Via: "direct",
		Reason: "public name: default direct exit (I2 has no exit policy yet; .internal names never leave the network)",
	}, nil
}

// ProbeTimeout bounds one ExplainProbed dial: the same budget as a
// doctor peer-dial (3s). A dead peer fails fast instead of hanging
// the path page that asked for the RTT.
const ProbeTimeout = 3 * time.Second

// ExplainProbed is Explain plus a measured RTT — the I3 ExplainRoute
// RTT decision (a), recorded in I3-TASK.md §4: the RTT in
// ExplainRouteResponse is a real dial timing, not a second probe RPC.
//
//   - Only a destination that Explain routes to a remote roster device
//     is probed (direct: Dial; relay: DialViaAny — the same path the
//     explanation names, through the Engine's Dialer). Local,
//     blocked, public and IP-literal destinations are never dialled
//     and keep RTT 0; a nil Dialer (tests, no network) also skips
//     the probe.
//   - A failed probe does not fail the call: Via and Reason stand, RTT
//     stays 0, and the reason says the probe failed, so the console
//     shows "no measurement" instead of a fake number.
//   - Cost: one QUIC dial per ExplainRoute call (like one doctor
//     peer-dial), bounded by ProbeTimeout and by the caller's ctx.
//     Explain stays the pure, dial-free function for callers that
//     only need the routing decision.
func (e *Engine) ExplainProbed(ctx context.Context, dst string) (RouteExplanation, error) {
	ex, err := e.explain(dst)
	if err != nil || e.Dialer == nil {
		if err == nil {
			e.recordDecision(dst, ex, 0)
		}
		return ex, err
	}
	if ex.Via != "direct" && ex.Via != "relay" {
		e.recordDecision(dst, ex, 0)
		return ex, nil // blocked (or anything else): nothing to dial
	}
	parsed, ok := ParseInternalName(dst)
	if !ok {
		e.recordDecision(dst, ex, 0)
		return ex, nil // public name / IP literal: no roster device
	}
	dev, found := e.deviceByName(parsed.Device)
	if !found || dev.PeerID == e.Self || e.isRevoked(dev.PeerID) {
		e.recordDecision(dst, ex, 0)
		return ex, nil // unknown, local, or revoked: never dialled
	}
	probeCtx, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	start := time.Now()
	var conn relay.Conn
	var perr error
	if ex.Via == "relay" {
		conn, _, perr = e.Dialer.DialViaAny(probeCtx, dev.PeerID)
	} else {
		conn, perr = e.Dialer.Dial(probeCtx, dev.PeerID, dev.Addrs)
	}
	if perr != nil {
		ex.Reason += fmt.Sprintf(" (probe failed: %v)", perr)
		e.recordDecision(dst, ex, 0)
		return ex, nil
	}
	ex.RTT = time.Since(start)
	conn.Close()
	e.recordDecision(dst, ex, ex.RTT)
	return ex, nil
}

// recordDecision emits one M12 route-decision event for an Explain /
// ExplainProbed outcome, with the probed RTT when one was measured.
func (e *Engine) recordDecision(dst string, ex RouteExplanation, rtt time.Duration) {
	e.observe().RouteDecision(observe.RouteDecision{
		At: time.Now(), Destination: dst,
		MatchedRule: defaultRuleID, Action: routeAction(ex.Via),
		Via: ex.Via, Reason: ex.Reason,
		RTTMs: rtt.Milliseconds(),
	})
}
