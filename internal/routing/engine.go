// Package routing implements M5 (routing and exit) for I4: the full
// rule engine (R150/R100/R107/R108/R110/R125) on top of the I2
// minimal set (service publish/access, unified entry, .internal
// interception, ExplainRoute).
//
// I4 additions (see rules.go for the engine core):
//
//   - SetRule/Simulate are live: rules persist in rules.json with a
//     version + history for Rollback (R125); four-layer priority
//     (R150), --domain-exact and shadowing/dead-rule checks (R100).
//   - Exit policy (R107/R108): registered exits + region/fixed
//     constraints (unmet fixed constraints block, never drift);
//     path scoring consumes measured RTT/loss (RecordMeasurement).
//   - ListAllServices fans out to roster members over the QUIC
//     control plane (RemoteServiceLister, wired by the daemon);
//     Resolve asks the target for the real port instead of returning
//     port 0 when the remote registry answers.
//   - Revoked devices get a tombstone: Explain/Resolve say "revoked"
//     for a name this daemon has seen before, not "not in the roster".
//   - Publish probes TCP + application layer and refuses ports that
//     are not listening; the reserved hand-off port 18081 (B8) can
//     never be published.
//
// I5 (B3): TUN (R43/R91) landed — see tun.go: the TUN device
// (internal/platform/tun), the forwarding manager, and the
// mesh/egress legs. Explain knows TUN-network destinations (see
// ExplainWithApp) and doctor checks the TUN interface (R149).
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

// Rule is one routing rule (DESIGN M5). Exact, ViaTarget, Region
// and Fixed are the I4 fields (R100/R107); see rules.go for their
// semantics and the proto proposal for why they do not cross the
// RPC yet (P-R2).
type Rule struct {
	App      string
	Domain   string
	CIDR     string
	Action   Action
	Priority int
	// Exact requires the hostname to equal Domain exactly
	// (R100 --domain-exact); unset means suffix match.
	Exact bool
	// ViaTarget is the exit for ActionVia: "socks5://host:port"
	// (upstream SOCKS5, implemented) or "exit:<device>" (via a
	// roster device; needs the exit-forward protocol, I5).
	ViaTarget string
	// Region is an exit-region constraint label (R107).
	Region string
	// Fixed marks the constraint as fixed: unmet means block, never
	// drift to another exit (R107).
	Fixed bool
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

// RemoteServiceLister asks one roster member for its published
// services, over the QUIC control plane (control.DialRemoteConn).
// The daemon supplies the real one; tests substitute a fake. It is
// how ListAllServices and remote Resolve get the target's real
// registry instead of guessing port 0 (遗留 13 / P3). A nil lister
// means "local only": ListAllServices returns just local services
// and Resolve keeps the I2 port-0 behaviour, both saying so.
type RemoteServiceLister interface {
	ListServices(ctx context.Context, peer core.PeerID) ([]core.Service, error)
}

// Engine is the M5 routing engine (DESIGN M5). It owns the
// published-service registry, name resolution, route explanation,
// the rule set and service dialing. It never touches the network
// itself except through the injected Dialer and the local loopback
// dial to a published service's port.
type Engine struct {
	// Dir is the state directory holding services.json.
	Dir string
	// Store is the identity store (roster reads, revocation checks).
	Store identity.Store
	// Self is this device's PeerID.
	Self core.PeerID
	// Dialer dials peers for service access (direct, relay fallback).
	Dialer Dialer
	// RemoteLister asks roster members for their published
	// services (optional; nil means local-only).
	RemoteLister RemoteServiceLister
	// OnRulesChanged, when set by the daemon, runs after every rule
	// or policy write with the new rule set in R150 order (the
	// daemon uses it to reload the mihomo entry).
	OnRulesChanged func(rules []Rule)
	// Logger, if non-nil, receives one line per publish/revoke.
	Logger interface {
		Printf(format string, args ...any)
	}
	// Observe, when set, receives M12 events (route decisions, DNS,
	// service health, rule changes). Nil means no observation.
	Observe observe.Observe

	mu sync.Mutex

	rulesMu sync.RWMutex

	measureMu    sync.Mutex
	measurements map[core.PeerID]measurement

	tombMu sync.Mutex
}

// NewEngine builds an Engine. dir must already exist (the daemon
// passes identity.DefaultDir after opening the store).
func NewEngine(dir string, store identity.Store, self core.PeerID, d Dialer) *Engine {
	return &Engine{Dir: dir, Store: store, Self: self, Dialer: d, measurements: make(map[core.PeerID]measurement)}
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
// (case-insensitive; names are stored lower-case). Every roster
// read also snapshots the name set for the revoked-device
// tombstones (see rules.go noteRoster).
func (e *Engine) deviceByName(name string) (core.Device, bool) {
	roster, err := e.Store.Roster()
	if err != nil {
		return core.Device{}, false
	}
	e.noteRoster(roster)
	for _, d := range roster {
		if strings.EqualFold(string(d.Name), name) {
			return d, true
		}
	}
	return core.Device{}, false
}

// unknownDeviceReason explains a .internal device name that is not
// in the roster: a tombstone when this daemon has seen the name
// before and it is gone now, plain "not in the roster" otherwise. A
// tombstone only proves the name was in the roster and now is not —
// it must not say "revoked": a device can leave the roster without
// being revoked (m4, fix-i4-review1).
func (e *Engine) unknownDeviceReason(name string) string {
	if t, ok := e.lookupTombstone(name); ok {
		return fmt.Sprintf("device %q was removed from the roster %s (peer %s)", name, time.Unix(t.RemovedUnix, 0).Format("2006-01-02 15:04:05"), t.Peer)
	}
	return fmt.Sprintf("device %q is not in the roster; .internal names only resolve inside the network", name)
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

// probeLocalService checks whether a service really answers on
// 127.0.0.1:port, at TCP + application layer (遗留 15). It is what
// Publish and ListServices health use — a bare TCP connect is not
// enough, because the daemon's own hand-off listener would pass it.
//
//   - http: TCP connect, then GET / and read the status line. Any
//     HTTP response counts (even 404): the app layer answered.
//   - tcp: TCP connect. There is no application layer to speak
//     without knowing the protocol, so a connect is the whole probe
//     for tcp — the health is honest about that in the probe's
//     caller (Publish still refuses a port nothing listens on).
//   - udp: the socket must be bound on 127.0.0.1:port (read from
//     /proc/net/udp on Linux; a UDP connect always "succeeds" and
//     proves nothing).
//
// A port with no listener returns HealthUnknown. The reserved
// hand-off port (18081, B8) is never a backend: it always probes
// unknown, and Publish refuses it outright (see Publish).
func probeLocalService(proto string, port int) core.Health {
	if port == ReservedInternalPort {
		return core.HealthUnknown
	}
	switch proto {
	case "http":
		return probeHTTP(port)
	case "udp":
		return probeUDPBound(port)
	default: // tcp
		h, _ := probeLocalPort(port)
		return h
	}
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

// probeHTTP does a TCP connect + GET / and requires an HTTP status
// line back within the budget.
func probeHTTP(port int) core.Health {
	d := net.Dialer{Timeout: 500 * time.Millisecond}
	c, err := d.Dial("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
	if err != nil {
		return core.HealthUnknown
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := fmt.Fprintf(c, "GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n"); err != nil {
		return core.HealthUnknown
	}
	buf := make([]byte, 12)
	n, err := c.Read(buf)
	if err != nil || n < 5 || string(buf[:5]) != "HTTP/" {
		return core.HealthUnknown
	}
	return core.HealthOK
}

// probeUDPBound reports HealthOK when a UDP socket is bound to
// 127.0.0.1:port (Linux /proc/net/udp; on other platforms it
// conservatively returns unknown — a UDP socket cannot be probed
// by connecting).
func probeUDPBound(port int) core.Health {
	data, err := os.ReadFile("/proc/net/udp")
	if err != nil {
		return core.HealthUnknown
	}
	want := fmt.Sprintf("%04X", port)
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		// local_address is hex IP:hex port, e.g. 0100007F:1F90.
		parts := strings.Split(f[1], ":")
		if len(parts) != 2 {
			continue
		}
		if parts[0] == "0100007F" && parts[1] == want {
			return core.HealthOK
		}
	}
	return core.HealthUnknown
}

// RefreshHealth re-probes every locally published service and
// persists the fresh health. It is used by ListAllServices so a
// remote reader gets current health, not the publish-time value.
func (e *Engine) RefreshHealth() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	svcs, err := e.loadServices()
	if err != nil {
		return err
	}
	for i := range svcs {
		svcs[i].Health = probeLocalService(svcs[i].Proto, svcs[i].Port)
	}
	return e.saveServices(svcs)
}

// Publish records a local service (R37). Only this device's own
// services may be published here: svc.Device must be this device's
// roster name, and svc.Name must be <service>.<device>.internal.
//
// The port must actually be listening (遗留 15): Publish probes
// TCP + application layer (http gets a real GET /, udp must have a
// bound socket) and refuses a port nothing answers on, instead of
// publishing it as "unknown" and letting remote callers discover
// the failure. A service that is temporarily down must be
// re-published when it comes back up; the daemon is not the
// service, and a stale name that resolves to nothing is worse than
// a refused publish. The reserved hand-off port 18081 (B8) is
// refused outright: it is the daemon's own listener, never a
// backend.
func (e *Engine) Publish(svc core.Service) error {
	if svc.Proto != "tcp" && svc.Proto != "udp" && svc.Proto != "http" {
		return fmt.Errorf("routing: publish: proto must be tcp, udp or http, got %q", svc.Proto)
	}
	if err := ValidateGroup(svc.Group); err != nil {
		return err
	}
	if svc.Port < 1 || svc.Port > 65535 {
		return fmt.Errorf("routing: publish: port %d out of range", svc.Port)
	}
	if svc.Port == ReservedInternalPort {
		return fmt.Errorf("routing: publish: port %d is reserved for the daemon's internal hand-off listener (B8) and can never be a published service", ReservedInternalPort)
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
	probeStart := time.Now()
	svc.Health = probeLocalService(svc.Proto, svc.Port)
	latency := time.Since(probeStart)
	health := svc.Health
	if svc.Health != core.HealthOK {
		return fmt.Errorf("routing: publish: nothing is listening on 127.0.0.1:%d (%s); start the service first, then publish it", svc.Port, svc.Proto)
	}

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

// ValidateGroup checks an R159 port-group label: empty (ungrouped)
// or a lower-case DNS-style label, max 32 chars. The label is
// normalized to lower case by the caller (Publish stores it as
// given after validation; the CLI lower-cases it first).
func ValidateGroup(g string) error {
	if g == "" {
		return nil
	}
	if len(g) > 32 {
		return fmt.Errorf("routing: publish: group %q is too long (max 32 chars)", g)
	}
	for i, c := range g {
		ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-'
		if !ok || i == 0 && c == '-' || i == len(g)-1 && c == '-' {
			return fmt.Errorf("routing: publish: group %q must be a lower-case label (letters, digits, hyphens, not starting/ending with a hyphen)", g)
		}
	}
	return nil
}

// RevokeGroup withdraws every locally published service in a group
// (R159: a port group is revoked together). It errors when the group
// holds nothing.
func (e *Engine) RevokeGroup(group string) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	svcs, err := e.loadServices()
	if err != nil {
		return 0, err
	}
	kept := svcs[:0]
	n := 0
	for _, s := range svcs {
		if s.Group == group {
			n++
			continue
		}
		kept = append(kept, s)
	}
	if n == 0 {
		return 0, fmt.Errorf("routing: no published service in group %q", group)
	}
	if err := e.saveServices(kept); err != nil {
		return 0, err
	}
	e.logf("revoked service group %s (%d services)", group, n)
	return n, nil
}

// --- resolution ---

// pathsFor builds the candidate paths to a device: one direct path
// per roster address, then one relay path per relay-capable roster
// member (excluding self and the target). Scores come from
// transport.ScorePath (R108 inputs); RTT/Loss come from the latest
// measurement for the peer when one exists (RecordMeasurement,
// fed by ExplainProbed), else the handshake seed of 0 (unmeasured).
func (e *Engine) pathsFor(dev core.Device) []core.Path {
	var out []core.Path
	rtt, loss := time.Duration(0), 0.0
	if m, ok := e.measurementFor(dev.PeerID); ok {
		rtt, loss = m.RTT, m.Loss
	}
	for _, a := range dev.Addrs {
		p := core.Path{
			ID:   "direct:" + a.String(),
			Via:  core.PathDirect,
			RTT:  rtt,
			Loss: loss,
		}
		p.Score = transport.ScorePath(p)
		out = append(out, p)
	}
	roster, err := e.Store.Roster()
	if err == nil {
		e.noteRoster(roster)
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
				RTT:   rtt,
				Loss:  loss,
			}
			p.Score = transport.ScorePath(p)
			out = append(out, p)
		}
	}
	return out
}

// ListAllServices returns every published service in the network:
// local services plus each roster member's registry, asked over the
// QUIC control plane (遗留 13 / P3). Members that do not answer
// within the budget are listed in unreachable (by device name) and
// do not fail the call — "far away and silent" is not "has no
// services". With no RemoteLister (tests, or a daemon built without
// one) only local services are returned, and unreachable names
// every other roster device, so the caller can tell the difference.
// Remote health is the target's last probe, refreshed by the target
// on publish; this daemon does not re-probe remote ports.
func (e *Engine) ListAllServices(ctx context.Context) (services []core.Service, unreachable []string, err error) {
	local, err := e.ListServices()
	if err != nil {
		return nil, nil, err
	}
	services = append(services, local...)
	roster, err := e.Store.Roster()
	if err != nil {
		return services, nil, err
	}
	e.noteRoster(roster)
	if e.RemoteLister == nil {
		for _, d := range roster {
			if d.PeerID != e.Self {
				unreachable = append(unreachable, string(d.Name))
			}
		}
		sort.Strings(unreachable)
		return services, unreachable, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for _, d := range roster {
		if d.PeerID == e.Self {
			continue
		}
		if err := ctx.Err(); err != nil {
			unreachable = append(unreachable, string(d.Name))
			continue
		}
		devCtx, devCancel := context.WithTimeout(ctx, 5*time.Second)
		remote, rerr := e.RemoteLister.ListServices(devCtx, d.PeerID)
		devCancel()
		if rerr != nil {
			unreachable = append(unreachable, string(d.Name))
			continue
		}
		services = append(services, remote...)
	}
	sort.Slice(services, func(i, j int) bool { return services[i].Name < services[j].Name })
	sort.Strings(unreachable)
	return services, unreachable, nil
}

// Resolve finds a service by name (R38/R39). The lookup is pure
// roster + local registry: no DNS is ever consulted, so a .internal
// name can never leak to a public resolver (R105).
//
//   - Local device + service part: the service must be published
//     locally; its port is known.
//   - Remote device: the target's registry is asked over the QUIC
//     control plane (RemoteLister, 3s budget). When it answers, the
//     real port/proto/health come back — the I2 port-0 return is
//     gone. When it does not answer (or no lister is wired), the
//     port stays 0 and the Reason says the port is resolved at the
//     target when the service stream opens.
//   - Bare <device>.internal (R159): resolves to the device itself
//     (port 0, empty service name).
//
// Resolve resolves an .internal name against the roster (never public
// DNS, R105/R106) and records the lookup as an M12 DNS event.
//
//   - Unknown device: the error names the tombstone when this daemon
//     has seen the name before ("was revoked"), not "not in the
//     roster" (遗留 13).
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
		return Resolved{}, fmt.Errorf("routing: %s", e.unknownDeviceReason(parsed.Device))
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
	if e.RemoteLister != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if remote, err := e.RemoteLister.ListServices(ctx, dev.PeerID); err == nil {
			for _, svc := range remote {
				if strings.EqualFold(svc.Name, parsed.Full) {
					return Resolved{
						Service: svc,
						Device:  dev,
						Paths:   paths,
						Via:     via,
						Reason:  "published on the remote device (port read from its registry)",
					}, nil
				}
			}
			return Resolved{}, fmt.Errorf("routing: service %q is not published on device %q (remote registry answers, no such service)", parsed.Full, parsed.Device)
		}
	}
	return Resolved{
		Service: core.Service{Name: parsed.Full, Device: dev.Name, Proto: "tcp", Health: core.HealthUnknown},
		Device:  dev,
		Paths:   paths,
		Via:     via,
		Reason:  "remote device: port is resolved at the target when the service stream opens (remote registry did not answer)",
	}, nil
}

// --- route explanation ---

// ListRules returns the rules in R150 match order (most specific
// first): the stored user rules, then the built-in default rule
// (.internal -> direct) last.
func (e *Engine) ListRules() []Rule {
	rules, err := e.Rules()
	if err != nil {
		return []Rule{DefaultRule}
	}
	return append(rules, DefaultRule)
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

// Explain says where a destination goes and why (R41), from the
// roster and the candidate paths only — it never dials. Via is
// direct, relay, via or blocked (transit is I4). RTT is always 0
// here; a measured RTT comes from ExplainProbed, which dials the
// destination device. The decision is recorded as an M12
// route-decision event (G05).
//
// Rule order: a matching user rule decides first (and names itself
// in the reason, so `route explain` says which rule fired and why);
// otherwise the .internal/roster logic below applies, then the exit
// policy for public destinations.
func (e *Engine) Explain(dst string) (RouteExplanation, error) {
	ex, err := e.ExplainWithApp("", dst)
	if err == nil {
		e.recordDecision(dst, ex, 0)
	}
	return ex, err
}

// ExplainWithApp is Explain with the calling app known (R150 layer
// 1-2 need it; the RPC carries it in ExplainRouteRequest.app).
func (e *Engine) ExplainWithApp(app, dst string) (RouteExplanation, error) {
	dst = strings.TrimSpace(dst)
	if dst == "" {
		return RouteExplanation{}, errors.New("routing: empty destination")
	}
	if rules, err := e.Rules(); err == nil {
		if r, ok := MatchRule(rules, app, dst); ok {
			return e.explainRule(dst, r), nil
		}
	}
	if parsed, ok := ParseInternalName(dst); ok {
		dev, found := e.deviceByName(parsed.Device)
		if !found {
			return RouteExplanation{
				Destination: dst, Via: "blocked",
				Reason: e.unknownDeviceReason(parsed.Device),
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
				Reason: fmt.Sprintf("roster member %q with %d direct address(es); service dial tries direct first and falls back to a relay on failure (whether the service exists is checked at the target when the service stream opens)", parsed.Device, len(dev.Addrs)),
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
	if ip, err := netip.ParseAddr(dst); err == nil {
		// Normalize first: a 4-in-6 literal
		// (::ffff:100.64.x.y) is the same address as its
		// 4-byte form, but Prefix.Contains and == would both
		// miss it (m-2, I5 wave B review; doctor checkTUN
		// already Unmaps).
		ip = ip.Unmap()
		if TUNNetwork.Contains(ip) {
			// A TUN-network address belongs to a roster
			// device (or to us): the packet goes through the
			// TUN device and the mesh, direct to that device.
			// No proto change: Via stays "direct"/"blocked",
			// the TUN leg is named in the Reason.
			if ip == TUNAddressFor(e.Self) {
				return RouteExplanation{
					Destination: dst, Via: "direct",
					Reason: "this device's TUN address: delivered locally through the TUN device",
				}, nil
			}
			if dev, ok := e.deviceByTUNAddr(ip); ok {
				return RouteExplanation{
					Destination: dst, Via: "direct",
					Reason: fmt.Sprintf("TUN address of roster device %q: via the TUN device (100.64.0.0/10) to that device", dev.Name),
				}, nil
			}
			return RouteExplanation{
				Destination: dst, Via: "blocked",
				Reason: fmt.Sprintf("TUN address %s belongs to no roster device (TUN addresses are derived from PeerIDs; the owner is not in the network)", ip),
			}, nil
		}
		_ = ip
		return RouteExplanation{
			Destination: dst, Via: "direct",
			Reason: "IP literal: default direct exit (no rule matched; the address is used as given)",
		}, nil
	}
	// A public name: the exit policy decides (R107/R108). With no
	// policy the exit is direct (mihomo MATCH,DIRECT).
	exits, policy, _ := e.Policy()
	exit, err := SelectExit(exits, policy)
	if err != nil {
		return RouteExplanation{
			Destination: dst, Via: "blocked",
			Reason: fmt.Sprintf("public name: %v", err),
		}, nil
	}
	if exit.Name != "" {
		return RouteExplanation{
			Destination: dst, Via: "via",
			Reason: fmt.Sprintf("public name: exit policy selects exit %q (device %s, region %q)", exit.Name, exit.Peer, exit.Region),
		}, nil
	}
	return RouteExplanation{
		Destination: dst, Via: "direct",
		Reason: "public name: default direct exit (no rule matched; .internal names never leave the network)",
	}, nil
}

// explainRule renders the explanation for a destination decided by
// a user rule, naming the rule that fired (R41: "why" includes the
// rule, not just the verdict).
func (e *Engine) explainRule(dst string, r Rule) RouteExplanation {
	ruleDesc := fmt.Sprintf("rule layer %d app=%q domain=%q cidr=%q action=%s priority=%d", r.Layer(), r.App, r.Domain, r.CIDR, r.Action, r.Priority)
	if r.Exact {
		ruleDesc += " (exact domain)"
	}
	switch r.Action {
	case ActionBlock:
		return RouteExplanation{Destination: dst, Via: "blocked", Reason: "blocked by " + ruleDesc}
	case ActionVia:
		target := r.ViaTarget
		if strings.HasPrefix(target, "exit:") {
			// A device exit needs the exit-forward protocol (I5):
			// never silently go direct, never pretend the via
			// happened — block with the reason.
			return RouteExplanation{Destination: dst, Via: "blocked", Reason: fmt.Sprintf("rule wants exit %q, but device exits need the exit-forward protocol (not in I4); blocking instead of drifting: %s", target, ruleDesc)}
		}
		return RouteExplanation{Destination: dst, Via: "via", Reason: fmt.Sprintf("via upstream %s per %s", target, ruleDesc)}
	default:
		return RouteExplanation{Destination: dst, Via: "direct", Reason: "direct per " + ruleDesc}
	}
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
	return e.ExplainProbedWithApp(ctx, "", dst)
}

// ExplainProbedWithApp is ExplainProbed with the calling app known
// (R150 layer 1): the probe dials the same device the app-scoped
// explanation names.
func (e *Engine) ExplainProbedWithApp(ctx context.Context, app, dst string) (RouteExplanation, error) {
	ex, err := e.ExplainWithApp(app, dst)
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
	e.RecordMeasurement(dev.PeerID, ex.RTT, 0)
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
