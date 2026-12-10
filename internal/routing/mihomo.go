package routing

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/medivhc/nexus-go/internal/observe"
	"github.com/metacubex/mihomo/hub"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/hub/route"
)

// mihomo embedding (SPK-3, verified against mihomo v1.19.34):
// hub.Parse + route.SetEmbedMode(true). This file is the only place
// in the repo that imports mihomo; the Engine never sees it.
//
// Entry ports (I2): mixed-port (SOCKS5+HTTP) 1080, HTTP proxy port
// 8080, internal SOCKS5 hand-off 127.0.0.1:18081. Everything binds
// 127.0.0.1 only (R40) via bind-address.
//
// 18081 is a RESERVED internal port: it is the hand-off between
// mihomo and this daemon's own SOCKS5 server, not a user service
// port. Do not publish a service on 18081 (Publish refuses it),
// and do not run another backend on it — the daemon binds it at
// startup, so anything else there fails with "address already in
// use", and the publish health probe (TCP + application layer)
// would mistake the hand-off listener for a live backend. (B8; the
// probe now refuses 18081 outright — see engine.go
// probeLocalService — and EntryConfig.Validate refuses any entry
// port that collides with it.)
//
// external-controller (I4, 遗留 14): the controller is back in the
// entry config (default 127.0.0.1:9090), so doctor/diagnosis can
// talk to mihomo over HTTP. It was removed in I2 because it is one
// half of the upstream -race in mihomo v1.19.34 (see race_test.go);
// it is back because the controller is needed for live diagnosis,
// and the -race skip on the Entry tests stays in place — the race
// is upstream and unfixable from here (v1.19.34 is the latest
// release; see the I4 verdict in race_test.go).
//
// Rules (I4, R142): user rules are rendered into the mihomo config
// and re-applied with hub.Parse on every SetRule (Entry.Reload,
// driven by Engine.OnRulesChanged). The render maps:
//
//	domain suffix -> DOMAIN-SUFFIX,<domain>,<target>,no-resolve
//	exact domain  -> DOMAIN,<domain>,<target>,no-resolve
//	CIDR          -> IP-CIDR,<cidr>,<target>,no-resolve
//	app only (L2) -> PROCESS-NAME,<app>,<target>
//	app+domain    -> AND,((PROCESS-NAME,<app>),(DOMAIN-SUFFIX|DOMAIN,<domain>,no-resolve)),<target>
//	app+CIDR      -> AND,((PROCESS-NAME,<app>),(IP-CIDR,<cidr>,no-resolve)),<target>
//	app+domain+CIDR -> two AND lines, one per selector (N1): the
//	  engine matches a hostname against Domain and an IP literal
//	  against CIDR (rules.go), so the two halves are alternatives,
//	  exactly as the two separate lines a plain rule renders.
//	direct        -> DIRECT
//	block         -> REJECT
//	via (socks5 upstream) -> nexus-via (a SOCKS5 proxy group at
//	  the rule's ViaTarget; the daemon's SOCKS5 layer dials it)
//	via (exit:<device>)   -> REJECT with a comment: a device exit
//	  needs the exit-forward protocol (I5) and must never
//	  silently go direct.
//
// App rules (R150 L1/L2) are enforced by mihomo, not only by the
// engine's Explain/Simulate diagnostics (review M1, fix-i4-review1):
// mihomo v1.19.34 parses PROCESS-NAME (Linux netlink INET_DIAG +
// /proc, macOS sysctl pcblist, Windows GetExtendedTcpTable/UdpTable,
// FreeBSD amd64) and AND logic rules, and the process lookup runs
// on the inbound connection's source socket — for the mixed-port
// SOCKS5/HTTP entry that socket belongs to the app itself — so the
// lines enforce in the data plane, in embed mode, on all three
// platforms. The app name is the executable basename mihomo
// resolves (Linux /proc/<pid>/exe, Windows image name: "chrome" on
// Linux/macOS, "chrome.exe" on Windows). Limits, stated honestly:
// the lookup needs the connecting socket still open and visible to
// the daemon (same user, /proc readable); when it cannot resolve
// the process the rule simply does not match and traffic falls
// through to the next rule — a block rule then fails open. The
// render orders app-scoped rules before the .internal catch-all so
// they win for their app exactly as MatchRule orders them above
// the built-in default; plain rules stay after .internal so a user
// suffix can never swallow .internal routing for other apps.
//
// .internal still goes to nexus-internal (the daemon's own SOCKS5
// server, which resolves against the roster and never touches
// DNS); everything else falls through to MATCH,DIRECT.
//
// Reload (I4): SetRule in I2 was Unimplemented, so the entry
// rendered its config once at Start. The hub.Parse reload path
// SPK-3 verified (re-Parse with new YAML) is what rule push uses;
// the entry keeps its current rules and re-renders on Reload.

// EntryConfig tunes the unified entry. Zero values mean the defaults.
type EntryConfig struct {
	MixedPort     int // SOCKS5+HTTP mixed port, default 1080
	HTTPPort      int // HTTP proxy port, default 8080
	InternalSOCKS int // M5 internal SOCKS5 hand-off port, default 18081
	// InternalDNS is the port of the daemon's own .internal DNS
	// authority (internal_dns.go). 0 means "not started": the
	// nameserver-policy line is omitted. Entry.Start always starts
	// the authority and fills this in before rendering.
	InternalDNS int
	// ExternalController is the mihomo external-controller listen
	// address. "" disables it: no external-controller line is
	// rendered, no /version probe runs, and ControllerStatus()
	// reports nil (not configured). This is the one field where
	// empty means "off", not "use the default" — withDefaults
	// preserves an explicit "" instead of restoring 127.0.0.1:9090
	// (I5-E2, m11: the old withDefaults made "" mean the default,
	// so the controller could not be disabled through NewEntry at
	// all, and the nil branch of ControllerStatus() was dead code).
	// Callers that want the default pass DefaultEntryConfig(),
	// which sets 127.0.0.1:9090; a bare EntryConfig{} disables the
	// controller.
	ExternalController string
	// UpstreamSOCKS5 is the optional upstream SOCKS5 proxy used for
	// public UDP via SOCKS5 UDP ASSOCIATE (R111) and for via rules
	// whose target is a socks5:// URL. "" means "no upstream":
	// public UDP goes out directly (R102).
	UpstreamSOCKS5 string
	// DNS lists the upstream nameservers mihomo uses for public
	// names. .internal names never reach them (see above).
	DNS []string
}

// DefaultEntryConfig returns the I2 entry ports.
func DefaultEntryConfig() EntryConfig {
	return EntryConfig{
		MixedPort:          1080,
		HTTPPort:           8080,
		InternalSOCKS:      18081,
		ExternalController: "127.0.0.1:9090",
		DNS:                []string{"223.5.5.5"},
	}
}

// Validate rejects entry configs that cannot work: ports out of
// range, two entry ports colliding, or any user-facing port sitting
// on the reserved hand-off port 18081 (B8 — the daemon's own
// listener would be shadowed and the publish probe would lie).
// It runs before Start binds anything, so a bad config fails fast
// with the port named instead of half-starting.
func (c EntryConfig) Validate() error {
	cfg := c.withDefaults()
	for name, port := range map[string]int{"mixed-port": cfg.MixedPort, "http-port": cfg.HTTPPort, "internal-socks": cfg.InternalSOCKS} {
		if port < 1 || port > 65535 {
			return fmt.Errorf("routing: entry %s port %d out of range", name, port)
		}
	}
	if cfg.MixedPort == cfg.HTTPPort {
		return fmt.Errorf("routing: entry mixed-port and http-port collide on %d", cfg.MixedPort)
	}
	if cfg.MixedPort == cfg.InternalSOCKS || cfg.HTTPPort == cfg.InternalSOCKS {
		return fmt.Errorf("routing: entry port collides with the reserved internal hand-off port %d (B8)", cfg.InternalSOCKS)
	}
	if cfg.MixedPort == ReservedInternalPort || cfg.HTTPPort == ReservedInternalPort {
		return fmt.Errorf("routing: entry port %d is the reserved internal hand-off port (B8)", ReservedInternalPort)
	}
	if cfg.ExternalController != "" {
		if _, _, err := net.SplitHostPort(cfg.ExternalController); err != nil {
			return fmt.Errorf("routing: bad external-controller address %q: %w", cfg.ExternalController, err)
		}
	}
	if cfg.UpstreamSOCKS5 != "" {
		if _, _, err := net.SplitHostPort(cfg.UpstreamSOCKS5); err != nil {
			return fmt.Errorf("routing: bad upstream SOCKS5 address %q: %w", cfg.UpstreamSOCKS5, err)
		}
	}
	return nil
}

func (c EntryConfig) withDefaults() EntryConfig {
	d := DefaultEntryConfig()
	if c.MixedPort != 0 {
		d.MixedPort = c.MixedPort
	}
	if c.HTTPPort != 0 {
		d.HTTPPort = c.HTTPPort
	}
	if c.InternalSOCKS != 0 {
		d.InternalSOCKS = c.InternalSOCKS
	}
	// ExternalController is the exception to "zero means default":
	// "" disables the controller (see the field comment), so it is
	// copied verbatim instead of defaulted. A caller that wants the
	// default passes DefaultEntryConfig() (or sets the address).
	d.ExternalController = c.ExternalController
	if c.UpstreamSOCKS5 != "" {
		d.UpstreamSOCKS5 = c.UpstreamSOCKS5
	}
	if len(c.DNS) > 0 {
		d.DNS = c.DNS
	}
	return d
}

// renderEntryYAML renders the mihomo config for the entry. It is a
// pure function so tests can assert on it (bind-address, rules,
// ports) without starting mihomo. rules are the user rules in R150
// order; the .internal rule sits between the app-scoped rules (which
// must win for their app, as in MatchRule) and the plain rules (which
// must never swallow .internal names for other apps).
func renderEntryYAML(cfg EntryConfig, rules []Rule) string {
	var b strings.Builder
	fmt.Fprintf(&b, "mode: rule\n")
	fmt.Fprintf(&b, "log-level: warning\n")
	fmt.Fprintf(&b, "ipv6: false\n")
	fmt.Fprintf(&b, "bind-address: 127.0.0.1\n")
	fmt.Fprintf(&b, "mixed-port: %d\n", cfg.MixedPort)
	fmt.Fprintf(&b, "port: %d\n", cfg.HTTPPort)
	if cfg.ExternalController != "" {
		fmt.Fprintf(&b, "external-controller: %s\n", cfg.ExternalController)
	}
	fmt.Fprintf(&b, "dns:\n")
	fmt.Fprintf(&b, "  enable: true\n")
	fmt.Fprintf(&b, "  ipv6: false\n")
	fmt.Fprintf(&b, "  nameserver:\n")
	for _, ns := range cfg.DNS {
		fmt.Fprintf(&b, "    - %s\n", ns)
	}
	// The .internal authority (internal_dns.go): mihomo's UDP path
	// resolves every domain target to an IP before the datagram
	// reaches a proxy, so .internal names need a local answer —
	// public DNS has none. The policy sends only +.internal to
	// the daemon's own server; everything else uses the
	// configured nameservers above.
	if cfg.InternalDNS != 0 {
		fmt.Fprintf(&b, "  nameserver-policy:\n")
		fmt.Fprintf(&b, "    \"+.internal\": \"127.0.0.1:%d\"\n", cfg.InternalDNS)
	}
	// Via rules that point at a socks5 upstream need one proxy
	// group per distinct upstream; collect them first so the
	// proxies section is complete before the rules reference it.
	viaProxies := map[string]string{} // upstream -> group name
	viaNames := []string{}
	for _, r := range rules {
		if r.Action != ActionVia || !strings.HasPrefix(r.ViaTarget, "socks5://") {
			continue
		}
		up := strings.TrimPrefix(r.ViaTarget, "socks5://")
		if _, ok := viaProxies[up]; !ok {
			name := fmt.Sprintf("nexus-via-%d", len(viaNames)+1)
			viaProxies[up] = name
			viaNames = append(viaNames, up)
		}
	}
	fmt.Fprintf(&b, "proxies:\n")
	fmt.Fprintf(&b, "  - name: nexus-internal\n")
	fmt.Fprintf(&b, "    type: socks5\n")
	fmt.Fprintf(&b, "    server: 127.0.0.1\n")
	fmt.Fprintf(&b, "    port: %d\n", cfg.InternalSOCKS)
	// udp: true is load-bearing, not cosmetic: mihomo's rule
	// matcher skips a proxy for UDP traffic when its
	// SupportUDP() is false ("<name> UDP is not supported"),
	// so without this line the DOMAIN-SUFFIX,internal rule
	// silently falls through to MATCH,DIRECT for every UDP
	// packet — and DIRECT then fails resolving .internal
	// ("couldn't find ip") because the name is not in public
	// DNS. Live-caught 2026-12-09: UDP .internal via the
	// mixed port timed out while TCP worked and UDP via the
	// internal SOCKS directly echoed fine.
	fmt.Fprintf(&b, "    udp: true\n")
	for _, up := range viaNames {
		host, port, _ := net.SplitHostPort(up)
		fmt.Fprintf(&b, "  - name: %s\n", viaProxies[up])
		fmt.Fprintf(&b, "    type: socks5\n")
		fmt.Fprintf(&b, "    server: %s\n", host)
		fmt.Fprintf(&b, "    port: %s\n", port)
		// Same SupportUDP gate as nexus-internal: a via rule
		// over UDP must be able to match its proxy.
		fmt.Fprintf(&b, "    udp: true\n")
	}
	fmt.Fprintf(&b, "rules:\n")
	// App-scoped rules (R150 L1/L2) render before the .internal
	// catch-all: they win for their app exactly as MatchRule
	// orders them above the built-in default. A non-app rule can
	// never swallow .internal traffic for another app, so only
	// app-scoped lines go first; plain rules stay after .internal
	// (see the guard note there).
	for _, r := range rules {
		if r.App == "" {
			continue
		}
		for _, line := range mihomoAppRuleLine(r, viaProxies) {
			fmt.Fprintf(&b, "  - %s\n", line)
		}
	}
	fmt.Fprintf(&b, "  - DOMAIN-SUFFIX,internal,nexus-internal,no-resolve\n")
	for _, r := range rules {
		if r.App != "" {
			continue
		}
		target := mihomoTarget(r, viaProxies)
		if r.Domain != "" {
			kind := "DOMAIN-SUFFIX"
			if r.Exact {
				kind = "DOMAIN"
			}
			fmt.Fprintf(&b, "  - %s,%s,%s,no-resolve\n", kind, r.Domain, target)
		}
		if r.CIDR != "" {
			fmt.Fprintf(&b, "  - IP-CIDR,%s,%s,no-resolve\n", r.CIDR, target)
		}
	}
	fmt.Fprintf(&b, "  - MATCH,DIRECT\n")
	return b.String()
}

// mihomoAppRuleLine renders one app-scoped rule (R150 L1/L2) as one
// or two mihomo rule lines (see the package comment for why
// PROCESS-NAME + AND enforce here). ValidateRule already rejects app
// names that would break the comma/paren-delimited line format.
//
// A rule with both Domain and CIDR renders TWO AND lines, one per
// selector — the same OR the engine applies (Rule.Matches tests a
// hostname against Domain, an IP literal against CIDR) and the same
// two-line shape a plain (non-app) rule already renders. Rendering a
// single line would silently drop the other half (review N1: the
// CIDR half of an app block rule failed open in the data plane while
// Explain/Simulate claimed it applied). Rejecting the combination in
// ValidateRule was the alternative; it was not chosen because the
// combination is expressible and already storable, the engine
// semantics for it are defined, and the plain-rule render already
// proves the two-line shape is the consistent one.
func mihomoAppRuleLine(r Rule, viaProxies map[string]string) []string {
	target := mihomoTarget(r, viaProxies)
	if r.Domain == "" && r.CIDR == "" {
		// L2: app only.
		return []string{fmt.Sprintf("PROCESS-NAME,%s,%s", r.App, target)}
	}
	// L1: app AND (domain and/or CIDR) — one AND line per selector.
	var lines []string
	if r.Domain != "" {
		kind := "DOMAIN-SUFFIX"
		if r.Exact {
			kind = "DOMAIN"
		}
		lines = append(lines, fmt.Sprintf("AND,((PROCESS-NAME,%s),(%s,%s,no-resolve)),%s", r.App, kind, r.Domain, target))
	}
	if r.CIDR != "" {
		lines = append(lines, fmt.Sprintf("AND,((PROCESS-NAME,%s),(IP-CIDR,%s,no-resolve)),%s", r.App, r.CIDR, target))
	}
	return lines
}

// mihomoTarget maps a rule action to a mihomo rule target. A device
// exit (exit:<device>) maps to REJECT: without the exit-forward
// protocol the traffic must not silently go DIRECT (R107).
func mihomoTarget(r Rule, viaProxies map[string]string) string {
	switch r.Action {
	case ActionBlock:
		return "REJECT"
	case ActionVia:
		if strings.HasPrefix(r.ViaTarget, "socks5://") {
			if name, ok := viaProxies[strings.TrimPrefix(r.ViaTarget, "socks5://")]; ok {
				return name
			}
		}
		return "REJECT"
	default:
		return "DIRECT"
	}
}

// Entry is the unified entry: mihomo (mixed-port + HTTP proxy) in
// front, M5's internal SOCKS5 server behind it for .internal names.
type Entry struct {
	engine *Engine
	cfg    EntryConfig
	socks  *socks5Server
	// dns is the .internal DNS authority (internal_dns.go): it
	// answers the +.internal nameserver-policy mihomo is rendered
	// with, so UDP targets resolve to an address the SOCKS5 layer
	// can reverse back to the service name.
	dns *internalDNS
	// started tracks whether hub.Parse has applied a config, so Stop
	// only calls executor.Shutdown when there is something to stop.
	started bool
	// rules is the last rendered user rule set (R150 order).
	rules []Rule
	// controllerOK/controllerErr record the external-controller
	// outcome at Start (I5-D6, M7 note): nil means no controller
	// was configured (ExternalController == ""), true means
	// mihomo's controller answered /version after Parse, false
	// means it did not, with the reason in controllerErr. Like
	// entry_ok it is start-time status — a controller that dies
	// later is caught by doctor's live probe, not by re-reading
	// this. It is deliberately NOT folded into entry_ok: the
	// controller is the diagnosis API, not the unified entry
	// (SOCKS5 + HTTP), and its bind failure must not fail Start.
	controllerOK  *bool
	controllerErr string
}

// NewEntry builds an Entry over engine. cfg zero values become the
// defaults, except ExternalController: "" disables the controller
// (see the field comment). Callers that want the default controller
// start from DefaultEntryConfig().
func NewEntry(engine *Engine, cfg EntryConfig) *Entry {
	cfg = cfg.withDefaults()
	return &Entry{engine: engine, cfg: cfg}
}

// Config returns the effective config (ports + DNS).
func (en *Entry) Config() EntryConfig { return en.cfg }

// Start brings up the internal SOCKS5 hand-off first (mihomo dials
// it as soon as its rules apply), then applies the mihomo config.
// The internal SOCKS5 listener binds 127.0.0.1 only.
//
// A partial bind is a failure, not a success (B7, 遗留 22): hub.Parse
// returns nil even when one of mihomo's listeners cannot bind (the
// bind error only appears in mihomo's log), so Start verifies both
// ports actually accept TCP after Parse and returns an error naming
// any port that never comes up. The daemon keeps running QUIC on a
// Start error, but its log then says the entry failed instead of
// claiming it is listening — and daemon.json records entry_ok=false
// so `nexus doctor` and the console can see it.
func (en *Entry) Start() error {
	if err := en.cfg.Validate(); err != nil {
		return err
	}
	// The external-controller outcome is recorded here, on every
	// Start, even when Start itself fails: a dead controller must
	// be visible in daemon.json, not only in the log (M7, I5-D6).
	// Disabled ("") stays nil. A held port is recorded at once
	// and never probed — a squatter answering /version would
	// otherwise masquerade as our controller (the B7 squatter
	// rule, applied to the controller). A bindable port starts
	// as "not started" and is overwritten by the probe below
	// once hub.Parse has run.
	en.controllerOK, en.controllerErr = nil, ""
	controllerHeld := false
	if en.cfg.ExternalController != "" {
		if held, reason := en.controllerPreflight(); held {
			controllerHeld = true
			en.controllerOK, en.controllerErr = boolPtr(false), reason
		} else {
			en.controllerOK, en.controllerErr = boolPtr(false), "external-controller not started: entry failed to start"
		}
	}
	if en.engine != nil {
		if rules, err := en.engine.Rules(); err == nil {
			en.rules = rules
		}
	}
	// The .internal DNS authority first: mihomo is rendered with
	// a nameserver-policy pointing at it, and the internal SOCKS5
	// server reverses its allocations back to service names.
	// Without it UDP .internal has no answer (see internal_dns.go).
	dnsSrv, err := newInternalDNS()
	if err != nil {
		return fmt.Errorf("routing: internal DNS: %w", err)
	}
	en.dns = dnsSrv
	en.cfg.InternalDNS = dnsSrv.Port()
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", en.cfg.InternalSOCKS))
	if err != nil {
		dnsSrv.Close()
		return fmt.Errorf("routing: internal SOCKS5 listen 127.0.0.1:%d: %w", en.cfg.InternalSOCKS, err)
	}
	en.socks = &socks5Server{engine: en.engine, listener: ln, upstream: en.cfg.UpstreamSOCKS5, resolveIP: dnsSrv.Lookup}
	go en.socks.serve()

	route.SetEmbedMode(true)
	yaml := renderEntryYAML(en.cfg, en.rules)
	// Pre-flight bind check (B7): hub.Parse swallows mihomo's bind
	// errors, and a post-Parse TCP probe cannot tell a squatter's
	// listener from mihomo's — any process that accepts TCP makes
	// the probe pass. So check bindability first, while the ports
	// are still ours to claim: if another process already holds one,
	// Start fails here naming that port instead of claiming to
	// listen. The check is bind-then-close; a squatter that grabs
	// the port in the tiny window between the check and Parse is NOT
	// caught by the post-Parse probe below (the squatter accepts the
	// probe TCP connect, so it passes) — that window is accepted as
	// residual risk, not covered.
	if bad := en.preflightPorts(); len(bad) > 0 {
		ln.Close()
		dnsSrv.Close()
		return fmt.Errorf("routing: unified entry port(s) %v on 127.0.0.1 already in use; entry is down, QUIC service access still works", bad)
	}
	if err := hub.Parse([]byte(yaml)); err != nil {
		ln.Close()
		dnsSrv.Close()
		return fmt.Errorf("routing: mihomo hub.Parse: %w", err)
	}
	// The external-controller binds asynchronously after Parse,
	// like the entry ports — probe /version, which only mihomo's
	// own controller answers with a version, rather than a bare
	// TCP dial a squatter would also pass. A held port was
	// already recorded above and is not probed. The result never
	// fails Start: entry_ok is the SOCKS5+HTTP entry only, and
	// the daemon keeps serving QUIC with a dead controller.
	if en.cfg.ExternalController != "" && !controllerHeld {
		if ok, reason := probeControllerVersion(en.cfg.ExternalController); ok {
			en.controllerOK, en.controllerErr = boolPtr(true), ""
		} else {
			en.controllerOK, en.controllerErr = boolPtr(false), reason
		}
	}
	// Verify the listeners hub.Parse was asked for: a port taken by
	// another process (or any other bind failure) must surface here
	// as a Start error, not as a daemon that claims to listen.
	if bad := en.unboundPorts(); len(bad) > 0 {
		executor.Shutdown()
		ln.Close()
		dnsSrv.Close()
		return fmt.Errorf("routing: unified entry failed to bind port(s) %v on 127.0.0.1 (already in use?); entry is down, QUIC service access still works", bad)
	}
	en.started = true
	// The entry rule set is applied: record it (M12). This is the
	// live rule-change event in V1 — user rules (SetRule) are I4,
	// but the entry's own rules take effect here, on every start.
	en.engine.observe().RuleChange(observe.RuleChange{
		At:     time.Now(),
		RuleID: "entry",
		Action: "apply",
		Summary: fmt.Sprintf("entry rules applied: DOMAIN-SUFFIX,internal->nexus-internal (:%d), MATCH,DIRECT (mixed :%d, http :%d)",
			en.cfg.InternalSOCKS, en.cfg.MixedPort, en.cfg.HTTPPort),
	})
	return nil
}

// ControllerStatus reports the external-controller outcome recorded
// at Start: nil means no controller was configured
// (ExternalController == ""), true means mihomo's controller
// answered /version after Parse, false means it did not (reason in
// the second return). It is start-time status, like entry_ok — see
// the controllerOK field. Entry_ok is untouched by this: the
// controller is the diagnosis API, not the unified entry.
func (en *Entry) ControllerStatus() (*bool, string) {
	return en.controllerOK, en.controllerErr
}

func boolPtr(b bool) *bool { return &b }

// controllerPreflight reports whether the configured controller port
// is already held by another process, with the reason. It binds and
// closes immediately, like preflightPorts (B7): the check runs while
// the port is still ours to claim, so a held port is known before
// hub.Parse — whose own bind failure would only appear in mihomo's
// log. A squatter that grabs the port in the tiny window between
// this check and Parse is NOT caught (its /version answer would
// pass the probe) — the same accepted residual risk as B7.
func (en *Entry) controllerPreflight() (held bool, reason string) {
	ln, err := net.Listen("tcp", en.cfg.ExternalController)
	if err != nil {
		return true, fmt.Sprintf("external-controller %s already in use: %v", en.cfg.ExternalController, err)
	}
	ln.Close()
	return false, ""
}

// probeControllerVersion polls the external-controller's /version
// endpoint until it answers with a mihomo version, or the budget
// runs out. A bare TCP dial would pass for any squatter; /version
// with a "version" field is mihomo's own controller answering (the
// rendered config sets no secret, so the endpoint is open).
func probeControllerVersion(addr string) (bool, string) {
	deadline := time.Now().Add(5 * time.Second)
	var last string
	for time.Now().Before(deadline) {
		if ok, why := controllerVersionOnce(addr); ok {
			return true, ""
		} else {
			last = why
		}
		time.Sleep(100 * time.Millisecond)
	}
	if last == "" {
		last = "external-controller did not answer"
	}
	return false, fmt.Sprintf("external-controller %s: %s", addr, last)
}

func controllerVersionOnce(addr string) (bool, string) {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + addr + "/version")
	if err != nil {
		return false, fmt.Sprintf("GET /version: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Sprintf("GET /version: HTTP %d", resp.StatusCode)
	}
	var body struct {
		Version string `json:"version"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return false, fmt.Sprintf("GET /version: bad JSON: %v", err)
	}
	if body.Version == "" {
		return false, "GET /version: no version in response (not mihomo's controller?)"
	}
	return true, ""
}

// preflightPorts tries to bind each entry port once and returns the
// ones already held by another process. Each successful bind is
// closed immediately so hub.Parse can bind the port itself.
func (en *Entry) preflightPorts() []int {
	var bad []int
	for _, port := range []int{en.cfg.MixedPort, en.cfg.HTTPPort} {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			bad = append(bad, port)
			continue
		}
		ln.Close()
	}
	return bad
}

// unboundPorts polls the mixed and HTTP ports until each accepts a
// TCP connection (mihomo binds them asynchronously after Parse) and
// returns the ones that never come up within the budget.
func (en *Entry) unboundPorts() []int {
	deadline := time.Now().Add(5 * time.Second)
	var bad []int
	for _, port := range []int{en.cfg.MixedPort, en.cfg.HTTPPort} {
		up := false
		for time.Now().Before(deadline) {
			if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond); err == nil {
				c.Close()
				up = true
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if !up {
			bad = append(bad, port)
		}
	}
	return bad
}

// Reload re-renders the mihomo config with a new rule set and
// re-applies it (R142 rule push). It is what Engine.OnRulesChanged
// calls after every SetRule/ApplyPolicyBundle/Rollback, so a rule
// takes effect without a daemon restart. On an unstarted Entry it
// only records the rules for the next Start. A failed reload keeps
// the previous mihomo config running (hub.Parse either applies the
// new config or errors) and reports the error — the caller logs it
// loudly instead of claiming the new rules are live.
func (en *Entry) Reload(rules []Rule) error {
	en.rules = append([]Rule(nil), rules...)
	if !en.started {
		return nil
	}
	route.SetEmbedMode(true)
	if err := hub.Parse([]byte(renderEntryYAML(en.cfg, en.rules))); err != nil {
		return fmt.Errorf("routing: mihomo reload: %w", err)
	}
	if bad := en.unboundPorts(); len(bad) > 0 {
		return fmt.Errorf("routing: mihomo reload left port(s) %v unbound on 127.0.0.1", bad)
	}
	return nil
}

// Rules returns the last rendered user rule set (R150 order).
func (en *Entry) Rules() []Rule { return append([]Rule(nil), en.rules...) }

// Stop shuts the entry down: mihomo first, then the internal SOCKS5
// listener and the .internal DNS authority. It is safe to call on an
// unstarted Entry.
func (en *Entry) Stop() error {
	if en.started {
		executor.Shutdown()
		en.started = false
	}
	if en.dns != nil {
		en.dns.Close()
		en.dns = nil
	}
	if en.socks != nil && en.socks.listener != nil {
		return en.socks.listener.Close()
	}
	return nil
}
