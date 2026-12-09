package routing

import (
	"fmt"
	"net"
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
// port. Do not publish a service on 18081, and do not run another
// backend on it — the daemon binds it at startup, so anything else
// there fails with "address already in use", and the publish health
// probe (a bare TCP connect) would mistake the hand-off listener for
// a live backend. (B8; telling the probe apart from a real backend
// is I4 polish — a TCP connect cannot say what protocol serves a
// port.)
//
// No external controller in I2: nothing in the daemon or the CLI
// talks to mihomo over HTTP, and the controller is the half of the
// hub.Parse startup that races mihomo's own log.SetLevel against
// the controller server's first log line (a data race inside
// mihomo v1.19.34, caught by -race). If a future iteration wants
// the controller for doctor/diagnosis, re-add it then — and re-run
// -race over the entry tests.
//
// Rules: .internal -> the nexus-internal SOCKS5 upstream (this
// daemon's own SOCKS5 server, which resolves against the roster and
// never touches DNS); everything else -> DIRECT. The `no-resolve`
// qualifier on the .internal rule tells mihomo not to resolve the
// name for rule matching at all — the domain is passed through to
// the SOCKS5 upstream unresolved, which is what makes the
// never-leaks-to-public-DNS property hold at the mihomo layer too
// (the resolver-level test proves it; see entry_test.go).
//
// Reload (I4): SetRule in I2 is Unimplemented, so the entry renders
// its config once at Start. The hub.Parse reload path SPK-3 verified
// (re-Parse with new YAML) is what I4's rule push will use; nothing
// in I2 calls it.

// EntryConfig tunes the unified entry. Zero values mean the defaults.
type EntryConfig struct {
	MixedPort     int // SOCKS5+HTTP mixed port, default 1080
	HTTPPort      int // HTTP proxy port, default 8080
	InternalSOCKS int // M5 internal SOCKS5 hand-off port, default 18081
	// DNS lists the upstream nameservers mihomo uses for public
	// names. .internal names never reach them (see above).
	DNS []string
}

// DefaultEntryConfig returns the I2 entry ports.
func DefaultEntryConfig() EntryConfig {
	return EntryConfig{
		MixedPort:     1080,
		HTTPPort:      8080,
		InternalSOCKS: 18081,
		DNS:           []string{"223.5.5.5"},
	}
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
	if len(c.DNS) > 0 {
		d.DNS = c.DNS
	}
	return d
}

// renderEntryYAML renders the mihomo config for the entry. It is a
// pure function so tests can assert on it (bind-address, rules,
// ports) without starting mihomo.
func renderEntryYAML(cfg EntryConfig) string {
	var b strings.Builder
	fmt.Fprintf(&b, "mode: rule\n")
	fmt.Fprintf(&b, "log-level: warning\n")
	fmt.Fprintf(&b, "ipv6: false\n")
	fmt.Fprintf(&b, "bind-address: 127.0.0.1\n")
	fmt.Fprintf(&b, "mixed-port: %d\n", cfg.MixedPort)
	fmt.Fprintf(&b, "port: %d\n", cfg.HTTPPort)
	fmt.Fprintf(&b, "dns:\n")
	fmt.Fprintf(&b, "  enable: true\n")
	fmt.Fprintf(&b, "  ipv6: false\n")
	fmt.Fprintf(&b, "  nameserver:\n")
	for _, ns := range cfg.DNS {
		fmt.Fprintf(&b, "    - %s\n", ns)
	}
	fmt.Fprintf(&b, "proxies:\n")
	fmt.Fprintf(&b, "  - name: nexus-internal\n")
	fmt.Fprintf(&b, "    type: socks5\n")
	fmt.Fprintf(&b, "    server: 127.0.0.1\n")
	fmt.Fprintf(&b, "    port: %d\n", cfg.InternalSOCKS)
	fmt.Fprintf(&b, "rules:\n")
	fmt.Fprintf(&b, "  - DOMAIN-SUFFIX,internal,nexus-internal,no-resolve\n")
	fmt.Fprintf(&b, "  - MATCH,DIRECT\n")
	return b.String()
}

// Entry is the unified entry: mihomo (mixed-port + HTTP proxy) in
// front, M5's internal SOCKS5 server behind it for .internal names.
type Entry struct {
	engine *Engine
	cfg    EntryConfig
	socks  *socks5Server
	// started tracks whether hub.Parse has applied a config, so Stop
	// only calls executor.Shutdown when there is something to stop.
	started bool
}

// NewEntry builds an Entry over engine. cfg zero values become the
// defaults.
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
// A partial bind is a failure, not a success (B7): hub.Parse
// returns nil even when one of mihomo's listeners cannot bind (the
// bind error only appears in mihomo's log), so Start verifies both
// ports actually accept TCP after Parse and returns an error naming
// any port that never comes up. The daemon keeps running QUIC on a
// Start error, but its log then says the entry failed instead of
// claiming it is listening.
func (en *Entry) Start() error {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", en.cfg.InternalSOCKS))
	if err != nil {
		return fmt.Errorf("routing: internal SOCKS5 listen 127.0.0.1:%d: %w", en.cfg.InternalSOCKS, err)
	}
	en.socks = &socks5Server{engine: en.engine, listener: ln}
	go en.socks.serve()

	route.SetEmbedMode(true)
	yaml := renderEntryYAML(en.cfg)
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
		return fmt.Errorf("routing: unified entry port(s) %v on 127.0.0.1 already in use; entry is down, QUIC service access still works", bad)
	}
	if err := hub.Parse([]byte(yaml)); err != nil {
		ln.Close()
		return fmt.Errorf("routing: mihomo hub.Parse: %w", err)
	}
	// Verify the listeners hub.Parse was asked for: a port taken by
	// another process (or any other bind failure) must surface here
	// as a Start error, not as a daemon that claims to listen.
	if bad := en.unboundPorts(); len(bad) > 0 {
		executor.Shutdown()
		ln.Close()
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

// Stop shuts the entry down: mihomo first, then the internal SOCKS5
// listener. It is safe to call on an unstarted Entry.
func (en *Entry) Stop() error {
	if en.started {
		executor.Shutdown()
		en.started = false
	}
	if en.socks != nil && en.socks.listener != nil {
		return en.socks.listener.Close()
	}
	return nil
}
