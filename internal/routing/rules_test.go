package routing

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
)

// TestRuleLayersAndPriority checks the R150 four-layer match order:
// app+domain beats app-only beats domain-only beats the built-in
// default, and within a layer priority, then specificity, decides.
func TestRuleLayersAndPriority(t *testing.T) {
	rules := []Rule{
		{Domain: "example.com", Action: ActionBlock, Priority: 1},
		{App: "chrome", Action: ActionBlock, Priority: 1},
		{App: "chrome", Domain: "example.com", Action: ActionDirect, Priority: 1},
		{Domain: "example.com", Action: ActionVia, Priority: 5, ViaTarget: "socks5://127.0.0.1:11080"},
		{Domain: "sub.example.com", Action: ActionBlock, Priority: 5, Exact: true},
		{CIDR: "10.0.0.0/8", Action: ActionBlock, Priority: 1},
		{CIDR: "10.1.0.0/16", Action: ActionDirect, Priority: 1},
	}
	// L1 (app+domain) beats the higher-priority L3 rule.
	if m, ok := MatchRule(rules, "chrome", "example.com"); !ok || m.Action != ActionDirect {
		t.Errorf("MatchRule chrome/example.com = %+v %v, want direct (L1)", m, ok)
	}
	// L2 (app only) beats L3 when the domain rule does not match the app.
	if m, ok := MatchRule(rules, "chrome", "other.com"); !ok || m.Action != ActionBlock {
		t.Errorf("MatchRule chrome/other.com = %+v %v, want block (L2)", m, ok)
	}
	// L3: higher priority wins over the lower one on the same domain.
	if m, ok := MatchRule(rules, "", "example.com"); !ok || m.Action != ActionVia {
		t.Errorf("MatchRule example.com = %+v %v, want via (priority 5)", m, ok)
	}
	// Exact beats suffix at equal priority: sub.example.com matches
	// the exact rule first (same layer, same priority — specificity
	// decides). But priority still outranks specificity: a
	// higher-priority suffix rule wins over a lower-priority exact
	// one, which is the documented order (priority, then
	// specificity).
	if m, ok := MatchRule(rules, "", "sub.example.com"); !ok || !m.Exact || m.Action != ActionBlock {
		t.Errorf("MatchRule sub.example.com = %+v %v, want the exact block rule", m, ok)
	}
	high := append(append([]Rule(nil), rules...), Rule{Domain: "example.com", Action: ActionVia, Priority: 6, ViaTarget: "socks5://127.0.0.1:11080"})
	if m, ok := MatchRule(high, "", "sub.example.com"); !ok || m.Priority != 6 || m.Action != ActionVia {
		t.Errorf("MatchRule sub.example.com with priority-6 suffix = %+v %v, want via (priority beats specificity)", m, ok)
	}
	// Suffix match: deep.example.com is covered by example.com.
	if m, ok := MatchRule(rules, "", "deep.example.com"); !ok || m.Action != ActionVia {
		t.Errorf("MatchRule deep.example.com = %+v %v, want via (suffix)", m, ok)
	}
	// Longer CIDR prefix wins.
	if m, ok := MatchRule(rules, "", "10.1.2.3"); !ok || m.Action != ActionDirect || m.CIDR != "10.1.0.0/16" {
		t.Errorf("MatchRule 10.1.2.3 = %+v %v, want direct 10.1.0.0/16", m, ok)
	}
	if m, ok := MatchRule(rules, "", "10.2.3.4"); !ok || m.Action != ActionBlock {
		t.Errorf("MatchRule 10.2.3.4 = %+v %v, want block 10.0.0.0/8", m, ok)
	}
	// No rule matches: the caller falls back to the default.
	if _, ok := MatchRule(rules, "", "unrelated.org"); ok {
		t.Error("MatchRule unrelated.org matched, want no match")
	}
}

// TestSetRulePersistsAndReplaces checks SetRule writes rules.json,
// bumps the version, replaces a rule with the same selector, and
// that a fresh Engine over the same dir sees the same rules.
func TestSetRulePersistsAndReplaces(t *testing.T) {
	s, self, _ := testStore(t, "xc-pc-linux")
	e := NewEngine(s.Dir(), s, self, nil)

	v, err := e.SetRule(Rule{Domain: "example.com", Action: ActionBlock, Priority: 1})
	if err != nil {
		t.Fatalf("SetRule: %v", err)
	}
	if v != 1 {
		t.Errorf("first SetRule version = %d, want 1", v)
	}
	v2, err := e.SetRule(Rule{Domain: "example.com", Action: ActionDirect, Priority: 2})
	if err != nil {
		t.Fatalf("SetRule replace: %v", err)
	}
	if v2 != 2 {
		t.Errorf("second SetRule version = %d, want 2", v2)
	}
	rules, err := e.Rules()
	if err != nil || len(rules) != 1 || rules[0].Action != ActionDirect || rules[0].Priority != 2 {
		t.Fatalf("Rules after replace = %+v, %v, want one direct rule", rules, err)
	}
	e2 := NewEngine(s.Dir(), s, self, nil)
	rules2, err := e2.Rules()
	if err != nil || len(rules2) != 1 || rules2[0].Action != ActionDirect {
		t.Fatalf("reloaded Rules = %+v, %v", rules2, err)
	}
	if v, err := e2.RulesVersion(); err != nil || v != 2 {
		t.Errorf("reloaded version = %d, %v, want 2", v, err)
	}
	// Invalid rules are rejected and do not bump the version.
	if _, err := e.SetRule(Rule{Action: ActionBlock}); err == nil {
		t.Error("SetRule with no selector succeeded, want an error")
	}
	if _, err := e.SetRule(Rule{Domain: "example.com", Action: ActionVia}); err == nil {
		t.Error("SetRule via without a target succeeded, want an error")
	}
	if v, _ := e.RulesVersion(); v != 2 {
		t.Errorf("version after rejected rules = %d, want 2", v)
	}
}

// TestSimulate checks that Simulate predicts the impact of a rule
// without writing it, and flags a candidate that would be shadowed.
func TestSimulate(t *testing.T) {
	s, self, _ := testStore(t, "xc-pc-linux")
	e := NewEngine(s.Dir(), s, self, nil)

	// Blocking the local device's .internal suffix changes the
	// decision of the published service (a known sample
	// destination). (A rule on the bare ".internal" suffix is not
	// valid — ValidateRule requires a real first label.)
	port := listenTCP(t)
	if err := e.Publish(core.Service{Name: "code-server.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: port}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	imp, err := e.Simulate(Rule{Domain: "xc-pc-linux.internal", Action: ActionBlock, Priority: 5})
	if err != nil {
		t.Fatalf("Simulate: %v", err)
	}
	if len(imp.Affected) == 0 {
		t.Errorf("Simulate block .internal affected nothing: %q", imp.Summary)
	}
	if _, err := e.Rules(); err != nil {
		t.Fatalf("Rules: %v", err)
	}
	if rs, _ := e.Rules(); len(rs) != 0 {
		t.Errorf("Simulate wrote %d rules, want 0", len(rs))
	}

	// A broad rule, then a narrower one it covers: the narrow
	// candidate is shadowed.
	if _, err := e.SetRule(Rule{Domain: "example.com", Action: ActionBlock, Priority: 10}); err != nil {
		t.Fatalf("SetRule: %v", err)
	}
	imp, err = e.Simulate(Rule{Domain: "sub.example.com", Action: ActionDirect, Priority: 1})
	if err != nil {
		t.Fatalf("Simulate narrow: %v", err)
	}
	if imp.Shadowed == "" {
		t.Errorf("Simulate narrow rule not flagged shadowed: %q", imp.Summary)
	}
	// The broad candidate shadows the narrow existing rule the
	// other way round.
	if _, err := e.SetRule(Rule{Domain: "sub.example.com", Action: ActionDirect, Priority: 1}); err != nil {
		t.Fatalf("SetRule narrow: %v", err)
	}
	imp, err = e.Simulate(Rule{Domain: "example.com", Action: ActionVia, Priority: 20, ViaTarget: "socks5://127.0.0.1:11080"})
	if err != nil {
		t.Fatalf("Simulate broad: %v", err)
	}
	if len(imp.Shadows) == 0 {
		t.Errorf("Simulate broad rule shadows nothing: %q", imp.Summary)
	}

	// Replace scenario (m7, fix-i4-review1): simulating the same
	// selector with a different action is an update, not a shadow
	// — the old rule must not shadow its own replacement, and the
	// decision change must show in Affected.
	imp, err = e.Simulate(Rule{Domain: "example.com", Action: ActionDirect, Priority: 10})
	if err != nil {
		t.Fatalf("Simulate replace: %v", err)
	}
	if imp.Shadowed != "" {
		t.Errorf("Simulate replace flagged shadowed: %q", imp.Summary)
	}
	found := false
	for _, a := range imp.Affected {
		if strings.HasPrefix(a, "example.com:") && strings.Contains(a, "block") && strings.Contains(a, "direct") {
			found = true
		}
	}
	if !found {
		t.Errorf("Simulate replace shows no block->direct change for example.com: %q", imp.Summary)
	}
}

// TestCheckRules checks shadowed and dead findings (R100).
func TestCheckRules(t *testing.T) {
	nu := testDevice(t, "nu-sh-1217", "10.144.144.66:4433")
	s, self, _ := testStore(t, "xc-pc-linux", nu)
	e := NewEngine(s.Dir(), s, self, nil)

	if _, err := e.SetRule(Rule{Domain: "example.com", Action: ActionBlock, Priority: 10}); err != nil {
		t.Fatalf("SetRule broad: %v", err)
	}
	if _, err := e.SetRule(Rule{Domain: "sub.example.com", Action: ActionDirect, Priority: 1}); err != nil {
		t.Fatalf("SetRule narrow: %v", err)
	}
	// Dead: an exact .internal name for a device that is not in the
	// roster can never resolve here.
	if _, err := e.SetRule(Rule{Domain: "web.ghost.internal", Action: ActionDirect, Priority: 1, Exact: true}); err != nil {
		t.Fatalf("SetRule dead: %v", err)
	}
	issues, err := e.CheckRules()
	if err != nil {
		t.Fatalf("CheckRules: %v", err)
	}
	var kinds []string
	for _, is := range issues {
		kinds = append(kinds, is.Kind)
	}
	if !containsKind(kinds, "shadowed") {
		t.Errorf("CheckRules kinds = %v, want a shadowed finding", kinds)
	}
	if !containsKind(kinds, "dead") {
		t.Errorf("CheckRules kinds = %v, want a dead finding", kinds)
	}
}

func containsKind(kinds []string, want string) bool {
	for _, k := range kinds {
		if k == want {
			return true
		}
	}
	return false
}

// TestSelectExit checks R107: region/fixed constraints that cannot
// be met block instead of drifting to another exit.
func TestSelectExit(t *testing.T) {
	exits := []Exit{
		{Name: "xc-exit", Region: "cn-east", Peer: "xc-pc-linux"},
		{Name: "nu-exit", Region: "us-west", Peer: "nu-sh-1217"},
	}
	ex, err := SelectExit(exits, ExitPolicy{Region: "cn-east"})
	if err != nil || ex.Name != "xc-exit" {
		t.Errorf("SelectExit cn-east = %+v, %v, want xc-exit", ex, err)
	}
	ex, err = SelectExit(exits, ExitPolicy{FixedExit: "nu-exit"})
	if err != nil || ex.Name != "nu-exit" {
		t.Errorf("SelectExit fixed nu-exit = %+v, %v, want nu-exit", ex, err)
	}
	if _, err := SelectExit(exits, ExitPolicy{Region: "eu", BlockUnmet: true}); err == nil || !strings.Contains(err.Error(), "blocking") {
		t.Errorf("SelectExit unmet region = %v, want a blocking error", err)
	}
	if _, err := SelectExit(exits, ExitPolicy{FixedExit: "missing-exit"}); err == nil || !strings.Contains(err.Error(), "blocking") {
		t.Errorf("SelectExit missing fixed exit = %v, want a blocking error", err)
	}
}

// TestRollbackAndBundle checks R125: a whole policy bundle applies
// atomically and Rollback restores the prior version (and is itself
// rollbackable).
func TestRollbackAndBundle(t *testing.T) {
	s, self, _ := testStore(t, "xc-pc-linux")
	e := NewEngine(s.Dir(), s, self, nil)

	if _, err := e.SetRule(Rule{Domain: "a.com", Action: ActionBlock, Priority: 1}); err != nil {
		t.Fatalf("SetRule a: %v", err)
	}
	v, err := e.ApplyPolicyBundle(
		[]Rule{{Domain: "b.com", Action: ActionBlock, Priority: 1}, {Domain: "c.com", Action: ActionDirect, Priority: 1}},
		[]Exit{{Name: "xc-exit", Region: "cn-east", Peer: "xc-pc-linux"}},
		ExitPolicy{Region: "cn-east"},
	)
	if err != nil {
		t.Fatalf("ApplyPolicyBundle: %v", err)
	}
	if rules, _ := e.Rules(); len(rules) != 2 {
		t.Fatalf("Rules after bundle = %+v, want 2", rules)
	}
	exits, pol, err := e.Policy()
	if err != nil || len(exits) != 1 || pol.Region != "cn-east" {
		t.Fatalf("Policy after bundle = %+v %+v, %v", exits, pol, err)
	}
	// Roll back to the pre-bundle version (1): a.com is back, the
	// bundle and its exits/policy are gone.
	if _, err := e.Rollback(1); err != nil {
		t.Fatalf("Rollback(1): %v", err)
	}
	if rules, _ := e.Rules(); len(rules) != 1 || rules[0].Domain != "a.com" {
		t.Fatalf("Rules after rollback = %+v, want a.com only", rules)
	}
	if exits, pol, _ := e.Policy(); len(exits) != 0 || pol.Region != "" {
		t.Fatalf("Policy after rollback = %+v %+v, want empty", exits, pol)
	}
	// Rolling back is itself rollbackable: the bundle version still
	// exists in history.
	if _, err := e.Rollback(v); err != nil {
		t.Fatalf("Rollback(%d): %v", v, err)
	}
	if rules, _ := e.Rules(); len(rules) != 2 {
		t.Fatalf("Rules after rollback-to-bundle = %+v, want 2", rules)
	}
	if _, err := e.Rollback(999); err == nil {
		t.Error("Rollback(999) succeeded, want an error")
	}
}

// TestTombstone checks legacy 13: after a device that was seen is
// revoked, Explain and Resolve say it was revoked — with the date
// and peer — instead of "not in the roster".
func TestTombstone(t *testing.T) {
	gone := testDevice(t, "gone-box", "10.144.144.7:4433")
	s, self, root := testStore(t, "xc-pc-linux", gone)
	e := NewEngine(s.Dir(), s, self, nil)

	// Snapshot the name while it is still in the roster.
	if _, err := e.Explain("web.gone-box.internal"); err != nil {
		t.Fatalf("Explain while present: %v", err)
	}
	if err := s.Revoke(gone.PeerID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	// Explain answers blocked with the tombstone wording, not an
	// error: the destination is known to have been removed from
	// the roster. The wording must not say "revoked": a tombstone
	// only proves was-in-roster/now-gone (m4, fix-i4-review1).
	ex, err := e.Explain("web.gone-box.internal")
	if err != nil {
		t.Fatalf("Explain after revoke: %v", err)
	}
	if ex.Via != "blocked" || !strings.Contains(ex.Reason, "was removed from the roster") || strings.Contains(ex.Reason, "revoked") {
		t.Errorf("Explain after revoke = %+v, want blocked + was-removed-from-the-roster (no revoked)", ex)
	}
	_, err = e.Resolve("web.gone-box.internal")
	if err == nil || !strings.Contains(err.Error(), "was removed from the roster") {
		t.Errorf("Resolve after revoke = %v, want a was-removed-from-the-roster error", err)
	}
	// The tombstone survives a daemon restart (a new Engine over
	// the same dir): the name is still gone from the roster, so the
	// next read records it again from the file.
	e2 := NewEngine(s.Dir(), s, self, nil)
	ex2, err := e2.Explain("web.gone-box.internal")
	if err != nil {
		t.Fatalf("Explain after restart: %v", err)
	}
	if ex2.Via != "blocked" || !strings.Contains(ex2.Reason, "was removed from the roster") {
		t.Errorf("Explain after restart = %+v, want blocked + was-removed-from-the-roster", ex2)
	}
	// A device that was never seen has no tombstone: plain
	// not-in-the-roster.
	ex3, err := e.Explain("web.never-seen.internal")
	if err != nil {
		t.Fatalf("Explain never-seen: %v", err)
	}
	if ex3.Via != "blocked" || strings.Contains(ex3.Reason, "was removed") || !strings.Contains(ex3.Reason, "not in the roster") {
		t.Errorf("Explain never-seen = %+v, want blocked + plain not-in-the-roster", ex3)
	}
	// A name that reappears in the roster clears its tombstone
	// (m4): a new device reusing the name resolves again instead
	// of being reported as removed.
	back := testDevice(t, "gone-box", "10.144.144.8:4433")
	sig, err := identity.SignDevice(root, back)
	if err != nil {
		t.Fatalf("SignDevice reappearing: %v", err)
	}
	if err := s.AddDevice(back, sig); err != nil {
		t.Fatalf("AddDevice reappearing: %v", err)
	}
	ex4, err := e.Explain("web.gone-box.internal")
	if err != nil {
		t.Fatalf("Explain after reappearance: %v", err)
	}
	if strings.Contains(ex4.Reason, "was removed") {
		t.Errorf("Explain after reappearance = %+v, want the tombstone cleared", ex4)
	}
}

// fakeLister is a RemoteServiceLister for tests: per-peer services
// or a per-peer error.
type fakeLister struct {
	byPeer map[core.PeerID][]core.Service
	errFor map[core.PeerID]error
}

func (f *fakeLister) ListServices(_ context.Context, peer core.PeerID) ([]core.Service, error) {
	if err, ok := f.errFor[peer]; ok {
		return nil, err
	}
	return f.byPeer[peer], nil
}

// TestListAllServicesWithFakeLister checks legacy 13 / P3: the
// engine fans out over the control plane, returns every member's
// services, and lists unreachable devices by name instead of
// failing the call.
func TestListAllServicesWithFakeLister(t *testing.T) {
	nu := testDevice(t, "nu-sh-1217", "10.144.144.66:4433")
	off := testDevice(t, "offline-box")
	s, self, _ := testStore(t, "xc-pc-linux", nu, off)
	e := NewEngine(s.Dir(), s, self, nil)
	e.RemoteLister = &fakeLister{
		byPeer: map[core.PeerID][]core.Service{
			nu.PeerID: {{Name: "web.nu-sh-1217.internal", Device: "nu-sh-1217", Proto: "tcp", Port: 18090}},
		},
		errFor: map[core.PeerID]error{off.PeerID: errors.New("fake lister: offline-box unreachable")},
	}

	port := listenTCP(t)
	if err := e.Publish(core.Service{Name: "code-server.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: port}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	svcs, unreachable, err := e.ListAllServices(context.Background())
	if err != nil {
		t.Fatalf("ListAllServices: %v", err)
	}
	names := map[string]bool{}
	for _, s := range svcs {
		names[s.Name] = true
	}
	if !names["code-server.xc-pc-linux.internal"] || !names["web.nu-sh-1217.internal"] {
		t.Errorf("ListAllServices = %v, want local + remote service", svcs)
	}
	if len(unreachable) != 1 || unreachable[0] != "offline-box" {
		t.Errorf("unreachable = %v, want [offline-box]", unreachable)
	}

	// Without a lister the call is local-only and every other
	// roster device is unreachable.
	e.RemoteLister = nil
	svcs, unreachable, err = e.ListAllServices(context.Background())
	if err != nil {
		t.Fatalf("ListAllServices local-only: %v", err)
	}
	if len(svcs) != 1 || len(unreachable) != 2 {
		t.Errorf("local-only ListAllServices = %d services %v unreachable, want 1 and 2", len(svcs), unreachable)
	}
}

// TestResolveRemotePortViaLister checks legacy 13: Resolve for a
// remote service returns the real port from the target's registry,
// not port 0.
func TestResolveRemotePortViaLister(t *testing.T) {
	nu := testDevice(t, "nu-sh-1217", "10.144.144.66:4433")
	s, self, _ := testStore(t, "xc-pc-linux", nu)
	e := NewEngine(s.Dir(), s, self, nil)
	e.RemoteLister = &fakeLister{
		byPeer: map[core.PeerID][]core.Service{
			nu.PeerID: {{Name: "web.nu-sh-1217.internal", Device: "nu-sh-1217", Proto: "tcp", Port: 18090}},
		},
	}
	res, err := e.Resolve("web.nu-sh-1217.internal")
	if err != nil {
		t.Fatalf("Resolve remote: %v", err)
	}
	if res.Service.Port != 18090 {
		t.Errorf("Resolve remote port = %d, want 18090", res.Service.Port)
	}
	// The registry answers but has no such service: an error, not
	// a port-0 guess.
	if _, err := e.Resolve("missing.nu-sh-1217.internal"); err == nil || !strings.Contains(err.Error(), "not published") {
		t.Errorf("Resolve missing remote = %v, want a not-published error", err)
	}
}

// TestPublishProbe checks legacy 15: Publish probes the port (TCP +
// application layer) and refuses ports nothing answers on, and the
// reserved hand-off port 18081 outright.
func TestPublishProbe(t *testing.T) {
	s, self, _ := testStore(t, "xc-pc-linux")
	e := NewEngine(s.Dir(), s, self, nil)

	// http needs a real HTTP answer: a bare TCP listener is refused.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()
	tcpPort := ln.Addr().(*net.TCPAddr).Port
	if err := e.Publish(core.Service{Name: "plain.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "http", Port: tcpPort}); err == nil {
		t.Error("Publish http on a non-HTTP listener succeeded, want an error")
	}
	// The same port as tcp is fine.
	if err := e.Publish(core.Service{Name: "plain.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: tcpPort}); err != nil {
		t.Errorf("Publish tcp on a listener: %v", err)
	}
	// A real HTTP server publishes as http.
	if err := e.Publish(core.Service{Name: "web.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "http", Port: serveHTTP(t)}); err != nil {
		t.Errorf("Publish http on an HTTP server: %v", err)
	}
	// Nothing listening: refused.
	if err := e.Publish(core.Service{Name: "dead.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: unusedPort(t)}); err == nil || !strings.Contains(err.Error(), "nothing is listening") {
		t.Errorf("Publish unlistened = %v, want a nothing-is-listening error", err)
	}
	// Reserved hand-off port: refused even if something listened.
	if err := e.Publish(core.Service{Name: "hand.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: ReservedInternalPort}); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Errorf("Publish 18081 = %v, want a reserved-port error", err)
	}
}

// TestPublishProbeUDP checks the UDP probe: a bound socket passes,
// an unbound port is refused.
func TestPublishProbeUDP(t *testing.T) {
	s, self, _ := testStore(t, "xc-pc-linux")
	e := NewEngine(s.Dir(), s, self, nil)

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	if err := e.Publish(core.Service{Name: "echo.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "udp", Port: port}); err != nil {
		t.Errorf("Publish udp on a bound socket: %v", err)
	}
	if err := e.Publish(core.Service{Name: "dead.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "udp", Port: unusedPort(t)}); err == nil || !strings.Contains(err.Error(), "nothing is listening") {
		t.Errorf("Publish udp unbound = %v, want a nothing-is-listening error", err)
	}
}

// TestEntryConfigValidate checks legacy 22 / B8: entry ports must
// be in range, must not collide, and no user-facing port may sit on
// the reserved hand-off port.
func TestEntryConfigValidate(t *testing.T) {
	if err := DefaultEntryConfig().Validate(); err != nil {
		t.Errorf("DefaultEntryConfig.Validate: %v", err)
	}
	bad := DefaultEntryConfig()
	bad.MixedPort = 70000
	if err := bad.Validate(); err == nil {
		t.Error("Validate with port 70000 succeeded, want an error")
	}
	// A zero port means "use the default" (withDefaults), not an
	// error — the daemon fills it in before binding.
	bad = DefaultEntryConfig()
	bad.MixedPort = 0
	if err := bad.Validate(); err != nil {
		t.Errorf("Validate with port 0 = %v, want nil (defaulted)", err)
	}
	bad = DefaultEntryConfig()
	bad.HTTPPort = bad.MixedPort
	if err := bad.Validate(); err == nil {
		t.Error("Validate with colliding ports succeeded, want an error")
	}
	bad = DefaultEntryConfig()
	bad.MixedPort = ReservedInternalPort
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Errorf("Validate with 18081 as mixed port = %v, want a reserved error", err)
	}
}

// TestSOCKS5UDPHeader checks the UDP ASSOCIATE datagram framing:
// build then parse round-trips for IP and domain targets, and
// malformed headers are rejected.
func TestSOCKS5UDPHeader(t *testing.T) {
	for _, tc := range []struct {
		host string
		port int
	}{
		{"10.0.0.1", 53},
		{"example.com", 443},
	} {
		b, err := buildUDPHeader(tc.host, tc.port, []byte("payload"))
		if err != nil {
			t.Fatalf("buildUDPHeader %v: %v", tc, err)
		}
		host, port, payload, err := parseUDPHeader(b)
		if err != nil {
			t.Fatalf("parseUDPHeader %v: %v", tc, err)
		}
		if host != tc.host || port != tc.port || string(payload) != "payload" {
			t.Errorf("round-trip %v = %q:%d %q", tc, host, port, payload)
		}
	}
	if _, _, _, err := parseUDPHeader([]byte{0x00, 0x00}); err == nil {
		t.Error("parseUDPHeader of a 2-byte datagram succeeded, want an error")
	}
	frag, _ := buildUDPHeader("10.0.0.1", 53, []byte("x"))
	frag[2] = 1 // FRAG != 0
	if _, _, _, err := parseUDPHeader(frag); err == nil {
		t.Error("parseUDPHeader of a fragmented datagram succeeded, want an error")
	}
}

// TestValidateRuleApp (review M1, fix-i4-review1): app names that
// would break the mihomo PROCESS-NAME / AND line format are refused
// at SetRule time instead of being stored as silently-dead rules.
func TestValidateRuleApp(t *testing.T) {
	for _, bad := range []string{
		"chro,me", "chro(me)", "chro/me", `chro\me`, " chrome", "chrome ",
		"chro\tme",
	} {
		if err := ValidateRule(Rule{App: bad, Action: ActionBlock}); err == nil {
			t.Errorf("ValidateRule app %q accepted, want an error", bad)
		}
	}
	for _, good := range []string{"chrome", "chrome.exe", "my app", "Firefox"} {
		if err := ValidateRule(Rule{App: good, Action: ActionBlock}); err != nil {
			t.Errorf("ValidateRule app %q rejected: %v", good, err)
		}
	}
}
