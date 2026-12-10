package control

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/routing"
)

// testEngine builds a routing Engine over a real FileStore whose
// self device is named "xc-pc-linux", plus a second roster member
// "nu-sh-1217" with a direct address.
func testEngine(t *testing.T) *routing.Engine {
	t.Helper()
	dir := t.TempDir()
	s, err := identity.Open(dir)
	if err != nil {
		t.Fatalf("identity.Open: %v", err)
	}
	root, err := s.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	self, _ := s.Self()
	selfDev := core.Device{
		PeerID:  self,
		Name:    "xc-pc-linux",
		Version: "0.1.0",
		Addrs:   []netip.AddrPort{netip.MustParseAddrPort("10.144.144.4:4433")},
		Caps:    core.CapabilitySet{"relay": "1"},
	}
	sig, err := identity.SignDevice(root, selfDev)
	if err != nil {
		t.Fatalf("SignDevice self: %v", err)
	}
	if err := s.AddDevice(selfDev, sig); err != nil {
		t.Fatalf("AddDevice self: %v", err)
	}
	nuID, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	nu := core.Device{
		PeerID:  nuID,
		Name:    "nu-sh-1217",
		Version: "0.1.0",
		Addrs:   []netip.AddrPort{netip.MustParseAddrPort("10.144.144.66:4433")},
		Caps:    core.CapabilitySet{"relay": "1"},
	}
	sig, err = identity.SignDevice(root, nu)
	if err != nil {
		t.Fatalf("SignDevice nu: %v", err)
	}
	if err := s.AddDevice(nu, sig); err != nil {
		t.Fatalf("AddDevice nu: %v", err)
	}
	return routing.NewEngine(dir, s, self, nil)
}

// testServer mounts the two M5 handlers on an httptest server and
// returns clients for them.
func testServer(t *testing.T, e *routing.Engine) (nexusv1connect.DirectoryServiceClient, nexusv1connect.RoutingServiceClient) {
	t.Helper()
	mux := http.NewServeMux()
	dirPath, dirHandler := nexusv1connect.NewDirectoryServiceHandler(NewDirectoryService(e))
	mux.Handle(dirPath, dirHandler)
	routePath, routeHandler := nexusv1connect.NewRoutingServiceHandler(NewRoutingService(e))
	mux.Handle(routePath, routeHandler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	httpClient := srv.Client()
	return nexusv1connect.NewDirectoryServiceClient(httpClient, srv.URL),
		nexusv1connect.NewRoutingServiceClient(httpClient, srv.URL)
}

func TestDirectoryServiceRoundTrip(t *testing.T) {
	e := testEngine(t)
	dir, _ := testServer(t, e)
	ctx := context.Background()

	// Empty at first.
	list, err := dir.ListServices(ctx, connect.NewRequest(&nexusv1.ListServicesRequest{}))
	if err != nil {
		t.Fatalf("ListServices: %v", err)
	}
	if len(list.Msg.GetServices()) != 0 {
		t.Fatalf("ListServices = %d, want 0", len(list.Msg.GetServices()))
	}
	// Publish a local service. Publish probes the port (legacy 15),
	// so hold a listener open on it first.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port
	_, err = dir.PublishService(ctx, connect.NewRequest(&nexusv1.PublishServiceRequest{
		Service: &nexusv1.Service{Name: "code-server.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: int32(port)},
	}))
	if err != nil {
		t.Fatalf("PublishService: %v", err)
	}
	list, err = dir.ListServices(ctx, connect.NewRequest(&nexusv1.ListServicesRequest{}))
	if err != nil || len(list.Msg.GetServices()) != 1 {
		t.Fatalf("ListServices after publish = %v, %v", list, err)
	}
	if got := list.Msg.GetServices()[0]; got.GetName() != "code-server.xc-pc-linux.internal" || got.GetPort() != int32(port) {
		t.Errorf("listed service = %+v", got)
	}
	// Resolve the local service: port known.
	res, err := dir.Resolve(ctx, connect.NewRequest(&nexusv1.ResolveRequest{Name: "code-server.xc-pc-linux.internal"}))
	if err != nil {
		t.Fatalf("Resolve local: %v", err)
	}
	if res.Msg.GetService().GetPort() != int32(port) {
		t.Errorf("Resolve local port = %d, want %d", res.Msg.GetService().GetPort(), port)
	}
	// Resolve a remote service: device + paths, port 0.
	res, err = dir.Resolve(ctx, connect.NewRequest(&nexusv1.ResolveRequest{Name: "web.nu-sh-1217.internal"}))
	if err != nil {
		t.Fatalf("Resolve remote: %v", err)
	}
	if res.Msg.GetService().GetPort() != 0 || len(res.Msg.GetPaths()) == 0 {
		t.Errorf("Resolve remote = port %d, %d paths; want port 0 with paths", res.Msg.GetService().GetPort(), len(res.Msg.GetPaths()))
	}
	// Resolve an unknown device: NotFound.
	_, err = dir.Resolve(ctx, connect.NewRequest(&nexusv1.ResolveRequest{Name: "web.ghost.internal"}))
	if err == nil || connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("Resolve unknown = %v, want CodeNotFound", err)
	}
	// Publish another device's service: InvalidArgument.
	_, err = dir.PublishService(ctx, connect.NewRequest(&nexusv1.PublishServiceRequest{
		Service: &nexusv1.Service{Name: "web.nu-sh-1217.internal", Device: "nu-sh-1217", Proto: "tcp", Port: 8080},
	}))
	if err == nil || connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("PublishService foreign = %v, want CodeInvalidArgument", err)
	}
	// Revoke, then revoke again (NotFound the second time).
	_, err = dir.RevokeService(ctx, connect.NewRequest(&nexusv1.RevokeServiceRequest{Name: "code-server.xc-pc-linux.internal"}))
	if err != nil {
		t.Fatalf("RevokeService: %v", err)
	}
	_, err = dir.RevokeService(ctx, connect.NewRequest(&nexusv1.RevokeServiceRequest{Name: "code-server.xc-pc-linux.internal"}))
	if err == nil || connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("second RevokeService = %v, want CodeNotFound", err)
	}
}

func TestRoutingServiceRoundTrip(t *testing.T) {
	e := testEngine(t)
	_, route := testServer(t, e)
	ctx := context.Background()

	// ListRules: exactly the built-in default.
	rules, err := route.ListRules(ctx, connect.NewRequest(&nexusv1.ListRulesRequest{}))
	if err != nil {
		t.Fatalf("ListRules: %v", err)
	}
	if len(rules.Msg.GetRules()) != 1 {
		t.Fatalf("ListRules = %d rules, want 1", len(rules.Msg.GetRules()))
	}
	r := rules.Msg.GetRules()[0]
	if r.GetDomain() != ".internal" || r.GetAction() != nexusv1.RuleAction_RULE_ACTION_DIRECT {
		t.Errorf("default rule = %+v, want .internal -> DIRECT", r)
	}
	// ExplainRoute: local direct (published service), remote direct,
	// unknown blocked — and an unpublished local service is blocked
	// too (B6: Explain checks the local registry).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	if err := e.Publish(core.Service{Name: "code-server.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: ln.Addr().(*net.TCPAddr).Port}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	ex, err := route.ExplainRoute(ctx, connect.NewRequest(&nexusv1.ExplainRouteRequest{Dst: "code-server.xc-pc-linux.internal"}))
	if err != nil || ex.Msg.GetVia() != "direct" {
		t.Fatalf("ExplainRoute local = %+v, %v", ex, err)
	}
	ex, err = route.ExplainRoute(ctx, connect.NewRequest(&nexusv1.ExplainRouteRequest{Dst: "nosuch.xc-pc-linux.internal"}))
	if err != nil || ex.Msg.GetVia() != "blocked" {
		t.Fatalf("ExplainRoute unpublished local service = %+v, %v (want blocked)", ex, err)
	}
	ex, err = route.ExplainRoute(ctx, connect.NewRequest(&nexusv1.ExplainRouteRequest{Dst: "web.nu-sh-1217.internal"}))
	if err != nil || ex.Msg.GetVia() != "direct" {
		t.Fatalf("ExplainRoute remote = %+v, %v", ex, err)
	}
	ex, err = route.ExplainRoute(ctx, connect.NewRequest(&nexusv1.ExplainRouteRequest{Dst: "web.ghost.internal"}))
	if err != nil || ex.Msg.GetVia() != "blocked" {
		t.Fatalf("ExplainRoute unknown = %+v, %v", ex, err)
	}
	if ex.Msg.GetReason() == "" {
		t.Error("ExplainRoute blocked has an empty reason")
	}

	// SetRule and Simulate are live in I4: SetRule writes the rule
	// (and bumps the policy version), Simulate predicts its impact
	// without writing — and the rule then shows up in ListRules and
	// in ExplainRoute.
	set, err := route.SetRule(ctx, connect.NewRequest(&nexusv1.SetRuleRequest{
		Rule: &nexusv1.Rule{Domain: "example.com", Action: nexusv1.RuleAction_RULE_ACTION_BLOCK, Priority: 10},
	}))
	if err != nil {
		t.Fatalf("SetRule: %v", err)
	}
	if set.Msg.GetVersion() < 1 {
		t.Errorf("SetRule version = %d, want >= 1", set.Msg.GetVersion())
	}
	sim, err := route.Simulate(ctx, connect.NewRequest(&nexusv1.SimulateRequest{
		Rule: &nexusv1.Rule{Domain: "example.com", Action: nexusv1.RuleAction_RULE_ACTION_BLOCK, Priority: 10},
	}))
	if err != nil {
		t.Fatalf("Simulate: %v", err)
	}
	if sim.Msg.GetSummary() == "" {
		t.Error("Simulate returned an empty summary")
	}
	ex, err = route.ExplainRoute(ctx, connect.NewRequest(&nexusv1.ExplainRouteRequest{Dst: "example.com"}))
	if err != nil || ex.Msg.GetVia() != "blocked" {
		t.Fatalf("ExplainRoute after SetRule = %+v, %v (want blocked)", ex, err)
	}
}

// TestRoutingServiceRuleFieldsRoundTrip: the P-R2 fields cross the RPC
// verbatim (no "=" exact-domain prefix encoding any more): a via rule
// with target/region/fixed comes back identical from ListRules, and
// an exact domain is reported as Exact=true with the bare domain.
func TestRoutingServiceRuleFieldsRoundTrip(t *testing.T) {
	e := testEngine(t)
	_, route := testServer(t, e)
	ctx := context.Background()

	want := &nexusv1.Rule{
		App:       "chrome",
		Domain:    "example.com",
		Action:    nexusv1.RuleAction_RULE_ACTION_VIA,
		Priority:  10,
		Exact:     true,
		ViaTarget: "socks5://127.0.0.1:11080",
		Region:    "cn-east",
		Fixed:     true,
	}
	if _, err := route.SetRule(ctx, connect.NewRequest(&nexusv1.SetRuleRequest{Rule: want})); err != nil {
		t.Fatalf("SetRule via: %v", err)
	}
	rules, err := route.ListRules(ctx, connect.NewRequest(&nexusv1.ListRulesRequest{}))
	if err != nil {
		t.Fatalf("ListRules: %v", err)
	}
	var got *nexusv1.Rule
	for _, r := range rules.Msg.GetRules() {
		if r.GetDomain() == "example.com" {
			got = r
		}
	}
	if got == nil {
		t.Fatalf("ListRules has no example.com rule: %+v", rules.Msg.GetRules())
	}
	if got.GetDomain() != "example.com" || !got.GetExact() ||
		got.GetViaTarget() != "socks5://127.0.0.1:11080" ||
		got.GetRegion() != "cn-east" || !got.GetFixed() ||
		got.GetApp() != "chrome" || got.GetAction() != nexusv1.RuleAction_RULE_ACTION_VIA {
		t.Errorf("rule round-trip = %+v, want %+v", got, want)
	}
}

// TestRoutingServiceRollbackPolicy: two SetRules (v1, v2), rollback to
// v1 restores the first rule set; an unknown version is rejected.
func TestRoutingServiceRollbackPolicy(t *testing.T) {
	e := testEngine(t)
	_, route := testServer(t, e)
	ctx := context.Background()

	v1, err := route.SetRule(ctx, connect.NewRequest(&nexusv1.SetRuleRequest{
		Rule: &nexusv1.Rule{Domain: "one.example", Action: nexusv1.RuleAction_RULE_ACTION_BLOCK, Priority: 10},
	}))
	if err != nil {
		t.Fatalf("SetRule 1: %v", err)
	}
	if _, err := route.SetRule(ctx, connect.NewRequest(&nexusv1.SetRuleRequest{
		Rule: &nexusv1.Rule{Domain: "two.example", Action: nexusv1.RuleAction_RULE_ACTION_BLOCK, Priority: 10},
	})); err != nil {
		t.Fatalf("SetRule 2: %v", err)
	}
	rb, err := route.RollbackPolicy(ctx, connect.NewRequest(&nexusv1.RollbackPolicyRequest{Version: v1.Msg.GetVersion()}))
	if err != nil {
		t.Fatalf("RollbackPolicy: %v", err)
	}
	// Two SetRules took the policy to version 2; the rollback itself
	// bumps the version, so the daemon is on 3 with v1's rules.
	if rb.Msg.GetVersion() != 3 {
		t.Errorf("RollbackPolicy version = %d, want 3", rb.Msg.GetVersion())
	}
	rules, err := route.ListRules(ctx, connect.NewRequest(&nexusv1.ListRulesRequest{}))
	if err != nil {
		t.Fatalf("ListRules after rollback: %v", err)
	}
	seen := map[string]bool{}
	for _, r := range rules.Msg.GetRules() {
		seen[r.GetDomain()] = true
	}
	if !seen["one.example"] || seen["two.example"] {
		t.Errorf("rules after rollback = %v, want one.example only", seen)
	}
	if _, err := route.RollbackPolicy(ctx, connect.NewRequest(&nexusv1.RollbackPolicyRequest{Version: 9999})); err == nil || connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("RollbackPolicy unknown = %v, want CodeInvalidArgument", err)
	}
}

// TestRoutingServiceExplainRouteApp: an app-scoped rule only fires
// when ExplainRoute names that app (P-R4).
func TestRoutingServiceExplainRouteApp(t *testing.T) {
	e := testEngine(t)
	_, route := testServer(t, e)
	ctx := context.Background()

	if _, err := route.SetRule(ctx, connect.NewRequest(&nexusv1.SetRuleRequest{
		Rule: &nexusv1.Rule{App: "chrome", Domain: "example.com", Action: nexusv1.RuleAction_RULE_ACTION_BLOCK, Priority: 10},
	})); err != nil {
		t.Fatalf("SetRule app rule: %v", err)
	}
	ex, err := route.ExplainRoute(ctx, connect.NewRequest(&nexusv1.ExplainRouteRequest{Dst: "example.com", App: "chrome"}))
	if err != nil || ex.Msg.GetVia() != "blocked" {
		t.Fatalf("ExplainRoute app=chrome = %+v, %v (want blocked)", ex, err)
	}
	ex, err = route.ExplainRoute(ctx, connect.NewRequest(&nexusv1.ExplainRouteRequest{Dst: "example.com", App: "firefox"}))
	if err != nil || ex.Msg.GetVia() == "blocked" {
		t.Fatalf("ExplainRoute app=firefox = %+v, %v (want not blocked)", ex, err)
	}
	ex, err = route.ExplainRoute(ctx, connect.NewRequest(&nexusv1.ExplainRouteRequest{Dst: "example.com"}))
	if err != nil || ex.Msg.GetVia() == "blocked" {
		t.Fatalf("ExplainRoute no app = %+v, %v (want not blocked)", ex, err)
	}
}

// TestDirectoryServiceListAllServices: the P-R1 RPC lists the local
// service and names the unreached member instead of failing (no
// RemoteLister in this test server, so the member is unreachable).
func TestDirectoryServiceGroupRoundTrip(t *testing.T) {
	e := testEngine(t)
	dir, _ := testServer(t, e)
	ctx := context.Background()

	// Publish probes the port, so hold listeners open first.
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	t.Cleanup(func() { ln1.Close() })
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	t.Cleanup(func() { ln2.Close() })
	p1 := ln1.Addr().(*net.TCPAddr).Port
	p2 := ln2.Addr().(*net.TCPAddr).Port

	// A grouped publish travels through the proto Service message
	// (I5-C2b): PublishService -> ListServices and ListAllServices
	// must both carry the group back.
	if _, err := dir.PublishService(ctx, connect.NewRequest(&nexusv1.PublishServiceRequest{
		Service: &nexusv1.Service{Name: "code-server.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: int32(p1), Group: "dev-stack"},
	})); err != nil {
		t.Fatalf("PublishService grouped: %v", err)
	}
	if _, err := dir.PublishService(ctx, connect.NewRequest(&nexusv1.PublishServiceRequest{
		Service: &nexusv1.Service{Name: "web.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: int32(p2)},
	})); err != nil {
		t.Fatalf("PublishService ungrouped: %v", err)
	}
	list, err := dir.ListServices(ctx, connect.NewRequest(&nexusv1.ListServicesRequest{}))
	if err != nil {
		t.Fatalf("ListServices: %v", err)
	}
	groups := map[string]string{}
	for _, s := range list.Msg.GetServices() {
		groups[s.GetName()] = s.GetGroup()
	}
	if groups["code-server.xc-pc-linux.internal"] != "dev-stack" {
		t.Errorf("ListServices group for code-server = %q, want %q", groups["code-server.xc-pc-linux.internal"], "dev-stack")
	}
	if groups["web.xc-pc-linux.internal"] != "" {
		t.Errorf("ListServices group for web = %q, want empty", groups["web.xc-pc-linux.internal"])
	}
	all, err := dir.ListAllServices(ctx, connect.NewRequest(&nexusv1.ListAllServicesRequest{}))
	if err != nil {
		t.Fatalf("ListAllServices: %v", err)
	}
	groups = map[string]string{}
	for _, s := range all.Msg.GetServices() {
		groups[s.GetName()] = s.GetGroup()
	}
	if groups["code-server.xc-pc-linux.internal"] != "dev-stack" {
		t.Errorf("ListAllServices group for code-server = %q, want %q", groups["code-server.xc-pc-linux.internal"], "dev-stack")
	}
	// An invalid group label is rejected, not silently dropped.
	if _, err := dir.PublishService(ctx, connect.NewRequest(&nexusv1.PublishServiceRequest{
		Service: &nexusv1.Service{Name: "bad.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: int32(p2), Group: "Dev_Stack"},
	})); err == nil {
		t.Errorf("PublishService with group %q succeeded, want an error", "Dev_Stack")
	}
}

func TestDirectoryServiceListAllServices(t *testing.T) {
	e := testEngine(t)
	dir, _ := testServer(t, e)
	ctx := context.Background()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port
	if _, err := dir.PublishService(ctx, connect.NewRequest(&nexusv1.PublishServiceRequest{
		Service: &nexusv1.Service{Name: "code-server.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: int32(port)},
	})); err != nil {
		t.Fatalf("PublishService: %v", err)
	}
	all, err := dir.ListAllServices(ctx, connect.NewRequest(&nexusv1.ListAllServicesRequest{}))
	if err != nil {
		t.Fatalf("ListAllServices: %v", err)
	}
	if len(all.Msg.GetServices()) != 1 || all.Msg.GetServices()[0].GetPort() != int32(port) {
		t.Errorf("ListAllServices services = %+v, want the one local service", all.Msg.GetServices())
	}
	if len(all.Msg.GetUnreachableDevices()) != 1 || all.Msg.GetUnreachableDevices()[0] != "nu-sh-1217" {
		t.Errorf("ListAllServices unreachable = %v, want [nu-sh-1217]", all.Msg.GetUnreachableDevices())
	}
	if all.Msg.GetQueriedAtUnix() <= 0 {
		t.Errorf("ListAllServices queried_at_unix = %d, want > 0", all.Msg.GetQueriedAtUnix())
	}
}

// TestRoutingServiceSetRuleExpectedVersion (R152, I5-C3): ListRules
// reports the policy version, and a SetRule that pins a stale
// version is refused with FailedPrecondition and changes nothing —
// the concurrent-edit guard for two operators (or CLI + console)
// editing the policy at once. expected_version=0 keeps the old
// unconditional behaviour.
func TestRoutingServiceSetRuleExpectedVersion(t *testing.T) {
	e := testEngine(t)
	_, route := testServer(t, e)
	ctx := context.Background()

	list, err := route.ListRules(ctx, connect.NewRequest(&nexusv1.ListRulesRequest{}))
	if err != nil {
		t.Fatalf("ListRules: %v", err)
	}
	if list.Msg.GetPolicyVersion() != 0 {
		t.Fatalf("initial policy version = %d, want 0", list.Msg.GetPolicyVersion())
	}
	// Unconditional write (expected_version 0): version 0 -> 1.
	set, err := route.SetRule(ctx, connect.NewRequest(&nexusv1.SetRuleRequest{
		Rule: &nexusv1.Rule{Domain: "one.example", Action: nexusv1.RuleAction_RULE_ACTION_BLOCK, Priority: 10},
	}))
	if err != nil {
		t.Fatalf("SetRule unconditional: %v", err)
	}
	if set.Msg.GetVersion() != 1 {
		t.Fatalf("SetRule version = %d, want 1", set.Msg.GetVersion())
	}
	list, err = route.ListRules(ctx, connect.NewRequest(&nexusv1.ListRulesRequest{}))
	if err != nil {
		t.Fatalf("ListRules after SetRule: %v", err)
	}
	if list.Msg.GetPolicyVersion() != 1 {
		t.Fatalf("policy version = %d, want 1", list.Msg.GetPolicyVersion())
	}
	// Conditional write against the current version: applies.
	set, err = route.SetRule(ctx, connect.NewRequest(&nexusv1.SetRuleRequest{
		Rule:            &nexusv1.Rule{Domain: "two.example", Action: nexusv1.RuleAction_RULE_ACTION_BLOCK, Priority: 10},
		ExpectedVersion: 1,
	}))
	if err != nil {
		t.Fatalf("SetRule expected=1: %v", err)
	}
	if set.Msg.GetVersion() != 2 {
		t.Fatalf("SetRule version = %d, want 2", set.Msg.GetVersion())
	}
	// Stale expectation: refused, and the rule set is unchanged.
	_, err = route.SetRule(ctx, connect.NewRequest(&nexusv1.SetRuleRequest{
		Rule:            &nexusv1.Rule{Domain: "stale.example", Action: nexusv1.RuleAction_RULE_ACTION_BLOCK, Priority: 10},
		ExpectedVersion: 1,
	}))
	if err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("SetRule stale expected=1 = %v, want CodeFailedPrecondition", err)
	}
	list, err = route.ListRules(ctx, connect.NewRequest(&nexusv1.ListRulesRequest{}))
	if err != nil {
		t.Fatalf("ListRules after refused SetRule: %v", err)
	}
	if list.Msg.GetPolicyVersion() != 2 {
		t.Fatalf("policy version after refused SetRule = %d, want 2", list.Msg.GetPolicyVersion())
	}
	for _, r := range list.Msg.GetRules() {
		if r.GetDomain() == "stale.example" {
			t.Fatal("refused rule stale.example is present in the policy")
		}
	}
}
