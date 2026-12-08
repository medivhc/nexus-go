package control

import (
	"context"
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
	// Publish a local service (no listener on the port: allowed,
	// health unknown).
	_, err = dir.PublishService(ctx, connect.NewRequest(&nexusv1.PublishServiceRequest{
		Service: &nexusv1.Service{Name: "code-server.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: 18080},
	}))
	if err != nil {
		t.Fatalf("PublishService: %v", err)
	}
	list, err = dir.ListServices(ctx, connect.NewRequest(&nexusv1.ListServicesRequest{}))
	if err != nil || len(list.Msg.GetServices()) != 1 {
		t.Fatalf("ListServices after publish = %v, %v", list, err)
	}
	if got := list.Msg.GetServices()[0]; got.GetName() != "code-server.xc-pc-linux.internal" || got.GetPort() != 18080 {
		t.Errorf("listed service = %+v", got)
	}
	// Resolve the local service: port known.
	res, err := dir.Resolve(ctx, connect.NewRequest(&nexusv1.ResolveRequest{Name: "code-server.xc-pc-linux.internal"}))
	if err != nil {
		t.Fatalf("Resolve local: %v", err)
	}
	if res.Msg.GetService().GetPort() != 18080 {
		t.Errorf("Resolve local port = %d, want 18080", res.Msg.GetService().GetPort())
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
	if err := e.Publish(core.Service{Name: "code-server.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: 18080}); err != nil {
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

	// SetRule and Simulate are honestly unimplemented in I2.
	_, err = route.SetRule(ctx, connect.NewRequest(&nexusv1.SetRuleRequest{
		Rule: &nexusv1.Rule{Domain: "example.com", Action: nexusv1.RuleAction_RULE_ACTION_BLOCK, Priority: 10},
	}))
	if err == nil || connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Errorf("SetRule = %v, want CodeUnimplemented", err)
	}
	_, err = route.Simulate(ctx, connect.NewRequest(&nexusv1.SimulateRequest{
		Rule: &nexusv1.Rule{Domain: "example.com", Action: nexusv1.RuleAction_RULE_ACTION_BLOCK, Priority: 10},
	}))
	if err == nil || connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Errorf("Simulate = %v, want CodeUnimplemented", err)
	}
}
