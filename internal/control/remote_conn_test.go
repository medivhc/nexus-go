package control

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/routing"
)

// TestDialRemoteConnEndToEnd checks legacy 13's transport: a client
// built over a relay.Conn (DialRemoteConn) can call the remote
// daemon's control plane — ListDevices and ListRules both answer —
// with each HTTP connection opening one 0x01 control stream, the
// same shape the engine's RemoteServiceLister uses to fan out
// ListAllServices.
func TestDialRemoteConnEndToEnd(t *testing.T) {
	dir := t.TempDir()
	store, self := newManagerStore(t, dir, "mgrnode")
	e := routing.NewEngine(dir, store, self, nil)

	ctrlSrv := New()
	ctrlSrv.RegisterNode(NewNodeService(store))
	ctrlSrv.RegisterRouting(NewRoutingService(e))
	clientConn, relaySrv := newBridgePeer(t, store, self, self, func(s relay.Stream) {
		ctrlSrv.ServeStream(s)
	}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = relaySrv.Serve(ctx) }()

	client, err := DialRemoteConn(clientConn)
	if err != nil {
		t.Fatalf("DialRemoteConn: %v", err)
	}
	devs, err := client.Node.ListDevices(ctx, connect.NewRequest(&nexusv1.ListDevicesRequest{}))
	if err != nil {
		t.Fatalf("ListDevices over remote conn: %v", err)
	}
	if len(devs.Msg.GetDevices()) != 1 || devs.Msg.GetDevices()[0].GetName() != "mgrnode" {
		t.Fatalf("ListDevices over remote conn = %+v, want one device named mgrnode", devs.Msg.GetDevices())
	}
	rules, err := client.Routing.ListRules(ctx, connect.NewRequest(&nexusv1.ListRulesRequest{}))
	if err != nil {
		t.Fatalf("ListRules over remote conn: %v", err)
	}
	if len(rules.Msg.GetRules()) != 1 || rules.Msg.GetRules()[0].GetDomain() != ".internal" {
		t.Fatalf("ListRules over remote conn = %+v, want the default rule", rules.Msg.GetRules())
	}
}

// TestDialRemoteConnNilRefuses checks the guard: a nil connection
// is an error, never a client that fails on first use.
func TestDialRemoteConnNilRefuses(t *testing.T) {
	if _, err := DialRemoteConn(nil); err == nil {
		t.Error("DialRemoteConn(nil) succeeded, want an error")
	}
}
