package main

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/control"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/routing"
)

// testControlServer builds a routing Engine (self named
// "xc-pc-linux") and mounts the M5 handlers on an httptest server,
// then writes a daemon.json pointing at it into a temp NEXUS_HOME.
// It returns the engine for direct assertions.
func testControlServer(t *testing.T) *routing.Engine {
	t.Helper()
	home := t.TempDir()
	t.Setenv("NEXUS_HOME", home)
	s, err := identity.Open(home)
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
		t.Fatalf("SignDevice: %v", err)
	}
	if err := s.AddDevice(selfDev, sig); err != nil {
		t.Fatalf("AddDevice: %v", err)
	}
	e := routing.NewEngine(home, s, self, nil)

	mux := http.NewServeMux()
	dirPath, dirHandler := nexusv1connect.NewDirectoryServiceHandler(control.NewDirectoryService(e))
	mux.Handle(dirPath, dirHandler)
	routePath, routeHandler := nexusv1connect.NewRoutingServiceHandler(control.NewRoutingService(e))
	mux.Handle(routePath, routeHandler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse test server URL: %v", err)
	}
	daemonJSON := `{"pid":1,"listen_addr":":4433","control_addr":` + `"` + u.Host + `"` + `}`
	if err := os.WriteFile(filepath.Join(home, "daemon.json"), []byte(daemonJSON), 0o644); err != nil {
		t.Fatalf("write daemon.json: %v", err)
	}
	return e
}

func TestServicesAndPublishCLI(t *testing.T) {
	e := testControlServer(t)

	out := captureStdout(t, func() {
		if err := cmdServices(nil); err != nil {
			t.Errorf("cmdServices: %v", err)
		}
	})
	if !strings.Contains(out, "no services published") {
		t.Errorf("services output = %q, want the empty-list line", out)
	}

	out = captureStdout(t, func() {
		if err := cmdPublish([]string{"code-server", "18080"}); err != nil {
			t.Errorf("cmdPublish: %v", err)
		}
	})
	if !strings.Contains(out, "published code-server.xc-pc-linux.internal (tcp :18080)") {
		t.Errorf("publish output = %q", out)
	}
	// The publish went through the Connect API into the engine's
	// registry (not a direct module call from the CLI process).
	svcs, err := e.ListServices()
	if err != nil || len(svcs) != 1 || svcs[0].Name != "code-server.xc-pc-linux.internal" {
		t.Fatalf("engine registry after CLI publish = %+v, %v", svcs, err)
	}

	out = captureStdout(t, func() {
		if err := cmdServices(nil); err != nil {
			t.Errorf("cmdServices: %v", err)
		}
	})
	if !strings.Contains(out, "code-server.xc-pc-linux.internal") || !strings.Contains(out, "18080") {
		t.Errorf("services output after publish = %q", out)
	}

	// Publishing another device's service fails (via the API).
	if err := cmdPublish([]string{"web.nu-sh-1217.internal", "8080"}); err == nil {
		t.Error("cmdPublish of a foreign service succeeded, want an error")
	}
	// Bad port fails before any API call.
	if err := cmdPublish([]string{"code-server", "99999"}); err == nil {
		t.Error("cmdPublish with port 99999 succeeded, want an error")
	}
}

func TestRouteExplainCLI(t *testing.T) {
	testControlServer(t)

	out := captureStdout(t, func() {
		if err := cmdRoute([]string{"explain", "web.nu-sh-1217.internal"}); err != nil {
			t.Errorf("cmdRoute explain: %v", err)
		}
	})
	// nu-sh-1217 is not in this test roster: blocked, with a reason.
	if !strings.Contains(out, "via:         blocked") || !strings.Contains(out, "not in the roster") {
		t.Errorf("route explain output = %q", out)
	}

	out = captureStdout(t, func() {
		if err := cmdRoute([]string{"explain", "code-server.xc-pc-linux.internal"}); err != nil {
			t.Errorf("cmdRoute explain local: %v", err)
		}
	})
	if !strings.Contains(out, "via:         direct") || !strings.Contains(out, "local device") {
		t.Errorf("route explain local output = %q", out)
	}

	// route set is honestly unimplemented in I2.
	if err := cmdRoute([]string{"set", "example.com", "block"}); err == nil || !strings.Contains(err.Error(), "not implemented in I2") {
		t.Errorf("cmdRoute set = %v, want the I2 not-implemented error", err)
	}
	if err := cmdRoute([]string{"bogus"}); err == nil {
		t.Error("cmdRoute bogus subcommand succeeded, want an error")
	}
}

func TestCLINoDaemon(t *testing.T) {
	home := t.TempDir()
	t.Setenv("NEXUS_HOME", home)
	// No daemon.json at all: the commands must fail plainly, not
	// dial a default address.
	if err := cmdServices(nil); err == nil || !strings.Contains(err.Error(), "start the daemon first") {
		t.Errorf("cmdServices without daemon = %v, want the start-daemon error", err)
	}
	if err := cmdRoute([]string{"explain", "example.com"}); err == nil || !strings.Contains(err.Error(), "start the daemon first") {
		t.Errorf("cmdRoute without daemon = %v, want the start-daemon error", err)
	}
}

func TestCLINoControlAddr(t *testing.T) {
	home := t.TempDir()
	t.Setenv("NEXUS_HOME", home)
	// A daemon.json with no control_addr (the pre-M3 shape): the
	// commands must say the control plane is not up, not dial :0.
	if err := os.WriteFile(filepath.Join(home, "daemon.json"), []byte(`{"pid":1,"listen_addr":":4433"}`), 0o644); err != nil {
		t.Fatalf("write daemon.json: %v", err)
	}
	if err := cmdServices(nil); err == nil || !strings.Contains(err.Error(), "control plane is not up") {
		t.Errorf("cmdServices without control_addr = %v, want the control-plane error", err)
	}
}
