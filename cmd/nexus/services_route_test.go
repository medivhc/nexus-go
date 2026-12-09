package main

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/control"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/routing"
)

// listenTCP opens a loopback TCP listener on an ephemeral port and
// returns its port; the listener stays open until the test ends.
// Publish refuses a port nothing listens on (legacy 15), so tests
// that publish through the CLI must hold one open.
func listenTCP(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().(*net.TCPAddr).Port
}

// testControlServer builds a routing Engine (self named
// "xc-pc-linux") and mounts the M5 handlers on a real control.Server
// loopback listener — the same h2c serving path the daemon uses, so
// the CLI's h2c client can talk to it — then writes a daemon.json
// pointing at it into a temp NEXUS_HOME.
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

	ctrlSrv := control.New()
	ctrlSrv.RegisterDirectory(control.NewDirectoryService(e))
	ctrlSrv.RegisterRouting(control.NewRoutingService(e))
	addr, err := ctrlSrv.ListenLoopback(":0")
	if err != nil {
		t.Fatalf("ListenLoopback: %v", err)
	}
	daemonJSON := `{"pid":1,"listen_addr":":4433","control_addr":"` + addr + `"}`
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

	port := listenTCP(t)
	out = captureStdout(t, func() {
		if err := cmdPublish([]string{"code-server", fmt.Sprint(port)}); err != nil {
			t.Errorf("cmdPublish: %v", err)
		}
	})
	if !strings.Contains(out, fmt.Sprintf("published code-server.xc-pc-linux.internal (tcp :%d)", port)) {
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
	if !strings.Contains(out, "code-server.xc-pc-linux.internal") || !strings.Contains(out, fmt.Sprint(port)) {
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
	e := testControlServer(t)

	out := captureStdout(t, func() {
		if err := cmdRoute([]string{"explain", "web.nu-sh-1217.internal"}); err != nil {
			t.Errorf("cmdRoute explain: %v", err)
		}
	})
	// nu-sh-1217 is not in this test roster: blocked, with a reason.
	if !strings.Contains(out, "via:         blocked") || !strings.Contains(out, "not in the roster") {
		t.Errorf("route explain output = %q", out)
	}

	// A local service that is NOT published is blocked (B6): the
	// device exists but the service does not.
	out = captureStdout(t, func() {
		if err := cmdRoute([]string{"explain", "code-server.xc-pc-linux.internal"}); err != nil {
			t.Errorf("cmdRoute explain local unpublished: %v", err)
		}
	})
	if !strings.Contains(out, "via:         blocked") || !strings.Contains(out, "not published on this device") {
		t.Errorf("route explain local unpublished output = %q", out)
	}

	// Once published, the same name is direct.
	port := listenTCP(t)
	if err := e.Publish(core.Service{Name: "code-server.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: port}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	out = captureStdout(t, func() {
		if err := cmdRoute([]string{"explain", "code-server.xc-pc-linux.internal"}); err != nil {
			t.Errorf("cmdRoute explain local: %v", err)
		}
	})
	if !strings.Contains(out, "via:         direct") || !strings.Contains(out, "published on this device") {
		t.Errorf("route explain local output = %q", out)
	}

	// The bare device name (no service part) stays direct.
	out = captureStdout(t, func() {
		if err := cmdRoute([]string{"explain", "xc-pc-linux.internal"}); err != nil {
			t.Errorf("cmdRoute explain bare device: %v", err)
		}
	})
	if !strings.Contains(out, "via:         direct") || !strings.Contains(out, "local device") {
		t.Errorf("route explain bare device output = %q", out)
	}

	// route set now works (I4): a bare positional form still errors,
	// and a flag form writes the rule.
	if err := cmdRoute([]string{"set", "example.com", "block"}); err == nil || !strings.Contains(err.Error(), "needs --action") {
		t.Errorf("cmdRoute set without flags = %v, want the --action error", err)
	}
	out = captureStdout(t, func() {
		if err := cmdRoute([]string{"set", "--domain", "example.com", "--action", "block"}); err != nil {
			t.Errorf("cmdRoute set block rule: %v", err)
		}
	})
	if !strings.Contains(out, "rule set (policy version") {
		t.Errorf("route set output = %q", out)
	}
	out = captureStdout(t, func() {
		if err := cmdRoute([]string{"explain", "example.com"}); err != nil {
			t.Errorf("cmdRoute explain after set: %v", err)
		}
	})
	if !strings.Contains(out, "via:         blocked") || !strings.Contains(out, "rule") {
		t.Errorf("route explain after set output = %q", out)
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
	if err := cmdServices(nil); err == nil || !strings.Contains(err.Error(), "daemon is not running") {
		t.Errorf("cmdServices without daemon = %v, want the start-daemon error", err)
	}
	if err := cmdRoute([]string{"explain", "example.com"}); err == nil || !strings.Contains(err.Error(), "daemon is not running") {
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
	if err := cmdServices(nil); err == nil || !strings.Contains(err.Error(), "no control_addr") {
		t.Errorf("cmdServices without control_addr = %v, want the control-plane error", err)
	}
}

func TestUnpublishCLI(t *testing.T) {
	e := testControlServer(t)

	port := listenTCP(t)
	if err := cmdPublish([]string{"code-server", fmt.Sprint(port)}); err != nil {
		t.Fatalf("cmdPublish: %v", err)
	}
	out := captureStdout(t, func() {
		if err := cmdUnpublish([]string{"code-server"}); err != nil {
			t.Errorf("cmdUnpublish: %v", err)
		}
	})
	if !strings.Contains(out, "unpublished code-server.xc-pc-linux.internal") {
		t.Errorf("unpublish output = %q", out)
	}
	svcs, err := e.ListServices()
	if err != nil {
		t.Fatal(err)
	}
	if len(svcs) != 0 {
		t.Fatalf("engine registry after CLI unpublish = %+v, want empty", svcs)
	}

	// Unpublishing a service that was never published errors.
	if err := cmdUnpublish([]string{"nosuch"}); err == nil {
		t.Error("cmdUnpublish of an unknown service succeeded, want an error")
	}
	// The full .internal form works too, and a foreign device is
	// rejected.
	webPort := listenTCP(t)
	if err := cmdPublish([]string{"web", fmt.Sprint(webPort)}); err != nil {
		t.Fatalf("cmdPublish web: %v", err)
	}
	if err := cmdUnpublish([]string{"web.xc-pc-linux.internal"}); err != nil {
		t.Errorf("cmdUnpublish with full name: %v", err)
	}
	if err := cmdUnpublish([]string{"web.nu-sh-1217.internal"}); err == nil {
		t.Error("cmdUnpublish of a foreign service succeeded, want an error")
	}
}

// TestUserRulesExcludesBuiltin (acceptance m-1, fix-i4-review1):
// route check counts only user rules — the built-in default
// (priority 0, domain ".internal") is not a user rule, even though
// it carries a domain.
func TestUserRulesExcludesBuiltin(t *testing.T) {
	builtin := &nexusv1.Rule{Domain: ".internal", Action: nexusv1.RuleAction_RULE_ACTION_DIRECT, Priority: 0}
	userRule := &nexusv1.Rule{Domain: "example.com", Action: nexusv1.RuleAction_RULE_ACTION_BLOCK, Priority: 5}
	got := userRules([]*nexusv1.Rule{builtin, userRule})
	if len(got) != 1 || got[0] != userRule {
		t.Fatalf("userRules(builtin + 1 user rule) = %d rules, want exactly the user rule", len(got))
	}
	if got := userRules([]*nexusv1.Rule{builtin}); len(got) != 0 {
		t.Fatalf("userRules(builtin only) = %d, want 0", len(got))
	}
	if got := userRules(nil); len(got) != 0 {
		t.Fatalf("userRules(nil) = %d, want 0", len(got))
	}
}
