package routing

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
)

// testStore builds a real FileStore in a temp dir: self named
// selfName plus any other devices, all admitted with valid root
// signatures. It returns the store, self PeerID and the root key.
func testStore(t *testing.T, selfName string, others ...core.Device) (*identity.FileStore, core.PeerID, identity.RootKey) {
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
		Name:    core.NodeID(selfName),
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
	for _, d := range others {
		sig, err := identity.SignDevice(root, d)
		if err != nil {
			t.Fatalf("SignDevice %s: %v", d.Name, err)
		}
		if err := s.AddDevice(d, sig); err != nil {
			t.Fatalf("AddDevice %s: %v", d.Name, err)
		}
	}
	return s, self, root
}

// testDevice builds a roster device with a fresh identity.
func testDevice(t *testing.T, name string, addrs ...string) core.Device {
	t.Helper()
	id, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	d := core.Device{PeerID: id, Name: core.NodeID(name), Version: "0.1.0"}
	for _, a := range addrs {
		d.Addrs = append(d.Addrs, netip.MustParseAddrPort(a))
	}
	return d
}

func TestParseInternalName(t *testing.T) {
	cases := []struct {
		in      string
		ok      bool
		service string
		device  string
	}{
		{"code-server.xc-pc-linux.internal", true, "code-server", "xc-pc-linux"},
		{"xc-pc-linux.internal", true, "", "xc-pc-linux"},
		{"CODE-SERVER.XC-PC-LINUX.INTERNAL", true, "code-server", "xc-pc-linux"},
		{"code-server.xc-pc-linux.internal.", true, "code-server", "xc-pc-linux"},
		{"a.b.c.internal", false, "", ""},
		{".internal", false, "", ""},
		{"code-server.example.com", false, "", ""},
		{"code-server.xc-pc-linux", false, "", ""},
		{"", false, "", ""},
		{"-bad.xc.internal", false, "", ""},
		{"bad-.xc.internal", false, "", ""},
		{"under_score.xc.internal", false, "", ""},
		{"code-server.10.144.144.4.internal", false, "", ""},
	}
	for _, c := range cases {
		got, ok := ParseInternalName(c.in)
		if ok != c.ok {
			t.Errorf("ParseInternalName(%q): ok=%v, want %v", c.in, ok, c.ok)
			continue
		}
		if ok && (got.Service != c.service || got.Device != c.device) {
			t.Errorf("ParseInternalName(%q): got service=%q device=%q, want %q %q", c.in, got.Service, got.Device, c.service, c.device)
		}
	}
}

func TestPublishListRevokePersists(t *testing.T) {
	s, self, _ := testStore(t, "xc-pc-linux")
	e := NewEngine(s.Dir(), s, self, nil)

	// Publish a service on a port nothing listens on: allowed, but
	// health must be unknown (honest, not ok).
	if err := e.Publish(core.Service{Name: "code-server.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: 18080}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	svcs, err := e.ListServices()
	if err != nil {
		t.Fatalf("ListServices: %v", err)
	}
	if len(svcs) != 1 || svcs[0].Name != "code-server.xc-pc-linux.internal" || svcs[0].Port != 18080 {
		t.Fatalf("ListServices = %+v, want the one published service", svcs)
	}
	if svcs[0].Health != core.HealthUnknown {
		t.Errorf("health of unlistening port = %q, want unknown", svcs[0].Health)
	}
	// A fresh Engine over the same dir sees the same registry: the
	// record is on disk, not in memory.
	e2 := NewEngine(s.Dir(), s, self, nil)
	svcs2, err := e2.ListServices()
	if err != nil || len(svcs2) != 1 {
		t.Fatalf("reload ListServices = %v, %v, want 1 service", svcs2, err)
	}
	// Re-publish replaces in place (same name, new port).
	if err := e.Publish(core.Service{Name: "code-server.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "http", Port: 18081}); err != nil {
		t.Fatalf("re-Publish: %v", err)
	}
	svcs, _ = e.ListServices()
	if len(svcs) != 1 || svcs[0].Port != 18081 || svcs[0].Proto != "http" {
		t.Fatalf("after re-publish ListServices = %+v", svcs)
	}
	// Revoke removes it; a second revoke errors.
	if err := e.RevokeService("code-server.xc-pc-linux.internal"); err != nil {
		t.Fatalf("RevokeService: %v", err)
	}
	if svcs, _ := e.ListServices(); len(svcs) != 0 {
		t.Fatalf("after revoke ListServices = %+v, want empty", svcs)
	}
	if err := e.RevokeService("code-server.xc-pc-linux.internal"); err == nil {
		t.Error("second RevokeService succeeded, want an error")
	}
}

func TestPublishValidation(t *testing.T) {
	s, self, _ := testStore(t, "xc-pc-linux")
	e := NewEngine(s.Dir(), s, self, nil)
	cases := []struct {
		svc core.Service
		why string
	}{
		{core.Service{Name: "code-server.nu-sh-1217.internal", Device: "nu-sh-1217", Proto: "tcp", Port: 8080}, "another device's service"},
		{core.Service{Name: "xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: 8080}, "a device name, not a service"},
		{core.Service{Name: "code-server.example.com", Device: "xc-pc-linux", Proto: "tcp", Port: 8080}, "a public name"},
		{core.Service{Name: "code-server.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: 0}, "port 0"},
		{core.Service{Name: "code-server.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "grpc", Port: 8080}, "unknown proto"},
		{core.Service{Name: "code-server.xc-pc-linux.internal", Device: "nu-sh-1217", Proto: "tcp", Port: 8080}, "device field mismatch"},
	}
	for _, c := range cases {
		if err := e.Publish(c.svc); err == nil {
			t.Errorf("Publish(%+v) succeeded, want an error (%s)", c.svc, c.why)
		}
	}
	if svcs, _ := e.ListServices(); len(svcs) != 0 {
		t.Errorf("failed publishes left %d services behind", len(svcs))
	}
}

func TestResolve(t *testing.T) {
	nu := testDevice(t, "nu-sh-1217", "10.144.144.66:4433")
	nu.Caps = core.CapabilitySet{"relay": "1"}
	s, self, _ := testStore(t, "xc-pc-linux", nu)
	e := NewEngine(s.Dir(), s, self, nil)
	if err := e.Publish(core.Service{Name: "code-server.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: 18080}); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	// Local service: full record, port known, direct.
	res, err := e.Resolve("code-server.xc-pc-linux.internal")
	if err != nil {
		t.Fatalf("Resolve local: %v", err)
	}
	if res.Service.Port != 18080 || res.Via != "direct" {
		t.Errorf("Resolve local = port %d via %s, want 18080 direct", res.Service.Port, res.Via)
	}
	if len(res.Paths) == 0 {
		t.Error("Resolve local returned no paths")
	}
	// Local service that is not published: error, not a guess.
	if _, err := e.Resolve("missing.xc-pc-linux.internal"); err == nil {
		t.Error("Resolve of unpublished local service succeeded, want an error")
	}
	// Remote device: device + paths, port 0 (resolved at target).
	res, err = e.Resolve("web.nu-sh-1217.internal")
	if err != nil {
		t.Fatalf("Resolve remote: %v", err)
	}
	if res.Service.Port != 0 || res.Device.Name != "nu-sh-1217" {
		t.Errorf("Resolve remote = port %d device %q, want 0 nu-sh-1217", res.Service.Port, res.Device.Name)
	}
	if res.Via != "direct" {
		t.Errorf("Resolve remote via = %q, want direct (roster addrs present)", res.Via)
	}
	// Bare device name (R159).
	res, err = e.Resolve("nu-sh-1217.internal")
	if err != nil {
		t.Fatalf("Resolve bare device: %v", err)
	}
	if res.Device.Name != "nu-sh-1217" || res.Service.Name != "nu-sh-1217.internal" {
		t.Errorf("Resolve bare device = %+v", res.Service)
	}
	// Unknown device / public name: errors.
	if _, err := e.Resolve("web.ghost.internal"); err == nil {
		t.Error("Resolve of unknown device succeeded, want an error")
	}
	if _, err := e.Resolve("example.com"); err == nil {
		t.Error("Resolve of a public name succeeded, want an error")
	}
}

func TestResolveRevoked(t *testing.T) {
	nu := testDevice(t, "nu-sh-1217", "10.144.144.66:4433")
	s, self, _ := testStore(t, "xc-pc-linux", nu)
	e := NewEngine(s.Dir(), s, self, nil)
	if err := s.Revoke(nu.PeerID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := e.Resolve("web.nu-sh-1217.internal"); err == nil {
		t.Error("Resolve of a revoked device succeeded, want an error")
	}
	if _, err := e.Resolve("nu-sh-1217.internal"); err == nil {
		t.Error("Resolve of a revoked device (bare) succeeded, want an error")
	}
}

func TestExplain(t *testing.T) {
	nu := testDevice(t, "nu-sh-1217", "10.144.144.66:4433")
	nu.Caps = core.CapabilitySet{"relay": "1"}
	offline := testDevice(t, "offline-box") // no addresses
	offline.Caps = core.CapabilitySet{"relay": "0"}
	s, self, _ := testStore(t, "xc-pc-linux", nu, offline)
	e := NewEngine(s.Dir(), s, self, nil)
	// The local service exists, so the local-service case explains
	// direct; an unpublished local service explains blocked (B6).
	if err := e.Publish(core.Service{Name: "code-server.xc-pc-linux.internal", Device: "xc-pc-linux", Proto: "tcp", Port: 18080}); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	cases := []struct {
		dst  string
		via  string
		want string // substring of the reason
	}{
		{"code-server.xc-pc-linux.internal", "direct", "published on this device"},
		{"nosuch.xc-pc-linux.internal", "blocked", "not published on this device"},
		{"xc-pc-linux.internal", "direct", "local device"},
		{"web.nu-sh-1217.internal", "direct", "direct first"},
		{"web.offline-box.internal", "relay", "no direct addresses"},
		{"web.ghost.internal", "blocked", "not in the roster"},
		{"example.com", "direct", "public name"},
		{"10.144.144.4", "direct", "IP literal"},
	}
	for _, c := range cases {
		ex, err := e.Explain(c.dst)
		if err != nil {
			t.Errorf("Explain(%q): %v", c.dst, err)
			continue
		}
		if ex.Via != c.via {
			t.Errorf("Explain(%q): via=%q, want %q (reason: %s)", c.dst, ex.Via, c.via, ex.Reason)
		}
		if !strings.Contains(ex.Reason, c.want) {
			t.Errorf("Explain(%q): reason %q does not contain %q", c.dst, ex.Reason, c.want)
		}
		if ex.RTT != 0 {
			t.Errorf("Explain(%q): RTT=%v, want 0 (unmeasured in I2)", c.dst, ex.RTT)
		}
	}
	// Revoked device explains as blocked. (The device is gone from
	// the roster, so the reason is "not in the roster" — the name no
	// longer maps to a PeerID to check against the revocation list.
	// Blocked is the operative part.)
	if err := s.Revoke(nu.PeerID); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	ex, err := e.Explain("web.nu-sh-1217.internal")
	if err != nil {
		t.Fatalf("Explain revoked: %v", err)
	}
	if ex.Via != "blocked" {
		t.Errorf("Explain revoked = via %q reason %q, want blocked", ex.Via, ex.Reason)
	}
	if _, err := e.Explain(""); err == nil {
		t.Error("Explain(\"\") succeeded, want an error")
	}
}

func TestListRulesDefaultOnly(t *testing.T) {
	s, self, _ := testStore(t, "xc-pc-linux")
	e := NewEngine(s.Dir(), s, self, nil)
	rules := e.ListRules()
	if len(rules) != 1 {
		t.Fatalf("ListRules = %d rules, want exactly the built-in default", len(rules))
	}
	if rules[0].Domain != ".internal" || rules[0].Action != ActionDirect {
		t.Errorf("ListRules[0] = %+v, want .internal -> direct", rules[0])
	}
}
