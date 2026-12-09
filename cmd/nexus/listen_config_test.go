package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/routing"
)

// N-1 (scheme A) tests: a bare `nexus daemon` inherits the listen
// address init/join recorded, instead of silently falling back to
// :4433 and stranding the printed join code's --via.

// freePort returns a currently-free port on the given network
// ("tcp" or "udp"), checked on the unspecified address so it
// matches the daemon's [::] bind scope.
func freePort(t *testing.T, network string) int {
	t.Helper()
	switch network {
	case "tcp":
		ln, err := net.Listen("tcp", "[::]:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		return ln.Addr().(*net.TCPAddr).Port
	case "udp":
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6unspecified})
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		return pc.LocalAddr().(*net.UDPAddr).Port
	default:
		t.Fatalf("unknown network %q", network)
		return 0
	}
}

// writeListenRecord writes a listen.json record verbatim (tests
// build malformed ones through this too).
func writeListenRecord(t *testing.T, home, raw string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(home, configuredListenFile), []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
}

// addSelfRosterEntryWithPort records the local device in the roster
// with a single advertised address carrying port — the shape
// init/join leave for a device whose store predates listen.json.
func addSelfRosterEntryWithPort(t *testing.T, store *identity.FileStore, port int) {
	t.Helper()
	root, err := store.Root()
	if err != nil {
		t.Fatal(err)
	}
	self, _ := store.Self()
	dev := core.Device{
		PeerID:   self,
		Name:     "c4b-test",
		Addrs:    parseAddrStrings([]string{fmt.Sprintf("10.144.144.3:%d", port)}),
		Caps:     relay.DefaultCaps(),
		Version:  relay.Version,
		LastSeen: time.Now(),
		Online:   true,
	}
	sig, err := identity.SignDevice(root, dev)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddDevice(dev, sig); err != nil {
		t.Fatal(err)
	}
}

func TestResolveDaemonListenFlagWins(t *testing.T) {
	home := writeDoctorHome(t, true)
	writeListenRecord(t, home, `{"listen_addr":":15501"}`)
	addr, err := resolveDaemonListen(":15502")
	if err != nil {
		t.Fatal(err)
	}
	if addr.Port() != 15502 {
		t.Fatalf("explicit --listen resolved to %s, want :15502 (record :15501 must not win)", addr)
	}
	if _, err := resolveDaemonListen("bogus"); err == nil || !strings.Contains(err.Error(), "bad --listen") {
		t.Fatalf("bad --listen error = %v, want a bad --listen error", err)
	}
}

func TestResolveDaemonListenReadsRecord(t *testing.T) {
	home := writeDoctorHome(t, true)
	writeListenRecord(t, home, `{"listen_addr":":15501"}`)
	addr, err := resolveDaemonListen("")
	if err != nil {
		t.Fatal(err)
	}
	if addr.Port() != 15501 {
		t.Fatalf("resolved to %s, want the recorded :15501", addr)
	}
}

func TestResolveDaemonListenRosterFallback(t *testing.T) {
	home := writeDoctorHome(t, true)
	store, err := identity.DefaultStore()
	if err != nil {
		t.Fatal(err)
	}
	// No listen.json: a store that predates the record must still
	// inherit the port init/join recorded in its roster entry.
	addSelfRosterEntryWithPort(t, store, 15503)
	addr, err := resolveDaemonListen("")
	if err != nil {
		t.Fatal(err)
	}
	if addr.Port() != 15503 {
		t.Fatalf("resolved to %s, want the roster-recorded :15503", addr)
	}
	// The record, when present, wins over the roster.
	writeListenRecord(t, home, `{"listen_addr":":15501"}`)
	addr, err = resolveDaemonListen("")
	if err != nil {
		t.Fatal(err)
	}
	if addr.Port() != 15501 {
		t.Fatalf("resolved to %s, want the recorded :15501 over the roster :15503", addr)
	}
}

func TestResolveDaemonListenMalformedRecordFallsBack(t *testing.T) {
	home := writeDoctorHome(t, true)
	store, err := identity.DefaultStore()
	if err != nil {
		t.Fatal(err)
	}
	addSelfRosterEntryWithPort(t, store, 15503)
	// Garbage JSON and an unparsable address both fall through
	// to the roster instead of failing the start.
	for _, raw := range []string{`{not json`, `{"listen_addr":"not-an-address"}`, `{"listen_addr":""}`} {
		writeListenRecord(t, home, raw)
		addr, err := resolveDaemonListen("")
		if err != nil {
			t.Fatalf("record %s: resolve error %v, want fallback to roster", raw, err)
		}
		if addr.Port() != 15503 {
			t.Fatalf("record %s: resolved to %s, want the roster :15503", raw, addr)
		}
	}
	// With no roster entry either, the same garbage falls back
	// to the :4433 default.
	writeListenRecord(t, home, `{"listen_addr":"not-an-address"}`)
	// Remove the self roster entry's addresses by re-adding it
	// without any: AddDevice replaces the same-PeerID entry.
	root, err := store.Root()
	if err != nil {
		t.Fatal(err)
	}
	self, _ := store.Self()
	dev := core.Device{PeerID: self, Name: "c4b-test", Version: relay.Version, LastSeen: time.Now()}
	sig, err := identity.SignDevice(root, dev)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddDevice(dev, sig); err != nil {
		t.Fatal(err)
	}
	addr, err := resolveDaemonListen("")
	if err != nil {
		t.Fatal(err)
	}
	if addr.Port() != 4433 {
		t.Fatalf("resolved to %s, want the :4433 default with no record and no roster port", addr)
	}
}

func TestResolveDaemonListenDefault(t *testing.T) {
	// A never-initialised home has no record anywhere: the
	// default applies, and runDaemonCore reports the missing
	// init/join instead of this resolver failing early.
	t.Setenv("NEXUS_HOME", t.TempDir())
	addr, err := resolveDaemonListen("")
	if err != nil {
		t.Fatal(err)
	}
	if addr.Port() != 4433 {
		t.Fatalf("resolved to %s, want the :4433 default", addr)
	}
}

func TestInitRecordsListenAddrAndPrintsMatchingVia(t *testing.T) {
	home := t.TempDir()
	t.Setenv("NEXUS_HOME", home)
	port := freePort(t, "udp")
	out := captureStdout(t, func() {
		if err := cmdInit([]string{"c4b-test", "--listen", fmt.Sprintf(":%d", port)}); err != nil {
			t.Fatalf("cmdInit: %v", err)
		}
	})
	// The durable record carries the init port.
	rec, ok, err := readConfiguredListenAddr(home)
	if err != nil || !ok {
		t.Fatalf("listen.json missing/unreadable after init: ok=%v err=%v", ok, err)
	}
	if int(rec.Port()) != port {
		t.Fatalf("listen.json records %s, want :%d", rec, port)
	}
	// The printed join line's --via uses the same port the
	// daemon will inherit — the N-1 bug was exactly this pair
	// disagreeing.
	var joinLine string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "nexus join ") {
			joinLine = line
		}
	}
	if joinLine == "" {
		t.Fatalf("init output has no join line:\n%s", out)
	}
	if !strings.Contains(joinLine, fmt.Sprintf(":%d", port)) {
		t.Fatalf("join line %q lacks the init port :%d:\n%s", joinLine, port, out)
	}
}

// TestDaemonInheritsInitListenAddr starts a real daemon (in-process,
// via the service-mode stop channel so no test-process signals are
// involved) with no --listen flag after an init on a non-default
// port, and asserts it actually listens on that port.
func TestDaemonInheritsInitListenAddr(t *testing.T) {
	home := t.TempDir()
	t.Setenv("NEXUS_HOME", home)
	port := freePort(t, "udp")
	captureStdout(t, func() {
		if err := cmdInit([]string{"c4b-daemon", "--listen", fmt.Sprintf(":%d", port)}); err != nil {
			t.Fatalf("cmdInit: %v", err)
		}
	})
	addr, err := resolveDaemonListen("")
	if err != nil {
		t.Fatal(err)
	}
	if int(addr.Port()) != port {
		t.Fatalf("resolveDaemonListen = %s, want :%d", addr, port)
	}
	entryCfg := routing.DefaultEntryConfig()
	// The unified entry is deliberately left down here
	// (MixedPort 70000 fails Validate, so Entry.Start returns
	// before touching mihomo — 0 would mean "use the default",
	// not "disabled"): the entry is orthogonal to listen
	// inheritance, and a real Entry.Start trips a pre-existing
	// data race inside upstream mihomo v1.19.34 (log.SetLevel
	// racing log.print, both inside the library — no nexus
	// frame in the report), which fails this test under -race
	// about half the time. The daemon is designed to keep
	// serving QUIC with the entry down, and this test asserts
	// exactly that path: daemon.json still reports the
	// inherited listen address.
	entryCfg.MixedPort = 70000
	entryCfg.HTTPPort = freePort(t, "tcp")
	entryCfg.InternalSOCKS = freePort(t, "tcp")
	entryCfg.ExternalController = fmt.Sprintf("127.0.0.1:%d", freePort(t, "tcp"))
	opts := daemonOpts{
		listen:   addr,
		entryCfg: entryCfg,
		tunOff:   true,
	}
	stop := make(chan struct{})
	errCh := make(chan error, 1)
	go func() { errCh <- runDaemonCore(opts, stop) }()

	// Wait for daemon.json to report listening on the init port.
	deadline := time.Now().Add(15 * time.Second)
	var listed netip.AddrPort
	for {
		select {
		case err := <-errCh:
			t.Fatalf("daemon exited early: %v", err)
		default:
		}
		raw, rerr := os.ReadFile(filepath.Join(home, "daemon.json"))
		if rerr == nil {
			var st struct {
				ListenAddr string `json:"listen_addr"`
			}
			if jerr := json.Unmarshal(raw, &st); jerr == nil && st.ListenAddr != "" {
				if ap, perr := netip.ParseAddrPort(st.ListenAddr); perr == nil {
					listed = ap
					break
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("daemon did not report listening within 15s (daemon.json: %s)", strings.TrimSpace(string(raw)))
		}
		time.Sleep(100 * time.Millisecond)
	}
	if int(listed.Port()) != port {
		t.Fatalf("daemon listens on %s, want the init-recorded :%d", listed, port)
	}
	close(stop)
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("daemon stop error: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("daemon did not stop within 15s")
	}
	// The successful listen re-recorded the address, so the
	// next bare start inherits the same port.
	rec, ok, err := readConfiguredListenAddr(home)
	if err != nil || !ok || int(rec.Port()) != port {
		t.Fatalf("listen.json after daemon run: addr=%v ok=%v err=%v, want :%d", rec, ok, err, port)
	}
}
