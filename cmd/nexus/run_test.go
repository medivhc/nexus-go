package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	nexusv1connect "github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/control"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/terminal"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

// testTerminalServer starts a TerminalService over h2c (the same
// transport the real daemon's control plane must serve — see
// internal/control.Server.ListenLoopback) backed by a real Manager, and points NEXUS_HOME
// at a daemon.json naming it. It returns the Manager so tests can
// open sessions directly.
func testTerminalServer(t *testing.T) *terminal.Manager {
	t.Helper()
	var self core.PeerID
	self[0] = 1
	roster := testRoster{names: map[core.NodeID]core.PeerID{"alpha": self}}
	mgr := terminal.NewManager(t.TempDir(), "alpha", self, roster, terminal.NewLocalExecutor(), nil)
	svc := control.NewTerminalService(mgr)
	mux := http.NewServeMux()
	pattern, handler := nexusv1connect.NewTerminalServiceHandler(svc)
	mux.Handle(pattern, handler)
	srv := httptest.NewUnstartedServer(h2c.NewHandler(mux, &http2.Server{}))
	srv.Start()
	t.Cleanup(srv.Close)
	home := t.TempDir()
	raw, err := json.Marshal(map[string]string{"control_addr": strings.TrimPrefix(srv.URL, "http://")})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "daemon.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEXUS_HOME", home)
	return mgr
}

type testRoster struct {
	names map[core.NodeID]core.PeerID
}

func (r testRoster) LookupName(name core.NodeID) (core.Device, bool) {
	p, ok := r.names[name]
	if !ok {
		return core.Device{}, false
	}
	return core.Device{PeerID: p, Name: name}, true
}

func (r testRoster) LookupPeer(peer core.PeerID) (core.Device, bool) {
	for n, p := range r.names {
		if p == peer {
			return core.Device{PeerID: p, Name: n}, true
		}
	}
	return core.Device{}, false
}

func (r testRoster) IsRevoked(peer core.PeerID) bool { return false }

// TestRunEcho: `nexus run alpha echo hi` prints the stdout lane and
// exits 0.
func TestRunEcho(t *testing.T) {
	testTerminalServer(t)
	out := captureStdout(t, func() {
		if err := cmdRun([]string{"alpha", "echo", "hi"}); err != nil {
			t.Fatalf("run: %v", err)
		}
	})
	if out != "hi\n" {
		t.Fatalf("stdout = %q, want %q", out, "hi\n")
	}
}

// TestRunJSON: --json prints one object holding all four result
// fields plus the lanes.
func TestRunJSON(t *testing.T) {
	testTerminalServer(t)
	out := captureStdout(t, func() {
		if err := cmdRun([]string{"--json", "alpha", "sh", "-c", "echo out; echo err >&2; exit 3"}); err == nil {
			t.Fatal("expected a non-zero exit to fail the command")
		} else if !strings.Contains(err.Error(), "code 3") {
			t.Fatalf("error = %v, want it to name code 3", err)
		}
	})
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("stdout %q is not JSON: %v", out, err)
	}
	if doc["exit_code"] != float64(3) || doc["stdout"] != "out\n" || doc["stderr"] != "err\n" {
		t.Fatalf("json doc = %v", doc)
	}
}

// TestRunDashArgs: dash-led command args go through verbatim after --.
func TestRunDashArgs(t *testing.T) {
	testTerminalServer(t)
	_, errOut := captureStdoutStderr(t, func() {
		if err := cmdRun([]string{"alpha", "--", "ls", "-la", "/nonexistent-nexus-test"}); err == nil {
			t.Fatal("expected ls on a missing path to fail")
		}
	})
	// ls reports the missing path on its stderr lane, which run
	// forwards to this process's stderr.
	if !strings.Contains(errOut, "No such file") {
		t.Fatalf("stderr = %q, want ls's error text", errOut)
	}
}

// TestRunUnknownDevice fails with NotFound, not a dial error.
func TestRunUnknownDevice(t *testing.T) {
	testTerminalServer(t)
	if err := cmdRun([]string{"ghost", "true"}); err == nil {
		t.Fatal("expected an error for an unknown device")
	} else if !strings.Contains(err.Error(), "unknown device") {
		t.Fatalf("error = %v, want unknown device", err)
	}
}

// TestRunNoDaemon: with no daemon.json the error says to start the
// daemon.
func TestRunNoDaemon(t *testing.T) {
	t.Setenv("NEXUS_HOME", t.TempDir())
	if err := cmdRun([]string{"alpha", "true"}); err == nil {
		t.Fatal("expected an error with no daemon")
	} else if !strings.Contains(err.Error(), "daemon is not running") {
		t.Fatalf("error = %v, want the no-daemon hint", err)
	}
}

// TestParseRunArgs: flag parsing stops at the first argv token.
func TestParseRunArgs(t *testing.T) {
	o, err := parseRunArgs([]string{"--json", "alpha", "ls", "-la", "--json"})
	if err != nil {
		t.Fatal(err)
	}
	if !o.jsonOut || o.device != "alpha" {
		t.Fatalf("parsed = %+v", o)
	}
	if len(o.argv) != 3 || o.argv[1] != "-la" || o.argv[2] != "--json" {
		t.Fatalf("argv = %v, want [ls -la --json]", o.argv)
	}
	o, err = parseRunArgs([]string{"alpha", "--", "echo", "--help"})
	if err != nil {
		t.Fatal(err)
	}
	if len(o.argv) != 2 || o.argv[1] != "--help" {
		t.Fatalf("argv = %v, want [echo --help]", o.argv)
	}
	if _, err := parseRunArgs([]string{"alpha", "echo", "--bogus"}); err != nil {
		t.Fatalf("--bogus after argv start must be argv, not a flag error: %v", err)
	}
	if _, err := parseRunArgs([]string{"--bogus", "alpha", "true"}); err == nil {
		t.Fatal("unknown flag before the device must fail")
	}
	if _, err := parseRunArgs([]string{"--timeout", "nope", "alpha", "true"}); err == nil {
		t.Fatal("bad --timeout must fail")
	}
}

// TestReadControlAddr: empty control_addr names the fix (restart
// with the control plane), missing file names the daemon.
func TestReadControlAddr(t *testing.T) {
	home := t.TempDir()
	t.Setenv("NEXUS_HOME", home)
	if _, err := control.ReadControlAddr(); err == nil || !strings.Contains(err.Error(), "daemon is not running") {
		t.Fatalf("missing file: err = %v", err)
	}
	if err := os.WriteFile(filepath.Join(home, "daemon.json"), []byte(`{"control_addr":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := control.ReadControlAddr(); err == nil || !strings.Contains(err.Error(), "no control_addr") {
		t.Fatalf("empty control_addr: err = %v", err)
	}
}

// captureStdoutStderr runs f with both os.Stdout and os.Stderr
// redirected to pipes and returns what f printed on each.
func captureStdoutStderr(t *testing.T, f func()) (string, string) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = wOut, wErr
	f()
	wOut.Close()
	wErr.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	var bufOut, bufErr bytes.Buffer
	if _, err := bufOut.ReadFrom(rOut); err != nil {
		t.Fatal(err)
	}
	if _, err := bufErr.ReadFrom(rErr); err != nil {
		t.Fatal(err)
	}
	return bufOut.String(), bufErr.String()
}

// TestMapRunExitCode (Mn2): the CLI never exits -1. A timeout is
// 124 (like timeout(1)); a -1 without a timeout flag is 1; real
// exit codes pass through unchanged.
// TestShellQuote: argv elements survive a round trip through the
// remote shell verbatim — no interpolation, no glob, no word
// splitting. This is what `nexus run --live` relies on to run argv
// through a session's sh -c.
func TestShellQuote(t *testing.T) {
	cases := []struct{ in, want string }{
		{"simple", "'simple'"},
		{"with space", "'with space'"},
		{"it's", `'it'\''s'`},
		{"$(touch /tmp/pwned)", "'$(touch /tmp/pwned)'"},
		{"a;b|c", "'a;b|c'"},
		{"", "''"},
	}
	for _, tc := range cases {
		if got := shellQuote(tc.in); got != tc.want {
			t.Errorf("shellQuote(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestLiveExitMarker: the [nexus: exit:N] marker parses, and a line
// that merely mentions exit does not.
func TestLiveExitMarker(t *testing.T) {
	m := liveExitMarker.FindStringSubmatch("[nexus: exit:3]\n")
	if m == nil || m[1] != "3" {
		t.Fatalf("marker did not parse: %v", m)
	}
	if liveExitMarker.FindStringSubmatch("exit 3\n") != nil {
		t.Fatal("a plain 'exit 3' line matched the marker")
	}
	if liveExitMarker.FindStringSubmatch("[nexus: exit:abc]\n") != nil {
		t.Fatal("a non-numeric marker matched")
	}
}

// TestParseRunArgsLive: --live is recognised wherever flags go.
func TestParseRunArgsLive(t *testing.T) {
	o, err := parseRunArgs([]string{"--live", "dev", "echo", "hi"})
	if err != nil {
		t.Fatal(err)
	}
	if !o.live || o.device != "dev" || len(o.argv) != 2 {
		t.Fatalf("parsed = %+v, want live with device dev and argv [echo hi]", o)
	}
	o, err = parseRunArgs([]string{"dev", "echo", "hi", "--live"})
	if err != nil {
		t.Fatal(err)
	}
	// A flag after the argv has started is argv, not a flag: --live
	// there is a literal argument to echo, not the live switch.
	if o.live {
		t.Fatalf("parsed = %+v, want --live after argv to stay literal", o)
	}
}

func TestMapRunExitCode(t *testing.T) {
	resp := func(code int32, json string) *nexusv1.ExecResponse {
		return &nexusv1.ExecResponse{ExitCode: code, Json: json}
	}
	cases := []struct {
		name string
		resp *nexusv1.ExecResponse
		want int
	}{
		{"zero", resp(0, `{}`), 0},
		{"exit 3", resp(3, `{}`), 3},
		{"timeout -1", resp(-1, `{"timeout":true}`), 124},
		{"plain -1", resp(-1, `{}`), 1},
		{"-1 malformed json", resp(-1, `not json`), 1},
	}
	for _, tc := range cases {
		if got := mapRunExitCode(tc.resp); got != tc.want {
			t.Errorf("%s: mapRunExitCode = %d, want %d", tc.name, got, tc.want)
		}
	}
}
