package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/identity"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

// captureStdout runs f with os.Stdout redirected to a pipe and returns
// what f printed.
func captureStdout(t *testing.T, f func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	f()
	w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// fakeDoctorService is a DoctorService backed by canned CheckEvents.
// It records the IncludeRemote flag of the RunChecks request so tests
// can verify the CLI forwards it.
type fakeDoctorService struct {
	events        []*nexusv1.CheckEvent
	includeRemote *bool
	// remotePeer records the peer a RunRemoteChecks request named.
	remotePeer *string
}

func (f *fakeDoctorService) RunChecks(_ context.Context, req *connect.Request[nexusv1.RunChecksRequest], stream *connect.ServerStream[nexusv1.RunChecksResponse]) error {
	if f.includeRemote != nil {
		*f.includeRemote = req.Msg.GetIncludeRemote()
	}
	for _, ev := range f.events {
		if err := stream.Send(&nexusv1.RunChecksResponse{Check: ev}); err != nil {
			return err
		}
	}
	return nil
}

// RunRemoteChecks streams the same canned events: the CLI path is
// identical for local and remote runs, only the RPC differs.
func (f *fakeDoctorService) RunRemoteChecks(_ context.Context, req *connect.Request[nexusv1.RunRemoteChecksRequest], stream *connect.ServerStream[nexusv1.RunRemoteChecksResponse]) error {
	if f.remotePeer != nil {
		*f.remotePeer = req.Msg.GetPeer()
	}
	for _, ev := range f.events {
		if err := stream.Send(&nexusv1.RunRemoteChecksResponse{Check: ev}); err != nil {
			return err
		}
	}
	return nil
}

func (f *fakeDoctorService) GetReport(_ context.Context, _ *connect.Request[nexusv1.GetReportRequest]) (*connect.Response[nexusv1.GetReportResponse], error) {
	return connect.NewResponse(&nexusv1.GetReportResponse{Checks: f.events, Summary: "fake report"}), nil
}

// startFakeDoctorHome serves svc on a loopback h2c listener (the same
// shape as the daemon's control plane) and points a temp NEXUS_HOME
// at it via daemon.json. A nil svc mounts nothing: the server answers
// 404, which is how a daemon predating DoctorService behaves.
func startFakeDoctorHome(t *testing.T, svc nexusv1connect.DoctorServiceHandler) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("NEXUS_HOME", home)
	mux := http.NewServeMux()
	if svc != nil {
		pattern, handler := nexusv1connect.NewDoctorServiceHandler(svc)
		mux.Handle(pattern, handler)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h2c.NewHandler(mux, &http2.Server{})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	raw, err := json.Marshal(map[string]string{"control_addr": ln.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "daemon.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return home
}

func fakeEvent(name, status, detail, hint string) *nexusv1.CheckEvent {
	return &nexusv1.CheckEvent{Name: name, Status: status, Detail: detail, Hint: hint}
}

// writeDoctorHome builds a temp NEXUS_HOME, optionally initialised as
// a manager (identity.key + root.json + roster.json in the real M2
// format). Kept for other command tests that need a real local store.
func writeDoctorHome(t *testing.T, withIdentity bool) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("NEXUS_HOME", home)
	if withIdentity {
		store, err := identity.Open(home)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.InitAsManager(); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

func parseDoctorJSON(t *testing.T, out string) struct {
	Checks []struct {
		Name   string `json:"name"`
		Status string `json:"status"`
		Detail string `json:"detail"`
		Hint   string `json:"hint"`
	} `json:"checks"`
	Summary string `json:"summary"`
	Passed  int    `json:"passed"`
	Warned  int    `json:"warned"`
	Failed  int    `json:"failed"`
} {
	t.Helper()
	var report struct {
		Checks []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
			Detail string `json:"detail"`
			Hint   string `json:"hint"`
		} `json:"checks"`
		Summary string `json:"summary"`
		Passed  int    `json:"passed"`
		Warned  int    `json:"warned"`
		Failed  int    `json:"failed"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("JSON output unparseable: %v\n%s", err, out)
	}
	return report
}

func TestDoctorHelp(t *testing.T) {
	out := captureStdout(t, func() {
		if err := runDoctor([]string{"--help"}); err != nil {
			t.Fatalf("runDoctor --help returned error: %v", err)
		}
	})
	if !strings.Contains(out, "nexus doctor") || !strings.Contains(out, "--json") {
		t.Fatalf("help output missing expected text:\n%s", out)
	}
}

func TestDoctorHumanOutputAndExitCode(t *testing.T) {
	startFakeDoctorHome(t, &fakeDoctorService{events: []*nexusv1.CheckEvent{
		fakeEvent("identity", "pass", "identity key present (peer ab12…)", ""),
		fakeEvent("listener", "warn", "daemon status file daemon.json not found", "start the daemon"),
		fakeEvent("root-key", "fail", "root public key missing", "run `nexus join <code>` to fetch the network root key"),
	}})
	var runErr error
	out := captureStdout(t, func() { runErr = runDoctor(nil) })
	if runErr == nil {
		t.Fatal("expected error for failing checks, got nil")
	}
	for _, want := range []string{"✓ identity", "! listener", "✗ root-key", "→ run `nexus join", "doctor: 1 passed, 1 warning, 1 failed"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
}

func TestDoctorJSONOutput(t *testing.T) {
	startFakeDoctorHome(t, &fakeDoctorService{events: []*nexusv1.CheckEvent{
		fakeEvent("identity", "pass", "identity key present (peer ab12…)", ""),
		fakeEvent("roster", "warn", "roster is empty", "run `nexus join <code>` to join a network"),
	}})
	var runErr error
	out := captureStdout(t, func() { runErr = runDoctor([]string{"--json"}) })
	if runErr != nil {
		t.Fatalf("runDoctor --json returned error: %v\n%s", runErr, out)
	}
	report := parseDoctorJSON(t, out)
	if len(report.Checks) != 2 || report.Summary == "" {
		t.Fatalf("empty report: %+v", report)
	}
	if report.Passed != 1 || report.Warned != 1 || report.Failed != 0 {
		t.Fatalf("counts = %d/%d/%d, want 1/1/0", report.Passed, report.Warned, report.Failed)
	}
	if report.Summary != "1 passed, 1 warning, 0 failed" {
		t.Fatalf("summary = %q", report.Summary)
	}
	for _, c := range report.Checks {
		if c.Status != "pass" && c.Status != "warn" && c.Status != "fail" {
			t.Fatalf("check %q has unknown status %q", c.Name, c.Status)
		}
	}

	// With a failing check the JSON is still printed, and the
	// command still fails (exit 1): machine-readable does not mean
	// success.
	startFakeDoctorHome(t, &fakeDoctorService{events: []*nexusv1.CheckEvent{
		fakeEvent("root-key", "fail", "root public key missing", "run `nexus join <code>`"),
	}})
	out = captureStdout(t, func() { runErr = runDoctor([]string{"--json"}) })
	if runErr == nil {
		t.Fatal("expected error for failing checks in --json mode, got nil")
	}
	report = parseDoctorJSON(t, out)
	if report.Failed != 1 || report.Checks[0].Hint == "" {
		t.Fatalf("failing JSON report unexpected: %+v", report)
	}
}

func TestDoctorUnexpectedArg(t *testing.T) {
	startFakeDoctorHome(t, &fakeDoctorService{events: nil})
	if err := runDoctor([]string{"bogus"}); err == nil {
		t.Fatal("expected error for unexpected argument")
	}
}

// TestDoctorServiceMissing: a daemon whose mux has no DoctorService
// (the pre-I3 shape) must produce an honest error naming the missing
// service and the fix — never a fake report, never a bare code.
func TestDoctorServiceMissing(t *testing.T) {
	startFakeDoctorHome(t, nil)
	if err := runDoctor(nil); err == nil {
		t.Fatal("expected error for missing DoctorService, got nil")
	} else if !strings.Contains(err.Error(), "DoctorService") || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("error = %v, want it to name DoctorService and a newer daemon", err)
	}
	if err := runDoctor([]string{"--json"}); err == nil {
		t.Fatal("expected error for missing DoctorService in --json mode, got nil")
	}
}

// TestDoctorNoDaemon: with no daemon.json the error says to start the
// daemon (DialLocal's message, not a DoctorService invention).
func TestDoctorNoDaemon(t *testing.T) {
	t.Setenv("NEXUS_HOME", t.TempDir())
	if err := runDoctor(nil); err == nil {
		t.Fatal("expected error with no daemon, got nil")
	} else if !strings.Contains(err.Error(), "daemon is not running") {
		t.Fatalf("error = %v, want 'daemon is not running'", err)
	}
}

// TestDoctorIncludeRemoteFlag: the CLI forwards --include-remote to
// RunChecks (default true).
func TestDoctorIncludeRemoteFlag(t *testing.T) {
	var got bool
	svc := &fakeDoctorService{events: nil, includeRemote: &got}
	startFakeDoctorHome(t, svc)
	if err := runDoctor(nil); err != nil {
		t.Fatalf("runDoctor: %v", err)
	}
	if !got {
		t.Fatal("RunChecks saw include_remote=false, want the default true")
	}
	startFakeDoctorHome(t, svc)
	if err := runDoctor([]string{"--include-remote=false"}); err != nil {
		t.Fatalf("runDoctor --include-remote=false: %v", err)
	}
	if got {
		t.Fatal("RunChecks saw include_remote=true after --include-remote=false")
	}
}

// TestDoctorDeviceFlag (P4): --device routes to RunRemoteChecks with
// the peer name, and the streamed events render exactly like a local
// run.
func TestDoctorDeviceFlag(t *testing.T) {
	var gotPeer string
	svc := &fakeDoctorService{events: []*nexusv1.CheckEvent{
		fakeEvent("listener", "pass", "listening on 10.144.144.4:4433", ""),
	}, remotePeer: &gotPeer}
	startFakeDoctorHome(t, svc)
	var runErr error
	out := captureStdout(t, func() { runErr = runDoctor([]string{"--device", "xc"}) })
	if runErr != nil {
		t.Fatalf("runDoctor --device xc: %v", runErr)
	}
	if gotPeer != "xc" {
		t.Fatalf("RunRemoteChecks saw peer %q, want \"xc\"", gotPeer)
	}
	if !strings.Contains(out, "✓ listener") || !strings.Contains(out, "10.144.144.4:4433") {
		t.Fatalf("output %q, want the remote check rendered", out)
	}
}
func TestDoctorUnknownStatus(t *testing.T) {
	startFakeDoctorHome(t, &fakeDoctorService{events: []*nexusv1.CheckEvent{
		fakeEvent("weird", "bogus", "something odd", ""),
	}})
	var runErr error
	out := captureStdout(t, func() { runErr = runDoctor([]string{"--json"}) })
	if runErr == nil {
		t.Fatal("expected error for unknown check status, got nil")
	}
	report := parseDoctorJSON(t, out)
	if len(report.Checks) != 1 || report.Checks[0].Status != "fail" {
		t.Fatalf("unknown status not mapped to fail: %+v", report)
	}
	if !strings.Contains(report.Checks[0].Hint, "upgrade") {
		t.Fatalf("unknown-status hint = %q, want an upgrade hint", report.Checks[0].Hint)
	}
}
