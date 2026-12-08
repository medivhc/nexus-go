package control

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/doctor"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/transport"
)

// testDoctorServer mounts only the DoctorService on an httptest server
// (via the control Server's h2c handler) and returns a client for it.
func testDoctorServer(t *testing.T, runner *doctor.Runner) nexusv1connect.DoctorServiceClient {
	t.Helper()
	srv := New()
	srv.RegisterDoctor(NewDoctorService(runner))
	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(httpSrv.Close)
	return nexusv1connect.NewDoctorServiceClient(httpSrv.Client(), httpSrv.URL)
}

// testDoctorRunner builds a Runner over a fresh manager store in dir
// with no transport: peer-dial warns instead of dialling, so the check
// set is deterministic and needs no network.
func testDoctorRunner(t *testing.T, dir string) (*doctor.Runner, *identity.FileStore) {
	t.Helper()
	store, _ := newManagerStore(t, dir, "mgrnode")
	runner, err := doctor.NewRunner(doctor.Options{
		HomeDir:   dir,
		Store:     store,
		Transport: nil,
	})
	if err != nil {
		t.Fatalf("doctor.NewRunner: %v", err)
	}
	return runner, store
}

// TestDoctorServiceRunChecksStreamsInOrder: RunChecks streams one
// event per check, in the same order `nexus doctor` prints them.
func TestDoctorServiceRunChecksStreamsInOrder(t *testing.T) {
	dir := t.TempDir()
	runner, _ := testDoctorRunner(t, dir)
	client := testDoctorServer(t, runner)

	stream, err := client.RunChecks(context.Background(), connect.NewRequest(&nexusv1.RunChecksRequest{IncludeRemote: true}))
	if err != nil {
		t.Fatal(err)
	}
	var names, statuses []string
	for stream.Receive() {
		ev := stream.Msg().GetCheck()
		names = append(names, ev.GetName())
		statuses = append(statuses, ev.GetStatus())
	}
	if err := stream.Err(); err != nil {
		t.Fatalf("stream.Err: %v", err)
	}
	wantNames := []string{"state-dir", "identity", "roster", "root-key", "listener", "peer-dial", "clock"}
	if len(names) != len(wantNames) {
		t.Fatalf("streamed %d checks %v, want %d %v", len(names), names, len(wantNames), wantNames)
	}
	for i, w := range wantNames {
		if names[i] != w {
			t.Fatalf("check #%d = %q, want %q (full order %v)", i, names[i], w, names)
		}
	}
	// No daemon.json in the temp dir (listener warns) and no transport
	// (peer-dial warns); everything else passes.
	wantStatuses := []string{"pass", "pass", "pass", "pass", "warn", "warn", "pass"}
	for i, w := range wantStatuses {
		if statuses[i] != w {
			t.Fatalf("check %q status = %q, want %q", names[i], statuses[i], w)
		}
	}
}

// TestDoctorServiceGetReportMatchesCLI: GetReport returns exactly what
// the same Runner produces when run directly (the `nexus doctor`
// path), so the console and the CLI cannot disagree.
func TestDoctorServiceGetReportMatchesCLI(t *testing.T) {
	dir := t.TempDir()
	runner, _ := testDoctorRunner(t, dir)
	client := testDoctorServer(t, runner)

	// GetReport with no prior RunChecks runs the checks once.
	resp, err := client.GetReport(context.Background(), connect.NewRequest(&nexusv1.GetReportRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Msg.GetSummary() != "5 passed, 2 warning, 0 failed" {
		t.Fatalf("GetReport summary = %q, want %q", resp.Msg.GetSummary(), "5 passed, 2 warning, 0 failed")
	}
	if resp.Msg.GetCheckedAtUnix() <= 0 {
		t.Fatalf("GetReport checked_at_unix = %d, want > 0", resp.Msg.GetCheckedAtUnix())
	}
	direct := runner.Run(context.Background(), nil)
	got := resp.Msg.GetChecks()
	if len(got) != len(direct.Checks) {
		t.Fatalf("GetReport returned %d checks, direct run %d", len(got), len(direct.Checks))
	}
	for i, c := range direct.Checks {
		if got[i].GetName() != c.Name || got[i].GetStatus() != string(c.Status) ||
			got[i].GetDetail() != c.Detail || got[i].GetHint() != c.Hint {
			t.Fatalf("check #%d mismatch: service %+v vs direct %+v", i, got[i], c)
		}
	}

	// A second GetReport returns the cached report (same content).
	resp2, err := client.GetReport(context.Background(), connect.NewRequest(&nexusv1.GetReportRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if resp2.Msg.GetSummary() != resp.Msg.GetSummary() || len(resp2.Msg.GetChecks()) != len(got) {
		t.Fatalf("second GetReport differs: %+v vs %+v", resp2.Msg, resp.Msg)
	}
}

// countingTransport records Dial calls and always fails them.
type countingTransport struct {
	dials int
}

func (c *countingTransport) Dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (transport.Conn, error) {
	c.dials++
	return nil, errors.New("boom")
}
func (c *countingTransport) Listen(addr netip.AddrPort) error { return nil }
func (c *countingTransport) Accept(ctx context.Context) (transport.Conn, error) {
	return nil, errors.New("not implemented")
}
func (c *countingTransport) Close() error { return nil }

// TestDoctorServiceIncludeRemote: include_remote=false skips the
// peer-dial checks and never dials; true dials the online peer.
func TestDoctorServiceIncludeRemote(t *testing.T) {
	dir := t.TempDir()
	store, _ := newManagerStore(t, dir, "mgrnode")
	root, err := store.Root()
	if err != nil {
		t.Fatal(err)
	}
	nuID, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	nu := core.Device{
		PeerID:  nuID,
		Name:    "nu-sh-1217",
		Version: "0.1.0",
		Addrs:   []netip.AddrPort{netip.MustParseAddrPort("10.144.144.66:4433")},
		Caps:    core.CapabilitySet{"relay": "1"},
		Online:  true,
	}
	sig, err := identity.SignDevice(root, nu)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddDevice(nu, sig); err != nil {
		t.Fatal(err)
	}
	tr := &countingTransport{}
	runner, err := doctor.NewRunner(doctor.Options{
		HomeDir:   dir,
		Store:     store,
		Transport: tr,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := testDoctorServer(t, runner)

	stream, err := client.RunChecks(context.Background(), connect.NewRequest(&nexusv1.RunChecksRequest{IncludeRemote: false}))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for stream.Receive() {
		names = append(names, stream.Msg().GetCheck().GetName())
	}
	if err := stream.Err(); err != nil {
		t.Fatalf("stream.Err: %v", err)
	}
	for _, n := range names {
		if strings.HasPrefix(n, "peer-dial") {
			t.Fatalf("include_remote=false streamed %q, want no peer-dial check", n)
		}
	}
	if tr.dials != 0 {
		t.Fatalf("include_remote=false dialled %d times, want 0", tr.dials)
	}

	stream, err = client.RunChecks(context.Background(), connect.NewRequest(&nexusv1.RunChecksRequest{IncludeRemote: true}))
	if err != nil {
		t.Fatal(err)
	}
	var peerDial string
	for stream.Receive() {
		if n := stream.Msg().GetCheck().GetName(); strings.HasPrefix(n, "peer-dial") {
			peerDial = n
		}
	}
	if err := stream.Err(); err != nil && err != io.EOF {
		t.Fatalf("stream.Err: %v", err)
	}
	if peerDial != "peer-dial/nu-sh-1217" {
		t.Fatalf("include_remote=true streamed peer check %q, want peer-dial/nu-sh-1217", peerDial)
	}
	if tr.dials != 1 {
		t.Fatalf("include_remote=true dialled %d times, want 1", tr.dials)
	}
}

// TestDoctorServiceOverQUICNeedsNoToken: the QUIC face serves
// DoctorService without any loopback token — the R158 token is a
// loopback-only credential, and the token is never sent over QUIC.
func TestDoctorServiceOverQUICNeedsNoToken(t *testing.T) {
	dir := t.TempDir()
	store, self := newManagerStore(t, dir, "mgrnode")
	runner, err := doctor.NewRunner(doctor.Options{
		HomeDir:   dir,
		Store:     store,
		Transport: nil,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctrlSrv := New()
	ctrlSrv.SetLoopbackToken("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	ctrlSrv.RegisterDoctor(NewDoctorService(runner))
	var httpCalls int
	clientConn, relaySrv := newBridgePeer(t, store, self, self, func(s relay.Stream) {
		httpCalls++
		ctrlSrv.ServeStream(s)
	}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = relaySrv.Serve(ctx) }()

	stream, err := clientConn.OpenStream(transport.StreamControl)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write([]byte{byte(transport.StreamControl)}); err != nil {
		t.Fatal(err)
	}
	client := NewClient("http://quic-stream", &http.Client{Transport: &pipeRoundTripper{conn: stream}})
	resp, err := client.Doctor.GetReport(ctx, connect.NewRequest(&nexusv1.GetReportRequest{}))
	if err != nil {
		t.Fatalf("GetReport over QUIC without token: %v", err)
	}
	if len(resp.Msg.GetChecks()) == 0 {
		t.Fatal("GetReport over QUIC returned no checks")
	}
	if httpCalls != 1 {
		t.Fatalf("ControlHTTP called %d times, want 1", httpCalls)
	}
	_ = stream.Close()
}
