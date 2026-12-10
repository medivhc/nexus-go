package control

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
	wantNames := []string{"state-dir", "identity", "roster", "root-key", "recovery", "listener", "startup", "tun", "controller", "relay-counters", "peer-dial", "clock"}
	if len(names) != len(wantNames) {
		t.Fatalf("streamed %d checks %v, want %d %v", len(names), names, len(wantNames), wantNames)
	}
	for i, w := range wantNames {
		if names[i] != w {
			t.Fatalf("check #%d = %q, want %q (full order %v)", i, names[i], w, names)
		}
	}
	// No daemon.json in the temp dir (listener warns, startup warns,
	// tun warns, controller warns), the fresh manager store has never
	// had its recovery code verified (recovery warns) and no
	// transport (peer-dial warns); relay-counters passes (no activity
	// yet); everything else passes.
	wantStatuses := []string{"pass", "pass", "pass", "pass", "warn", "warn", "warn", "warn", "warn", "pass", "warn", "pass"}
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
	if resp.Msg.GetSummary() != "6 passed, 6 warning, 0 failed" {
		t.Fatalf("GetReport summary = %q, want %q", resp.Msg.GetSummary(), "6 passed, 6 warning, 0 failed")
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

// addOnlinePeer signs a roster device into the store so the peer-dial
// check has something to dial. The device is online with one address.
func addOnlinePeer(t *testing.T, store *identity.FileStore, name string) {
	t.Helper()
	root, err := store.Root()
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dev := core.Device{
		PeerID:  id,
		Name:    core.NodeID(name),
		Version: "0.1.0",
		Addrs:   []netip.AddrPort{netip.MustParseAddrPort("10.144.144.66:4433")},
		Caps:    core.CapabilitySet{"relay": "1"},
		Online:  true,
	}
	sig, err := identity.SignDevice(root, dev)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddDevice(dev, sig); err != nil {
		t.Fatal(err)
	}
}

// slowCountingTransport counts Dial calls and fails each one after a
// delay, so concurrent GetReport callers overlap in a single run.
type slowCountingTransport struct {
	dials atomic.Int32
	delay time.Duration
}

func (c *slowCountingTransport) Dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (transport.Conn, error) {
	c.dials.Add(1)
	select {
	case <-time.After(c.delay):
		return nil, errors.New("boom")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *slowCountingTransport) Listen(addr netip.AddrPort) error { return nil }
func (c *slowCountingTransport) Accept(ctx context.Context) (transport.Conn, error) {
	return nil, errors.New("not implemented")
}
func (c *slowCountingTransport) Close() error { return nil }

// TestDoctorServiceGetReportSingleFlight: N concurrent GetReport calls
// share one Runner run (same checked_at, one dial), and a repeat call
// inside the 60s cache window does not re-run at all.
func TestDoctorServiceGetReportSingleFlight(t *testing.T) {
	dir := t.TempDir()
	store, _ := newManagerStore(t, dir, "mgrnode")
	addOnlinePeer(t, store, "nu-sh-1217")
	tr := &slowCountingTransport{delay: 500 * time.Millisecond}
	runner, err := doctor.NewRunner(doctor.Options{
		HomeDir:   dir,
		Store:     store,
		Transport: tr,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := testDoctorServer(t, runner)

	const callers = 8
	type result struct {
		checkedAt int64
		err       error
	}
	results := make([]result, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, err := client.GetReport(context.Background(), connect.NewRequest(&nexusv1.GetReportRequest{}))
			if err != nil {
				results[i].err = err
				return
			}
			results[i].checkedAt = resp.Msg.GetCheckedAtUnix()
		}(i)
	}
	wg.Wait()
	for i, r := range results {
		if r.err != nil {
			t.Fatalf("GetReport #%d: %v", i, r.err)
		}
		if r.checkedAt != results[0].checkedAt {
			t.Fatalf("GetReport #%d checked_at = %d, want %d (same single-flight run)", i, r.checkedAt, results[0].checkedAt)
		}
	}
	if got := tr.dials.Load(); got != 1 {
		t.Fatalf("concurrent GetReport dialled %d times, want 1 (one shared run)", got)
	}

	// Repeat inside the 60s window: served from cache, no new run.
	resp, err := client.GetReport(context.Background(), connect.NewRequest(&nexusv1.GetReportRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Msg.GetCheckedAtUnix() != results[0].checkedAt {
		t.Fatalf("cached GetReport checked_at = %d, want %d", resp.Msg.GetCheckedAtUnix(), results[0].checkedAt)
	}
	if got := tr.dials.Load(); got != 1 {
		t.Fatalf("cached GetReport dialled %d times, want 1 (no re-run inside 60s)", got)
	}
}

// gatedCountingTransport blocks Dial until release is closed, so a
// test can hold a run in flight while a second caller waits on it.
// started closes on the first Dial entry: tests wait on it instead of
// sleeping a fixed interval (a sleep is load-sensitive — under -race
// plus parallel load the leader may not have reached Dial yet, and
// the waiter would wrongly become the leader).
type gatedCountingTransport struct {
	dials   atomic.Int32
	release chan struct{}
	started chan struct{}
}

func (c *gatedCountingTransport) Dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (transport.Conn, error) {
	if c.dials.Add(1) == 1 {
		close(c.started)
	}
	select {
	case <-c.release:
		return nil, errors.New("boom")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *gatedCountingTransport) Listen(addr netip.AddrPort) error { return nil }
func (c *gatedCountingTransport) Accept(ctx context.Context) (transport.Conn, error) {
	return nil, errors.New("not implemented")
}
func (c *gatedCountingTransport) Close() error { return nil }

// TestDoctorServiceGetReportWaiterCancelled: a waiter whose context is
// cancelled while a run is in flight gets its context error instead
// of waiting forever; the leader still completes and caches.
func TestDoctorServiceGetReportWaiterCancelled(t *testing.T) {
	dir := t.TempDir()
	store, _ := newManagerStore(t, dir, "mgrnode")
	addOnlinePeer(t, store, "nu-sh-1217")
	tr := &gatedCountingTransport{release: make(chan struct{}), started: make(chan struct{})}
	runner, err := doctor.NewRunner(doctor.Options{
		HomeDir:   dir,
		Store:     store,
		Transport: tr,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := testDoctorServer(t, runner)

	leaderDone := make(chan struct {
		checkedAt int64
		err       error
	}, 1)
	go func() {
		resp, err := client.GetReport(context.Background(), connect.NewRequest(&nexusv1.GetReportRequest{}))
		if err != nil {
			leaderDone <- struct {
				checkedAt int64
				err       error
			}{0, err}
			return
		}
		leaderDone <- struct {
			checkedAt int64
			err       error
		}{resp.Msg.GetCheckedAtUnix(), nil}
	}()
	// Wait until the leader's run is actually blocked in Dial (not a
	// fixed sleep: under load the leader may not have started yet).
	select {
	case <-tr.started:
	case <-time.After(10 * time.Second):
		t.Fatal("leader's run did not reach Dial within 10s")
	}

	waitCtx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err = client.GetReport(waitCtx, connect.NewRequest(&nexusv1.GetReportRequest{}))
	if err == nil {
		t.Fatal("waiter with a cancelled context got no error, want a context error")
	}

	close(tr.release)
	leader := <-leaderDone
	if leader.err != nil {
		t.Fatalf("leader GetReport: %v", leader.err)
	}
	if got := tr.dials.Load(); got != 1 {
		t.Fatalf("leader + waiter dialled %d times, want 1", got)
	}
	// The leader's report is cached: a fresh call reuses it.
	resp, err := client.GetReport(context.Background(), connect.NewRequest(&nexusv1.GetReportRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Msg.GetCheckedAtUnix() != leader.checkedAt {
		t.Fatalf("cached GetReport checked_at = %d, want %d", resp.Msg.GetCheckedAtUnix(), leader.checkedAt)
	}
	if got := tr.dials.Load(); got != 1 {
		t.Fatalf("cached GetReport dialled %d times, want 1", got)
	}
}

// TestDoctorServiceGetReportCacheExpires: a cached report older than
// the 60s TTL is re-run instead of served.
func TestDoctorServiceGetReportCacheExpires(t *testing.T) {
	dir := t.TempDir()
	store, _ := newManagerStore(t, dir, "mgrnode")
	addOnlinePeer(t, store, "nu-sh-1217")
	stale := time.Now().Add(-61 * time.Second)
	tr := &countingTransport{}
	runner, err := doctor.NewRunner(doctor.Options{
		HomeDir:   dir,
		Store:     store,
		Transport: tr,
		Now:       func() time.Time { return stale },
	})
	if err != nil {
		t.Fatal(err)
	}
	client := testDoctorServer(t, runner)

	// Every report this runner stamps is already older than the TTL,
	// so each call must re-run instead of serving the cache. (The
	// frozen clock stamps both runs identically, so dials — not
	// checked_at — prove the re-run.)
	for i := 0; i < 2; i++ {
		if _, err := client.GetReport(context.Background(), connect.NewRequest(&nexusv1.GetReportRequest{})); err != nil {
			t.Fatal(err)
		}
	}
	if tr.dials != 2 {
		t.Fatalf("two GetReport calls with a stale cache dialled %d times, want 2 (one run each)", tr.dials)
	}
}
