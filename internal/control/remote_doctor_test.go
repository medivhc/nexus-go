// Remote diagnosis handler + dialer tests (P4, I4, M12).
package control

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/doctor"
)

// fakeRemoteDoctorHandler is the peer side of a remote run: it
// streams canned checks and records whether include_remote arrived.
type fakeRemoteDoctorHandler struct {
	checks        []*nexusv1.CheckEvent
	includeRemote bool
}

func (h *fakeRemoteDoctorHandler) RunChecks(_ context.Context, req *connect.Request[nexusv1.RunChecksRequest], stream *connect.ServerStream[nexusv1.RunChecksResponse]) error {
	h.includeRemote = req.Msg.GetIncludeRemote()
	for _, c := range h.checks {
		if err := stream.Send(&nexusv1.RunChecksResponse{Check: c}); err != nil {
			return err
		}
	}
	return nil
}

func (h *fakeRemoteDoctorHandler) GetReport(context.Context, *connect.Request[nexusv1.GetReportRequest]) (*connect.Response[nexusv1.GetReportResponse], error) {
	return connect.NewResponse(&nexusv1.GetReportResponse{Summary: "ok"}), nil
}

func (h *fakeRemoteDoctorHandler) RunRemoteChecks(context.Context, *connect.Request[nexusv1.RunRemoteChecksRequest], *connect.ServerStream[nexusv1.RunRemoteChecksResponse]) error {
	return connect.NewError(connect.CodeUnimplemented, errors.New("fake peer has no remote dialer"))
}

// fakeRemoteDoctor is a RemoteDoctor that returns a prebuilt client
// (or a dial error) without touching the network.
type fakeRemoteDoctor struct {
	client nexusv1connect.DoctorServiceClient
	err    error
}

func (f *fakeRemoteDoctor) DialDoctor(context.Context, string) (nexusv1connect.DoctorServiceClient, func(), error) {
	if f.err != nil {
		return nil, nil, f.err
	}
	return f.client, func() {}, nil
}

// serveLocalDoctor exposes a DoctorService handler on an httptest
// server and returns a client for it.
func serveLocalDoctor(t *testing.T, svc nexusv1connect.DoctorServiceHandler) nexusv1connect.DoctorServiceClient {
	t.Helper()
	mux := http.NewServeMux()
	path, h := nexusv1connect.NewDoctorServiceHandler(svc)
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return nexusv1connect.NewDoctorServiceClient(http.DefaultClient, srv.URL)
}

func testRunner(t *testing.T) *doctor.Runner {
	t.Helper()
	dir := t.TempDir()
	store, _ := newManagerStore(t, dir, "local")
	r, err := doctor.NewRunner(doctor.Options{HomeDir: dir, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRunRemoteChecksStreamsPeerEvents(t *testing.T) {
	peer := &fakeRemoteDoctorHandler{checks: []*nexusv1.CheckEvent{
		{Name: "listener", Status: "pass", Detail: "ok"},
		{Name: "peer-dial", Status: "warn", Detail: "one peer slow"},
	}}
	peerClient := serveLocalDoctor(t, peer)
	local := serveLocalDoctor(t, NewDoctorService(testRunner(t), WithRemoteDoctor(&fakeRemoteDoctor{client: peerClient})))

	stream, err := local.RunRemoteChecks(context.Background(), connect.NewRequest(&nexusv1.RunRemoteChecksRequest{Peer: "xc", IncludeRemote: true}))
	if err != nil {
		t.Fatalf("RunRemoteChecks: %v", err)
	}
	var got []string
	for stream.Receive() {
		got = append(got, stream.Msg().GetCheck().GetName())
	}
	if err := stream.Err(); err != nil {
		t.Fatalf("stream: %v", err)
	}
	if len(got) != 2 || got[0] != "listener" || got[1] != "peer-dial" {
		t.Fatalf("events = %v, want [listener peer-dial]", got)
	}
	if !peer.includeRemote {
		t.Fatal("include_remote was not passed through to the peer")
	}
}

func TestRunRemoteChecksDialFailureIsAnEvent(t *testing.T) {
	local := serveLocalDoctor(t, NewDoctorService(testRunner(t), WithRemoteDoctor(&fakeRemoteDoctor{err: errors.New("no route to host")})))
	stream, err := local.RunRemoteChecks(context.Background(), connect.NewRequest(&nexusv1.RunRemoteChecksRequest{Peer: "offline-node"}))
	if err != nil {
		t.Fatalf("RunRemoteChecks: dial failure must not be an RPC error, got %v", err)
	}
	var got []*nexusv1.CheckEvent
	for stream.Receive() {
		got = append(got, stream.Msg().GetCheck())
	}
	if err := stream.Err(); err != nil {
		t.Fatalf("stream: %v", err)
	}
	if len(got) != 1 || got[0].GetName() != "remote-dial" || got[0].GetStatus() != "fail" {
		t.Fatalf("events = %v, want one fail remote-dial event", got)
	}
	if !strings.Contains(got[0].GetDetail(), "offline-node") {
		t.Fatalf("detail %q, want the peer name in it", got[0].GetDetail())
	}
}

func TestRunRemoteChecksUnwiredIsUnimplemented(t *testing.T) {
	local := serveLocalDoctor(t, NewDoctorService(testRunner(t)))
	stream, err := local.RunRemoteChecks(context.Background(), connect.NewRequest(&nexusv1.RunRemoteChecksRequest{Peer: "xc"}))
	if err != nil {
		t.Fatalf("RunRemoteChecks call: %v", err)
	}
	// Streaming RPC errors surface on the stream, not on the call.
	for stream.Receive() {
	}
	err = stream.Err()
	if err == nil {
		t.Fatal("RunRemoteChecks with no dialer succeeded, want Unimplemented")
	}
	var cerr *connect.Error
	if !errors.As(err, &cerr) || cerr.Code() != connect.CodeUnimplemented {
		t.Fatalf("error = %v, want CodeUnimplemented", err)
	}
}

func TestRunRemoteChecksEmptyPeerIsInvalidArgument(t *testing.T) {
	peer := &fakeRemoteDoctorHandler{}
	peerClient := serveLocalDoctor(t, peer)
	local := serveLocalDoctor(t, NewDoctorService(testRunner(t), WithRemoteDoctor(&fakeRemoteDoctor{client: peerClient})))
	stream, err := local.RunRemoteChecks(context.Background(), connect.NewRequest(&nexusv1.RunRemoteChecksRequest{}))
	if err != nil {
		t.Fatalf("RunRemoteChecks call: %v", err)
	}
	for stream.Receive() {
	}
	err = stream.Err()
	if err == nil {
		t.Fatal("RunRemoteChecks with empty peer succeeded, want InvalidArgument")
	}
	var cerr *connect.Error
	if !errors.As(err, &cerr) || cerr.Code() != connect.CodeInvalidArgument {
		t.Fatalf("error = %v, want CodeInvalidArgument", err)
	}
}

// TestRemoteDoctorDialerLookup: name, full hex and unique prefix
// resolve; unknown and ambiguous inputs fail without dialling.
func TestRemoteDoctorDialerLookup(t *testing.T) {
	dir := t.TempDir()
	mgr, self := newManagerStore(t, dir, "xc")
	d := NewRemoteDoctorDialer(nil, nil, mgr)

	dev, err := d.lookup("xc")
	if err != nil {
		t.Fatalf("lookup by name: %v", err)
	}
	if dev.PeerID != self {
		t.Fatalf("lookup by name = %x, want %x", dev.PeerID, self)
	}
	fullHex := hex.EncodeToString(self[:])
	if dev, err := d.lookup(fullHex); err != nil || dev.PeerID != self {
		t.Fatalf("lookup by full hex: dev=%x err=%v", dev.PeerID, err)
	}
	if dev, err := d.lookup(fullHex[:8]); err != nil || dev.PeerID != self {
		t.Fatalf("lookup by prefix: dev=%x err=%v", dev.PeerID, err)
	}
	if _, err := d.lookup("no-such-device"); err == nil || !strings.Contains(err.Error(), "unknown device") {
		t.Fatalf("lookup unknown = %v, want an 'unknown device' error", err)
	}
}
