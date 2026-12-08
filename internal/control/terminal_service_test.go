package control

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/terminal"
)

type stubRoster struct{}

func (stubRoster) LookupName(name core.NodeID) (core.Device, bool) { return core.Device{}, false }
func (stubRoster) LookupPeer(peer core.PeerID) (core.Device, bool) { return core.Device{}, false }
func (stubRoster) IsRevoked(peer core.PeerID) bool                 { return false }

func testTerminalClient(t *testing.T) (nexusv1connect.TerminalServiceClient, *terminal.Manager) {
	t.Helper()
	var self core.PeerID
	self[0] = 1
	// The stub roster knows no devices by name, so the empty device
	// (self) is the only resolvable target.
	mgr := terminal.NewManager(t.TempDir(), "alpha", self, stubRoster{}, terminal.NewLocalExecutor(), nil)
	svc := NewTerminalService(mgr)
	mux := http.NewServeMux()
	pattern, handler := nexusv1connect.NewTerminalServiceHandler(svc)
	mux.Handle(pattern, handler)
	// Bidi streaming (Attach) needs HTTP/2: an httptest TLS server
	// negotiates it, a plain httptest server does not (505).
	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return nexusv1connect.NewTerminalServiceClient(srv.Client(), srv.URL), mgr
}

// TestServiceExec: Exec through Connect returns the three lanes plus
// the structured JSON document.
func TestServiceExec(t *testing.T) {
	client, _ := testTerminalClient(t)
	resp, err := client.Exec(context.Background(), connect.NewRequest(&nexusv1.ExecRequest{
		Device: "", Argv: []string{"sh", "-c", "echo out; echo err >&2; exit 3"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if string(resp.Msg.Stdout) != "out\n" || string(resp.Msg.Stderr) != "err\n" || resp.Msg.ExitCode != 3 {
		t.Fatalf("exec = stdout %q stderr %q code %d", resp.Msg.Stdout, resp.Msg.Stderr, resp.Msg.ExitCode)
	}
	if !strings.Contains(resp.Msg.Json, `"exit_code":3`) || !strings.Contains(resp.Msg.Json, `"argv":["sh","-c"`) {
		t.Fatalf("exec json = %s", resp.Msg.Json)
	}
}

// TestServiceExecUnknownDevice maps to NotFound.
func TestServiceExecUnknownDevice(t *testing.T) {
	client, _ := testTerminalClient(t)
	_, err := client.Exec(context.Background(), connect.NewRequest(&nexusv1.ExecRequest{
		Device: "ghost", Argv: []string{"true"},
	}))
	if err == nil {
		t.Fatal("expected an error")
	}
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (%v)", connect.CodeOf(err), err)
	}
}

// TestServiceOpenAttach: open a session, then attach and read its
// output (replay or live) through the bidi stream.
func TestServiceOpenAttach(t *testing.T) {
	client, _ := testTerminalClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	open, err := client.OpenSession(ctx, connect.NewRequest(&nexusv1.OpenSessionRequest{
		Device: "", Command: "echo hello-attach",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if open.Msg.SessionId == "" {
		t.Fatal("empty session id")
	}
	stream := client.Attach(ctx)
	if err := stream.Send(&nexusv1.AttachRequest{SessionId: open.Msg.SessionId}); err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		msg, err := stream.Receive()
		if err != nil {
			// A clean end (the session exited, the handler closed
			// the stream) is an error wrapping io.EOF in
			// connect-go, not a failure — check what we got.
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatalf("receive: %v (got %q)", err, sb.String())
		}
		sb.Write(msg.Data)
		if strings.Contains(sb.String(), "hello-attach") {
			break
		}
	}
	if !strings.Contains(sb.String(), "hello-attach") {
		t.Fatalf("attach output %q never contained hello-attach", sb.String())
	}
	_ = stream.CloseRequest()
	_ = stream.CloseResponse()
}

// TestServiceAttachUnknownSession maps to NotFound.
func TestServiceAttachUnknownSession(t *testing.T) {
	client, _ := testTerminalClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream := client.Attach(ctx)
	if err := stream.Send(&nexusv1.AttachRequest{SessionId: "sess-nope"}); err != nil {
		t.Fatal(err)
	}
	_, err := stream.Receive()
	if err == nil {
		t.Fatal("expected an error for an unknown session")
	}
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (%v)", connect.CodeOf(err), err)
	}
}

// TestServiceResizeUnknownSession maps to NotFound.
func TestServiceResizeUnknownSession(t *testing.T) {
	client, _ := testTerminalClient(t)
	_, err := client.Resize(context.Background(), connect.NewRequest(&nexusv1.ResizeRequest{
		SessionId: "sess-nope", Cols: 80, Rows: 24,
	}))
	if err == nil {
		t.Fatal("expected an error")
	}
	if connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("code = %v, want NotFound (%v)", connect.CodeOf(err), err)
	}
}
