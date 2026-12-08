package control

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
)

// TestServerLoopbackMountsAllFourServices proves the frozen Register
// surface: NodeService (real) plus the three M4/M5 services mounted
// with unimplemented handlers all answer on the loopback listener —
// the M4/M5 handlers only have to fill in the method bodies at
// integration, the mounting is already proven here.
func TestServerLoopbackMountsAllFourServices(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NEXUS_HOME", dir)
	store, _ := newManagerStore(t, dir, "testnode")

	srv := New()
	srv.RegisterNode(NewNodeService(store))
	srv.RegisterTerminal(nexusv1connect.UnimplementedTerminalServiceHandler{})
	srv.RegisterDirectory(nexusv1connect.UnimplementedDirectoryServiceHandler{})
	srv.RegisterRouting(nexusv1connect.UnimplementedRoutingServiceHandler{})

	addr, err := srv.ListenLoopback(":0")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatalf("ListenLoopback returned %q, want a 127.0.0.1 address", addr)
	}
	// The daemon writes exactly this file; the test writes it by hand
	// so DialLocal can be exercised without starting a daemon.
	raw, err := json.Marshal(map[string]string{"control_addr": addr})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "daemon.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	client, err := DialLocal()
	if err != nil {
		t.Fatal(err)
	}
	if client.BaseURL() != "http://"+addr {
		t.Fatalf("BaseURL = %q, want %q", client.BaseURL(), "http://"+addr)
	}
	ctx := context.Background()

	// NodeService is real: the roster holds the one manager device.
	resp, err := client.Node.ListDevices(ctx, connect.NewRequest(&nexusv1.ListDevicesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Msg.GetDevices()) != 1 || resp.Msg.GetDevices()[0].GetName() != "testnode" {
		t.Fatalf("ListDevices = %+v, want one device named testnode", resp.Msg.GetDevices())
	}
	version, err := store.RosterVersion()
	if err != nil {
		t.Fatal(err)
	}
	if resp.Msg.GetRosterVersion() != version {
		t.Fatalf("roster_version = %d, want %d", resp.Msg.GetRosterVersion(), version)
	}

	// The other three mount and answer Unimplemented, not 404: the
	// path exists, the method body does not (M4/M5 fill it in).
	_, err = client.Terminal.OpenSession(ctx, connect.NewRequest(&nexusv1.OpenSessionRequest{}))
	if connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("OpenSession err = %v, want CodeUnimplemented", err)
	}
	_, err = client.Directory.ListServices(ctx, connect.NewRequest(&nexusv1.ListServicesRequest{}))
	if connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("ListServices err = %v, want CodeUnimplemented", err)
	}
	_, err = client.Routing.ListRules(ctx, connect.NewRequest(&nexusv1.ListRulesRequest{}))
	if connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("ListRules err = %v, want CodeUnimplemented", err)
	}

	// An unregistered path is a plain 404.
	httpResp, err := http.Get("http://" + addr + "/nexus.v1.NopeService/Nope")
	if err != nil {
		t.Fatal(err)
	}
	httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown path status = %d, want 404", httpResp.StatusCode)
	}
}

// TestListenLoopbackRefusesNonLoopback: the control plane must never
// listen on a reachable interface by accident.
func TestListenLoopbackRefusesNonLoopback(t *testing.T) {
	srv := New()
	for _, addr := range []string{"8.8.8.8:0", "0.0.0.0:0", "[::]:0"} {
		if _, err := srv.ListenLoopback(addr); err == nil {
			t.Fatalf("ListenLoopback(%q) succeeded, want refusal", addr)
		}
	}
}

// TestServeStreamOverPipe proves the QUIC bridge at the control layer:
// a raw HTTP/1.1 exchange written into one end of a pipe is served by
// the same mux as the loopback listener, and a second call on the same
// stream (HTTP keep-alive) works too.
func TestServeStreamOverPipe(t *testing.T) {
	dir := t.TempDir()
	store, _ := newManagerStore(t, dir, "testnode")
	srv := New()
	srv.RegisterNode(NewNodeService(store))

	serverEnd, clientEnd := net.Pipe()
	done := make(chan struct{})
	go func() {
		srv.ServeStream(serverEnd)
		close(done)
	}()

	client := NewClient("http://quic-stream", &http.Client{Transport: &pipeRoundTripper{conn: clientEnd}})
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		resp, err := client.Node.ListDevices(ctx, connect.NewRequest(&nexusv1.ListDevicesRequest{}))
		if err != nil {
			t.Fatalf("ListDevices #%d over stream: %v", i+1, err)
		}
		if len(resp.Msg.GetDevices()) != 1 || resp.Msg.GetDevices()[0].GetName() != "testnode" {
			t.Fatalf("ListDevices #%d = %+v, want one device named testnode", i+1, resp.Msg.GetDevices())
		}
	}

	// Closing the client end ends the exchange: ServeStream returns
	// instead of holding the goroutine forever.
	_ = clientEnd.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeStream did not return after the stream closed")
	}
}

// TestStreamConnDeadlineDelegation: a stream that supports deadlines
// gets them; a plain ReadWriteCloser does not fail the call.
func TestStreamConnDeadlineDelegation(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	c := newStreamConn(a, nil)
	if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("SetReadDeadline on net.Conn stream: %v", err)
	}
	if err := c.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("SetWriteDeadline on net.Conn stream: %v", err)
	}
	if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("SetDeadline on net.Conn stream: %v", err)
	}
	plain := newStreamConn(struct {
		io.Reader
		io.Writer
		io.Closer
	}{strings.NewReader(""), discardWriter{}, nopCloser{}}, nil)
	for _, f := range []func(time.Time) error{plain.SetReadDeadline, plain.SetWriteDeadline, plain.SetDeadline} {
		if err := f(time.Now()); err != nil {
			t.Fatalf("deadline on plain stream: %v, want nil (best-effort)", err)
		}
	}
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

type nopCloser struct{}

func (nopCloser) Close() error { return nil }
