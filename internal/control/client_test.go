package control

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
)

// TestDialLocalErrors: DialLocal never returns a nil client or a panic —
// each missing piece of daemon state gets an explicit error naming the
// cause and the fix.
func TestDialLocalErrors(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NEXUS_HOME", dir)

	_, err := DialLocal()
	if err == nil || !strings.Contains(err.Error(), "daemon is not running") {
		t.Fatalf("no daemon.json: err = %v, want 'daemon is not running'", err)
	}
	_, err = ReadControlAddr()
	if err == nil || !strings.Contains(err.Error(), "daemon is not running") {
		t.Fatalf("ReadControlAddr no file: err = %v, want 'daemon is not running'", err)
	}

	// daemon.json exists but names no control plane (pre-M3 daemon).
	if err := os.WriteFile(filepath.Join(dir, "daemon.json"), []byte(`{"pid":1,"listen_addr":":4433"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = DialLocal()
	if err == nil || !strings.Contains(err.Error(), "no control_addr") {
		t.Fatalf("no control_addr: err = %v, want 'no control_addr'", err)
	}

	// Malformed daemon.json.
	if err := os.WriteFile(filepath.Join(dir, "daemon.json"), []byte(`{oops`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = DialLocal()
	if err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("malformed daemon.json: err = %v, want 'malformed'", err)
	}
}

// TestDialLocalSuccess: with a live loopback server and a daemon.json
// pointing at it, DialLocal returns a working client.
func TestDialLocalSuccess(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NEXUS_HOME", dir)
	store, _ := newManagerStore(t, dir, "testnode")

	srv := New()
	srv.RegisterNode(NewNodeService(store))
	addr, err := srv.ListenLoopback(":0")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]string{"control_addr": addr})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "daemon.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := ReadControlAddr()
	if err != nil {
		t.Fatal(err)
	}
	if got != addr {
		t.Fatalf("ReadControlAddr = %q, want %q", got, addr)
	}
	client, err := DialLocal()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Node.ListDevices(context.Background(), connect.NewRequest(&nexusv1.ListDevicesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Msg.GetDevices()) != 1 {
		t.Fatalf("ListDevices via DialLocal = %d devices, want 1", len(resp.Msg.GetDevices()))
	}
}
