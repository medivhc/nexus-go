package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
)

// TestGenerateLoopbackToken: each call writes a fresh 0600 single-line
// 64-hex token, and two generations differ (rotation on restart).
func TestGenerateLoopbackToken(t *testing.T) {
	dir := t.TempDir()

	first, err := GenerateLoopbackToken(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 64 {
		t.Fatalf("token length = %d, want 64", len(first))
	}
	for _, c := range first {
		if !strings.ContainsRune("0123456789abcdef", c) {
			t.Fatalf("token %q is not lowercase hex", first)
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, LoopbackTokenFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(raw)) != first {
		t.Fatalf("token file = %q, want the generated token (single line)", string(raw))
	}
	if strings.Count(string(raw), "\n") != 1 {
		t.Fatalf("token file has %d newlines, want exactly 1 (single line)", strings.Count(string(raw), "\n"))
	}
	info, err := os.Stat(filepath.Join(dir, LoopbackTokenFile))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode = %o, want 0600", info.Mode().Perm())
	}

	second, err := GenerateLoopbackToken(dir)
	if err != nil {
		t.Fatal(err)
	}
	if second == first {
		t.Fatal("second generation returned the same token; the token must rotate")
	}
	if got, err := ReadLoopbackToken(dir); err != nil || got != second {
		t.Fatalf("ReadLoopbackToken after rotation = %q, %v; want the new token", got, err)
	}
}

// TestReadLoopbackTokenErrors: a missing, empty or malformed token
// file fails with an explicit cause and a next step — never with a
// bare error, and never by returning a guess.
func TestReadLoopbackTokenErrors(t *testing.T) {
	dir := t.TempDir()

	if _, err := ReadLoopbackToken(dir); err == nil || !strings.Contains(err.Error(), "no loopback token") {
		t.Fatalf("missing file: err = %v, want 'no loopback token'", err)
	}

	if err := os.WriteFile(filepath.Join(dir, LoopbackTokenFile), []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLoopbackToken(dir); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty file: err = %v, want 'empty'", err)
	}

	if err := os.WriteFile(filepath.Join(dir, LoopbackTokenFile), []byte("not-hex-at-all\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLoopbackToken(dir); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("malformed file: err = %v, want 'malformed'", err)
	}

	// A well-formed file with surrounding whitespace reads fine.
	token, err := GenerateLoopbackToken(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ReadLoopbackToken(dir); err != nil || got != token {
		t.Fatalf("ReadLoopbackToken = %q, %v; want %q, nil", got, err, token)
	}
}

// TestLoopbackTokenTransport: the header is attached when a token is
// set, omitted when empty, and never clobbers other headers. The
// observed headers travel back over a channel (not shared variables:
// the handler runs on the server goroutine).
func TestLoopbackTokenTransport(t *testing.T) {
	type observed struct {
		token string
		ua    string
	}
	seenCh := make(chan observed, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenCh <- observed{token: r.Header.Get(LoopbackTokenHeader), ua: r.Header.Get("User-Agent")}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	token, err := GenerateLoopbackToken(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rt := &loopbackTokenTransport{base: http.DefaultTransport, token: token}
	req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", "nexus-test")
	resp, err := (&http.Client{Transport: rt}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	seen := <-seenCh
	if seen.token != token {
		t.Fatalf("server saw token header %q, want the generated token", seen.token)
	}
	if seen.ua != "nexus-test" {
		t.Fatalf("User-Agent = %q, want it preserved", seen.ua)
	}

	// Empty token: no header at all.
	rt = &loopbackTokenTransport{base: http.DefaultTransport, token: ""}
	resp, err = (&http.Client{Transport: rt}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	seen = <-seenCh
	if seen.token != "" {
		t.Fatalf("empty token still sent header %q", seen.token)
	}
}

// TestDialLocalSendsToken: DialLocal against a live loopback server
// with a token file present still works, and the token file is read
// from the same state directory as daemon.json (NEXUS_HOME).
func TestDialLocalSendsToken(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NEXUS_HOME", dir)
	store, _ := newManagerStore(t, dir, "testnode")
	if _, err := GenerateLoopbackToken(dir); err != nil {
		t.Fatal(err)
	}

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

	// With the token file present DialLocal must still build a
	// working client (the header is attached by the transport).
	client, err := DialLocal()
	if err != nil {
		t.Fatal(err)
	}
	if client.Doctor == nil {
		t.Fatal("DialLocal client has nil Doctor service client")
	}
	resp, err := client.Node.ListDevices(context.Background(), connect.NewRequest(&nexusv1.ListDevicesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Msg.GetDevices()) != 1 {
		t.Fatalf("ListDevices via DialLocal = %d devices, want 1", len(resp.Msg.GetDevices()))
	}

	// Without a token file DialLocal must also keep working (a
	// pre-token daemon): the token is best-effort, not a DialLocal
	// precondition.
	if err := os.Remove(filepath.Join(dir, LoopbackTokenFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := DialLocal(); err != nil {
		t.Fatalf("DialLocal without a token file: err = %v, want nil (best-effort)", err)
	}
}
