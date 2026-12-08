package control

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"golang.org/x/net/http2"
)

// TestGenerateLoopbackToken: 32 random bytes, hex-encoded, unique per call.
func TestGenerateLoopbackToken(t *testing.T) {
	a, err := GenerateLoopbackToken()
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateLoopbackToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 64 || len(b) != 64 {
		t.Fatalf("token lengths = %d, %d, want 64", len(a), len(b))
	}
	if a == b {
		t.Fatal("two generated tokens are identical")
	}
	for _, c := range a {
		if !strings.ContainsRune("0123456789abcdef", c) {
			t.Fatalf("token %q is not lowercase hex", a)
		}
	}
}

// TestWriteReadLoopbackToken: round-trip, 0600 perms, removal, and the
// malformed/missing error shapes. The token value itself is never
// part of an error message.
func TestWriteReadLoopbackToken(t *testing.T) {
	dir := t.TempDir()
	token, err := GenerateLoopbackToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteLoopbackToken(dir, token); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(LoopbackTokenPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("control-token mode = %o, want 0600", info.Mode().Perm())
	}
	got, err := ReadLoopbackToken(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got != token {
		t.Fatal("read token differs from written token")
	}
	// A second write rotates the token (daemon restart semantics).
	token2, _ := GenerateLoopbackToken()
	if err := WriteLoopbackToken(dir, token2); err != nil {
		t.Fatal(err)
	}
	got, err = ReadLoopbackToken(dir)
	if err != nil || got != token2 {
		t.Fatalf("rotated token read = %q, %v, want %q", got, err, token2)
	}
	if got == token {
		t.Fatal("rotation did not change the token")
	}
	// Removal is idempotent; a missing file is a typed error.
	if err := RemoveLoopbackToken(dir); err != nil {
		t.Fatal(err)
	}
	if err := RemoveLoopbackToken(dir); err != nil {
		t.Fatalf("second Remove: %v", err)
	}
	if _, err := ReadLoopbackToken(dir); !errors.Is(err, ErrNoLoopbackToken) {
		t.Fatalf("Read missing file: err = %v, want ErrNoLoopbackToken", err)
	}
	// Malformed files are explicit errors, never silent fallbacks.
	for _, bad := range []string{"", "short", strings.Repeat("z", 64), strings.Repeat("a", 63)} {
		if err := os.WriteFile(LoopbackTokenPath(dir), []byte(bad+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadLoopbackToken(dir); err == nil || errors.Is(err, ErrNoLoopbackToken) {
			t.Fatalf("Read malformed %q: err = %v, want a malformed error", bad, err)
		}
	}
}

// TestValidLoopbackToken: constant-time equality on the happy path,
// empty or mismatched never matches.
func TestValidLoopbackToken(t *testing.T) {
	if !ValidLoopbackToken("abc", "abc") {
		t.Fatal("equal tokens do not match")
	}
	if ValidLoopbackToken("abc", "abd") || ValidLoopbackToken("abc", "ab") {
		t.Fatal("different tokens match")
	}
	if ValidLoopbackToken("", "") || ValidLoopbackToken("abc", "") || ValidLoopbackToken("", "abc") {
		t.Fatal("empty token matches")
	}
}

// testH2CHTTPClient builds the same h2c HTTP client DialLocal uses.
func testH2CHTTPClient(t *testing.T) *http.Client {
	t.Helper()
	return &http.Client{Transport: &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}}
}

// testH2CClient builds a Client for a loopback address, like DialLocal.
func testH2CClient(t *testing.T, addr string) *Client {
	t.Helper()
	return NewClient("http://"+addr, testH2CHTTPClient(t))
}

// TestLoopbackTokenEnforced: with a token set, the loopback listener
// answers Unauthenticated without it or with a wrong one, and serves
// with the right one. The error never echoes the token value.
func TestLoopbackTokenEnforced(t *testing.T) {
	dir := t.TempDir()
	store, _ := newManagerStore(t, dir, "mgrnode")
	token, err := GenerateLoopbackToken()
	if err != nil {
		t.Fatal(err)
	}
	srv := New()
	srv.SetLoopbackToken(token)
	srv.RegisterNode(NewNodeService(store))
	addr, err := srv.ListenLoopback(":0")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// No token at all.
	_, err = testH2CClient(t, addr).Node.ListDevices(ctx, connect.NewRequest(&nexusv1.ListDevicesRequest{}))
	if err == nil || connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("no token: err = %v, want CodeUnauthenticated", err)
	}
	if strings.Contains(err.Error(), token) {
		t.Fatal("unauthenticated error echoes the token value")
	}
	// Wrong token.
	wrong, _ := GenerateLoopbackToken()
	_, err = NewClientWithToken("http://"+addr, testH2CHTTPClient(t), wrong).Node.ListDevices(ctx, connect.NewRequest(&nexusv1.ListDevicesRequest{}))
	if err == nil || connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("wrong token: err = %v, want CodeUnauthenticated", err)
	}
	// Right token.
	resp, err := NewClientWithToken("http://"+addr, testH2CHTTPClient(t), token).Node.ListDevices(ctx, connect.NewRequest(&nexusv1.ListDevicesRequest{}))
	if err != nil {
		t.Fatalf("right token: %v", err)
	}
	if len(resp.Msg.GetDevices()) != 1 || resp.Msg.GetDevices()[0].GetName() != "mgrnode" {
		t.Fatalf("right token ListDevices = %+v, want one device mgrnode", resp.Msg.GetDevices())
	}
}

// TestDialLocalWithToken: DialLocal reads the token file when present
// (and serves), refuses a wrong file token, and reports a malformed
// file explicitly instead of silently dialling without a token.
func TestDialLocalWithToken(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NEXUS_HOME", dir)
	store, _ := newManagerStore(t, dir, "mgrnode")
	token, err := GenerateLoopbackToken()
	if err != nil {
		t.Fatal(err)
	}
	srv := New()
	srv.SetLoopbackToken(token)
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
	ctx := context.Background()
	listDevices := func(t *testing.T, c *Client) error {
		t.Helper()
		_, err := c.Node.ListDevices(ctx, connect.NewRequest(&nexusv1.ListDevicesRequest{}))
		return err
	}

	// No token file yet: pre-R158 shape — DialLocal builds a client,
	// but the server refuses the call.
	client, err := DialLocal()
	if err != nil {
		t.Fatal(err)
	}
	if err := listDevices(t, client); err == nil || connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("DialLocal without token file: ListDevices err = %v, want CodeUnauthenticated", err)
	}
	// Right token file: DialLocal serves.
	if err := WriteLoopbackToken(dir, token); err != nil {
		t.Fatal(err)
	}
	client, err = DialLocal()
	if err != nil {
		t.Fatal(err)
	}
	if err := listDevices(t, client); err != nil {
		t.Fatalf("DialLocal with right token: %v", err)
	}
	// Wrong token file: refused.
	wrong, _ := GenerateLoopbackToken()
	if err := WriteLoopbackToken(dir, wrong); err != nil {
		t.Fatal(err)
	}
	client, err = DialLocal()
	if err != nil {
		t.Fatal(err)
	}
	if err := listDevices(t, client); err == nil || connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("DialLocal with wrong token file: ListDevices err = %v, want CodeUnauthenticated", err)
	}
	// Malformed token file: explicit error, no silent fallback.
	if err := os.WriteFile(LoopbackTokenPath(dir), []byte("not-hex\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := DialLocal(); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("DialLocal with malformed token file: err = %v, want 'malformed'", err)
	}
	// DialLocalWithToken with an explicit token (M11's `nexus ui`
	// shape): the file is not consulted.
	if err := os.Remove(LoopbackTokenPath(dir)); err != nil {
		t.Fatal(err)
	}
	client, err = DialLocalWithToken(token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Node.ListDevices(ctx, connect.NewRequest(&nexusv1.ListDevicesRequest{})); err != nil {
		t.Fatalf("DialLocalWithToken: %v", err)
	}
}
