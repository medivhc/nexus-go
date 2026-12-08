package console

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func get(t *testing.T, path string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, req)
	body, err := io.ReadAll(rec.Result().Body)
	if err != nil {
		t.Fatalf("read body %s: %v", path, err)
	}
	return rec.Result().StatusCode, string(body)
}

func TestHandlerServesIndex(t *testing.T) {
	code, body := get(t, "/")
	if code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", code)
	}
	if !strings.Contains(body, "Nexus Go") {
		t.Fatalf("GET / body does not mention Nexus Go:\n%s", body)
	}
}

func TestHandlerServesAsset(t *testing.T) {
	// Assets are content-hashed; find one via the index.
	_, body := get(t, "/")
	start := strings.Index(body, "./assets/")
	if start < 0 {
		t.Fatalf("index does not reference ./assets/: %s", body)
	}
	rest := body[start+2:] // strip leading "."
	end := strings.IndexAny(rest, `"`)
	if end < 0 {
		t.Fatalf("cannot parse asset path from index: %s", body)
	}
	asset := "/" + rest[:end]
	code, _ := get(t, asset)
	if code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200", asset, code)
	}
}

func TestHandlerSPAFallback(t *testing.T) {
	// Unknown paths serve index.html (hash routing renders client-side).
	code, body := get(t, "/does-not-exist")
	if code != http.StatusOK {
		t.Fatalf("GET /does-not-exist = %d, want 200 (SPA fallback)", code)
	}
	if !strings.Contains(body, "Nexus Go") {
		t.Fatalf("fallback body is not index.html:\n%s", body)
	}
}

func TestHandlerIndexNoStore(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, req)
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("index Cache-Control = %q, want no-store", cc)
	}
}
