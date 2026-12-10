package vault

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/medivhc/nexus-go/internal/core"
)

// TestPutVersionedRefusesLegacyOverCorruptSidecar (review m-E3): a
// damaged <name>.ver sidecar means the stored version is UNKNOWN,
// not zero — a legacy zero-version write must not silently overwrite
// the value. A versioned write still adopts, and the next local Put
// re-stamps a fresh version.
func TestPutVersionedRefusesLegacyOverCorruptSidecar(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	v, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put(ctx, "api-key", []byte("v1-value")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	// Damage the sidecar: present but unparseable.
	verPath := filepath.Join(dir, "vault", "api-key.ver")
	if err := os.WriteFile(verPath, []byte("garbage"), 0o600); err != nil {
		t.Fatalf("corrupt sidecar: %v", err)
	}
	// The value is still readable.
	got, err := v.Get(ctx, "api-key")
	if err != nil || string(got) != "v1-value" {
		t.Fatalf("Get after corruption = (%q, %v), want (v1-value, nil)", got, err)
	}
	// A legacy zero-version write must NOT overwrite it.
	changed, err := v.PutVersioned(ctx, "api-key", []byte("legacy-value"), Version{})
	if err != nil || changed {
		t.Fatalf("PutVersioned legacy over corrupt sidecar = (%v, %v), want (false, nil)", changed, err)
	}
	got, _ = v.Get(ctx, "api-key")
	if string(got) != "v1-value" {
		t.Fatalf("value after refused legacy write = %q, want v1-value", got)
	}
	// A versioned write still adopts (the stored version reads as
	// zero, so any non-zero version is newer).
	var origin core.PeerID
	origin[0] = 7
	changed, err = v.PutVersioned(ctx, "api-key", []byte("v2-value"), Version{Counter: 9, Origin: origin})
	if err != nil || !changed {
		t.Fatalf("PutVersioned versioned over corrupt sidecar = (%v, %v), want (true, nil)", changed, err)
	}
	got, _ = v.Get(ctx, "api-key")
	if string(got) != "v2-value" {
		t.Fatalf("value after versioned write = %q, want v2-value", got)
	}
	// And the stored version is the adopted one, not zero.
	ver, err := v.Version(ctx, "api-key")
	if err != nil || ver.Counter != 9 {
		t.Fatalf("Version after adopt = (%v, %v), want counter 9", ver, err)
	}
}
