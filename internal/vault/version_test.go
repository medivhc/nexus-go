package vault

import (
	"testing"

	"github.com/medivhc/nexus-go/internal/core"
)

func mustPeerIDForVersion(t *testing.T, seed byte) core.PeerID {
	t.Helper()
	var id core.PeerID
	for i := range id {
		id[i] = seed
	}
	id[31] = seed // distinct per seed, deterministic
	return id
}

// TestVersionCompare orders counter first, origin on a tie.
func TestVersionCompare(t *testing.T) {
	a := mustPeerIDForVersion(t, 0x11)
	b := mustPeerIDForVersion(t, 0x22)
	// Counter dominates, whatever the origins.
	if got := (Version{Counter: 2, Origin: a}).Compare(Version{Counter: 5, Origin: b}); got != -1 {
		t.Fatalf("Compare((2,A),(5,B)) = %d, want -1", got)
	}
	if got := (Version{Counter: 5, Origin: a}).Compare(Version{Counter: 2, Origin: b}); got != 1 {
		t.Fatalf("Compare((5,A),(2,B)) = %d, want 1", got)
	}
	// Tie on counter: origin bytes decide.
	if got := (Version{Counter: 3, Origin: a}).Compare(Version{Counter: 3, Origin: b}); got != -1 {
		t.Fatalf("Compare((3,A),(3,B)) = %d, want -1 (A < B)", got)
	}
	if got := (Version{Counter: 3, Origin: b}).Compare(Version{Counter: 3, Origin: a}); got != 1 {
		t.Fatalf("Compare((3,B),(3,A)) = %d, want 1", got)
	}
	// Equal versions compare zero.
	if got := (Version{Counter: 3, Origin: a}).Compare(Version{Counter: 3, Origin: a}); got != 0 {
		t.Fatalf("Compare(v,v) = %d, want 0", got)
	}
	// Zero is less than any versioned write.
	if got := (Version{}).Compare(Version{Counter: 1, Origin: a}); got != -1 {
		t.Fatalf("Compare(zero,(1,A)) = %d, want -1", got)
	}
}

// TestVersionMarshalRoundTrip: the sidecar encoding is exactly 40
// bytes and decodes to the same version; a wrong length is an error.
func TestVersionMarshalRoundTrip(t *testing.T) {
	a := mustPeerIDForVersion(t, 0x33)
	v := Version{Counter: 42, Origin: a}
	raw := v.Marshal()
	if len(raw) != versionLen {
		t.Fatalf("Marshal len = %d, want %d", len(raw), versionLen)
	}
	back, err := ParseVersion(raw)
	if err != nil {
		t.Fatalf("ParseVersion: %v", err)
	}
	if back != v {
		t.Fatalf("ParseVersion(Marshal(v)) = %+v, want %+v", back, v)
	}
	if _, err := ParseVersion(raw[:10]); err == nil {
		t.Fatal("ParseVersion(10 bytes) succeeded, want an error")
	}
	if _, err := ParseVersion(nil); err == nil {
		t.Fatal("ParseVersion(nil) succeeded, want an error")
	}
}

// TestVersionNext: a local write is one past the stored counter,
// under the writer's own PeerID.
func TestVersionNext(t *testing.T) {
	a := mustPeerIDForVersion(t, 0x44)
	b := mustPeerIDForVersion(t, 0x55)
	next := Version{Counter: 5, Origin: a}.Next(b)
	if next.Counter != 6 || next.Origin != b {
		t.Fatalf("Next((5,A), B) = %+v, want (6,B)", next)
	}
	first := Version{}.Next(a)
	if first.Counter != 1 || first.Origin != a {
		t.Fatalf("Next(zero, A) = %+v, want (1,A)", first)
	}
}

// TestVersionFromProto: absent fields are the zero version; a
// counter without an origin and a short origin are protocol errors.
func TestVersionFromProto(t *testing.T) {
	a := mustPeerIDForVersion(t, 0x66)
	v, err := VersionFromProto(0, nil)
	if err != nil || !v.IsZero() {
		t.Fatalf("VersionFromProto(0, nil) = %+v, %v, want zero, nil", v, err)
	}
	v, err = VersionFromProto(7, a[:])
	if err != nil || v.Counter != 7 || v.Origin != a {
		t.Fatalf("VersionFromProto(7, A) = %+v, %v, want (7,A), nil", v, err)
	}
	if _, err := VersionFromProto(7, nil); err == nil {
		t.Fatal("VersionFromProto(7, nil) succeeded, want an error (counter without origin)")
	}
	if _, err := VersionFromProto(0, []byte{1, 2, 3}); err == nil {
		t.Fatal("VersionFromProto(0, 3 bytes) succeeded, want an error (short origin)")
	}
}
