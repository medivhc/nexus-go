package files

import (
	"errors"
	"testing"

	"github.com/medivhc/nexus-go/internal/core"
)

// TestStubReturnsNotImplemented (M7, I5 A3): the V1 placeholder must
// refuse every method with ErrNotImplemented — never pretend to
// work, never return a zero value that looks like success.
func TestStubReturnsNotImplemented(t *testing.T) {
	var ws Workspace = Stub{}
	if _, err := ws.ReadRange("notes.txt", 0, 10); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("ReadRange err = %v, want ErrNotImplemented", err)
	}
	if _, err := ws.Commit("first"); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("Commit err = %v, want ErrNotImplemented", err)
	}
	if err := ws.Sync(core.PeerID{}); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("Sync err = %v, want ErrNotImplemented", err)
	}
	if err := ws.Mount("/mnt/nexus"); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("Mount err = %v, want ErrNotImplemented", err)
	}
}

// TestStubPointerAlsoImplements: the pointer form satisfies the
// interface too, so either can be handed to V1.1 constructors.
func TestStubPointerAlsoImplements(t *testing.T) {
	var ws Workspace = &Stub{}
	if _, err := ws.ReadRange("notes.txt", 0, 10); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("(*Stub).ReadRange err = %v, want ErrNotImplemented", err)
	}
}
