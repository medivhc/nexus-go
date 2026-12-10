package files

import (
	"errors"
	"fmt"

	"github.com/medivhc/nexus-go/internal/core"
)

// Version identifies one committed state of a workspace (R49:
// commit and history). Its shape — content hash, counter, or
// hybrid — is decided in V1.1; V1 only names the type so the
// Workspace interface freezes now.
type Version string

// Workspace is the file workspace interface (DESIGN §5 M7). The
// methods are the V1.1 surface (R48–R50, R53); V1 ships only this
// interface plus the Stub below — no sync, no mount, no daemon
// wiring.
type Workspace interface {
	ReadRange(path string, off, n int64) ([]byte, error) // R48: read by range
	Commit(msg string) (Version, error)                  // R49: commit and history
	Sync(peer core.PeerID) error                         // R50: sync (V1.1)
	Mount(path string) error                             // R53: mount (V1.1)
}

// ErrNotImplemented is returned by every Stub method: the file
// workspace is a V1.1 capability, and V1 must not pretend otherwise.
// Callers test it with errors.Is.
var ErrNotImplemented = errors.New("files: workspace not implemented in V1 (M7 is a V1.1 interface placeholder)")

// Stub is the V1 placeholder Workspace: it implements the interface
// and every method returns ErrNotImplemented. It exists so V1.1 code
// can be written against the frozen interface, and so a caller that
// reaches it by mistake learns at once that file sync is not a V1
// capability.
type Stub struct{}

// Ensure Stub implements Workspace (both value and pointer, so
// either form can be handed to V1.1 constructors later).
var (
	_ Workspace = Stub{}
	_ Workspace = (*Stub)(nil)
)

func notImplemented(method string) error {
	return fmt.Errorf("%w: %s", ErrNotImplemented, method)
}

// ReadRange implements Workspace.
func (Stub) ReadRange(path string, off, n int64) ([]byte, error) {
	return nil, notImplemented("ReadRange")
}

// Commit implements Workspace.
func (Stub) Commit(msg string) (Version, error) {
	return "", notImplemented("Commit")
}

// Sync implements Workspace.
func (Stub) Sync(peer core.PeerID) error {
	return notImplemented("Sync")
}

// Mount implements Workspace.
func (Stub) Mount(path string) error {
	return notImplemented("Mount")
}
