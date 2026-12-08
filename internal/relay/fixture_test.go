package relay

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
)

// rosterStore builds a memStore preloaded with the given devices, each
// admitted with a valid root signature. root is the full root key (used
// only to sign the entries here); the store itself keeps just the public
// key, as a non-managing device would.
func rosterStore(t *testing.T, self core.PeerID, priv ed25519.PrivateKey, root identity.RootKey, devices ...core.Device) *memStore {
	t.Helper()
	s := newMemStore(self, priv, identity.RootKey{Public: root.Public})
	for _, d := range devices {
		sig, err := SignRosterEntry(root, d)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.AddDevice(d, sig); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// echoEndpoint terminates a relay stream by echoing payloads back.
type echoEndpoint struct{}

func (echoEndpoint) ServeRelay(ctx context.Context, from core.PeerID, r io.Reader, w io.Writer) error {
	_, err := io.Copy(w, r)
	return err
}

// testLogger captures log lines for assertions.
type testLogger struct {
	mu sync.Mutex
	sb strings.Builder
}

func (l *testLogger) Printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sb.WriteString(fmt.Sprintf(format, args...) + "\n")
}

func (l *testLogger) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sb.String()
}
