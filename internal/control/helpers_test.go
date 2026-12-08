package control

import (
	"bufio"
	"crypto/ed25519"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
)

// newManagerStore opens a FileStore in dir, creates a network on it
// (InitAsManager) and fixes the self entry up with a real name, the
// same steps cmd/nexus init performs. It returns the store and the
// device's PeerID.
func newManagerStore(t *testing.T, dir, name string) (*identity.FileStore, core.PeerID) {
	t.Helper()
	s, err := identity.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	root, err := s.InitAsManager()
	if err != nil {
		t.Fatal(err)
	}
	self, _ := s.Self()
	dev := core.Device{
		PeerID:   self,
		Name:     core.NodeID(name),
		Addrs:    []netip.AddrPort{netip.MustParseAddrPort("10.144.144.4:4433")},
		Caps:     core.CapabilitySet(relay.DefaultCaps()),
		Version:  relay.Version,
		LastSeen: time.Now(),
		Online:   true,
	}
	sig, err := identity.SignDevice(root, dev)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddDevice(dev, sig); err != nil {
		t.Fatal(err)
	}
	return s, self
}

// newMemberStore opens a second FileStore in dir and joins it to mgr's
// network in-process (no network involved): the roster entry is built
// from the manager's own root and roster and persisted with
// ApplyJoinResult, the same call `nexus join` makes after a real join.
func newMemberStore(t *testing.T, dir string, mgr *identity.FileStore) (*identity.FileStore, core.PeerID) {
	t.Helper()
	rootPub, err := mgr.RootPublic()
	if err != nil {
		t.Fatal(err)
	}
	roster, err := mgr.Roster()
	if err != nil {
		t.Fatal(err)
	}
	version, err := mgr.RosterVersion()
	if err != nil {
		t.Fatal(err)
	}
	mgrPeer, _ := mgr.Self()
	s, err := identity.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	self, _ := s.Self()
	entry := identity.RosterEntry{
		Self:    core.Device{PeerID: self, Name: "member", Version: relay.Version},
		Root:    ed25519.PublicKey(rootPub),
		Roster:  roster,
		Version: version,
		Manager: mgrPeer,
	}
	if err := s.ApplyJoinResult(entry); err != nil {
		t.Fatal(err)
	}
	return s, self
}

// pipeRoundTripper is an http.RoundTripper that speaks HTTP/1.1 over a
// single pre-connected stream (a net.Pipe end or a QUIC stream). One
// reader is kept for the connection's lifetime: a fresh bufio.Reader
// per call would drop buffered bytes. Calls are serialised — a
// connection carries one request at a time.
type pipeRoundTripper struct {
	conn io.ReadWriteCloser
	mu   sync.Mutex
	br   *bufio.Reader
}

func (rt *pipeRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.br == nil {
		rt.br = bufio.NewReader(rt.conn)
	}
	if err := req.Write(rt.conn); err != nil {
		return nil, err
	}
	return http.ReadResponse(rt.br, req)
}
