package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/transport"
	"github.com/quic-go/quic-go"
)

// ---- in-memory network hub ----

type fakeHub struct {
	mu        sync.Mutex
	listeners map[string]*fakeListener
}

func newFakeHub() *fakeHub { return &fakeHub{listeners: map[string]*fakeListener{}} }

type fakeListener struct {
	addr     netip.AddrPort
	peer     core.PeerID
	acceptCh chan Conn
	done     chan struct{}
}

func (l *fakeListener) close() {
	select {
	case <-l.done:
	default:
		close(l.done)
	}
}

// ---- fake transport ----

type fakeTransport struct {
	hub  *fakeHub
	self core.PeerID
	priv ed25519.PrivateKey
	cert *x509.Certificate

	mu       sync.Mutex
	listener *fakeListener
	closed   bool
}

func newFakeTransport(t *testing.T, hub *fakeHub) *fakeTransport {
	t.Helper()
	id, priv, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return &fakeTransport{hub: hub, self: id, priv: priv, cert: makeTestCert(t, id, priv)}
}

func (f *fakeTransport) Dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (Conn, error) {
	if len(addrs) == 0 {
		return nil, errors.New("fake: dial with no addresses")
	}
	f.hub.mu.Lock()
	l, ok := f.hub.listeners[addrs[0].String()]
	f.hub.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("fake: no listener at %s", addrs[0])
	}
	if peer != (core.PeerID{}) && peer != l.peer {
		return nil, fmt.Errorf("fake: certificate peer %x does not match expected %x", l.peer, peer)
	}
	select {
	case <-l.done:
		return nil, fmt.Errorf("fake: listener at %s closed", addrs[0])
	default:
	}
	client := newFakeConn(f.self, l.peer)
	server := newFakeConn(l.peer, f.self)
	client.remote = server
	server.remote = client
	select {
	case l.acceptCh <- server:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return client, nil
}

func (f *fakeTransport) Listen(addr netip.AddrPort) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return errors.New("fake: transport closed")
	}
	l := &fakeListener{addr: addr, peer: f.self, acceptCh: make(chan Conn, 16), done: make(chan struct{})}
	f.hub.mu.Lock()
	f.hub.listeners[addr.String()] = l
	f.hub.mu.Unlock()
	f.listener = l
	return nil
}

func (f *fakeTransport) Accept(ctx context.Context) (Conn, error) {
	f.mu.Lock()
	l := f.listener
	f.mu.Unlock()
	if l == nil {
		return nil, errors.New("fake: not listening")
	}
	select {
	case c := <-l.acceptCh:
		return c, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.done:
		return nil, errors.New("fake: listener closed")
	}
}

func (f *fakeTransport) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	if f.listener != nil {
		f.hub.mu.Lock()
		delete(f.hub.listeners, f.listener.addr.String())
		f.hub.mu.Unlock()
		f.listener.close()
	}
	return nil
}

// ---- fake conn / stream ----

type fakeConn struct {
	local  core.PeerID
	remote *fakeConn
	peer   core.PeerID // remote identity

	mu      sync.Mutex
	streams map[Stream]struct{}
	inCh    chan Stream
	dgCh    chan []byte
	done    chan struct{}
	once    sync.Once
}

func newFakeConn(local, peer core.PeerID) *fakeConn {
	return &fakeConn{
		local:   local,
		peer:    peer,
		streams: map[Stream]struct{}{},
		inCh:    make(chan Stream, 16),
		dgCh:    make(chan []byte, 16),
		done:    make(chan struct{}),
	}
}

func (c *fakeConn) OpenStream(kind transport.StreamKind) (Stream, error) {
	if c.remote == nil {
		return nil, errors.New("fake: no remote connection")
	}
	a, b := net.Pipe()
	local := &fakeStream{Conn: a}
	remote := &fakeStream{Conn: b}
	// Register both ends atomically with the closed check, one
	// connection at a time (never nested locks): a connection's
	// Close closes every stream in its set, so a stream registered
	// before Close is always closed, and a stream that arrives
	// after Close is refused by the done check under the same
	// mutex. Without this, a stream created after the remote
	// connection closed was handed out with a far end nobody
	// would ever read or close — a write on it blocks forever in
	// net.Pipe. That hung TestRevokedPeerConnectionRefused under
	// -race: the server refuses the revoked peer's connection
	// before serving any stream, and the client's identify write
	// had nowhere to go. (The buffered inCh send below cannot
	// catch this: it succeeds into the buffer even when the
	// remote is already gone.)
	c.mu.Lock()
	select {
	case <-c.done:
		c.mu.Unlock()
		a.Close()
		b.Close()
		return nil, errors.New("fake: connection closed")
	default:
		c.streams[local] = struct{}{}
	}
	c.mu.Unlock()
	c.remote.mu.Lock()
	select {
	case <-c.remote.done:
		c.remote.mu.Unlock()
		c.mu.Lock()
		delete(c.streams, local)
		c.mu.Unlock()
		a.Close()
		b.Close()
		return nil, errors.New("fake: remote connection closed")
	default:
		c.remote.streams[remote] = struct{}{}
	}
	c.remote.mu.Unlock()
	select {
	case c.remote.inCh <- remote:
	case <-c.remote.done:
		a.Close()
		b.Close()
		return nil, errors.New("fake: remote connection closed")
	}
	return local, nil
}

func (c *fakeConn) AcceptStream(ctx context.Context) (Stream, error) {
	select {
	case s := <-c.inCh:
		return s, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, errors.New("fake: connection closed")
	}
}

func (c *fakeConn) PeerID() (core.PeerID, error) { return c.peer, nil }

// SendDatagram delivers one datagram to the paired fakeConn's
// receive queue (a copy, so the sender cannot mutate it after
// sending — the same guarantee a real QUIC datagram gives).
func (c *fakeConn) SendDatagram(p []byte) error {
	if c.remote == nil {
		return errors.New("fake: no remote connection")
	}
	cp := append([]byte(nil), p...)
	select {
	case c.remote.dgCh <- cp:
		return nil
	case <-c.remote.done:
		return errors.New("fake: remote connection closed")
	case <-c.done:
		return errors.New("fake: connection closed")
	}
}

// ReceiveDatagram receives one datagram sent to this end.
func (c *fakeConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case p := <-c.dgCh:
		return p, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.done:
		return nil, errors.New("fake: connection closed")
	}
}

func (c *fakeConn) Paths() []core.Path {
	return []core.Path{{ID: "direct", Via: core.PathDirect}}
}

func (c *fakeConn) Close() error {
	c.once.Do(func() {
		close(c.done)
		c.mu.Lock()
		for s := range c.streams {
			s.Close()
		}
		c.mu.Unlock()
	})
	return nil
}

type fakeStream struct{ net.Conn }

var (
	_ Conn      = (*fakeConn)(nil)
	_ Transport = (*fakeTransport)(nil)
	_ Stream    = (*fakeStream)(nil)
)

// ---- in-memory identity store (verifies root signatures) ----

type memStore struct {
	mu      sync.Mutex
	self    core.PeerID
	priv    ed25519.PrivateKey
	root    identity.RootKey
	hasRoot bool
	roster  []core.Device
	version uint64
	revoked map[core.PeerID]bool
	// manager is the recorded managing device (SetManager/Manager).
	manager    identity.ManagerRecord
	hasManager bool
}

func newMemStore(self core.PeerID, priv ed25519.PrivateKey, root identity.RootKey) *memStore {
	return &memStore{self: self, priv: priv, root: root, hasRoot: true, revoked: map[core.PeerID]bool{}}
}

func (s *memStore) Self() (core.PeerID, ed25519.PrivateKey) { return s.self, s.priv }

func (s *memStore) Root() (identity.RootKey, error) {
	if !s.hasRoot || len(s.root.Private) == 0 {
		return identity.RootKey{}, identity.ErrNotManagingDevice
	}
	return s.root, nil
}

func (s *memStore) Roster() ([]core.Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]core.Device(nil), s.roster...), nil
}

func (s *memStore) AddDevice(d core.Device, sig []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasRoot {
		return identity.ErrNotManagingDevice
	}
	if !VerifyRosterEntry(s.root.Public, d, sig) {
		return errors.New("memStore: bad root signature on roster entry")
	}
	for i, e := range s.roster {
		if e.PeerID == d.PeerID {
			s.roster[i] = d
			s.version++
			return nil
		}
	}
	s.roster = append(s.roster, d)
	s.version++
	return nil
}

// TouchDevice refreshes a roster entry's LastSeen stamp (I5-E, F1).
// The memStore test double implements the deviceToucher capability
// (unlike addrToucher, which it does not), so handler tests exercise
// the liveness touch; like the FileStore it never bumps the version.
func (s *memStore) TouchDevice(peer core.PeerID, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.roster {
		if s.roster[i].PeerID != peer {
			continue
		}
		if !s.roster[i].LastSeen.Before(now) {
			return nil
		}
		s.roster[i].LastSeen = now
		return nil
	}
	return errors.New("memStore: peer not in roster")
}

// FlipOnlineIfStale flips peer's Online flag to the value its
// current LastSeen implies, atomically under the store lock (the
// StaleOnlineFlipper extension; mirrors
// identity.FileStore.FlipOnlineIfStale so sweep tests exercise the
// CAS path instead of the legacy read-then-AddDevice fallback).
func (s *memStore) FlipOnlineIfStale(peer core.PeerID, now time.Time, offlineAfter time.Duration, sig []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.roster {
		if s.roster[i].PeerID != peer {
			continue
		}
		d := s.roster[i]
		wantOnline := now.Sub(d.LastSeen) <= offlineAfter
		if wantOnline == d.Online {
			return false, nil
		}
		d.Online = wantOnline
		if !VerifyRosterEntry(s.root.Public, d, sig) {
			return false, identity.ErrStaleEntry
		}
		s.roster[i] = d
		s.version++
		return true, nil
	}
	return false, errors.New("memStore: peer not in roster")
}

// PruneAddrsIfStale drops peer's un-re-announced addresses,
// re-decided from the stored stamps under the store lock (the
// StaleAddrPruner extension; mirrors
// identity.FileStore.PruneAddrsIfStale).
func (s *memStore) PruneAddrsIfStale(peer core.PeerID, now time.Time, ttl time.Duration, sig []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.roster {
		if s.roster[i].PeerID != peer {
			continue
		}
		d := s.roster[i]
		kept, keptStamps, pruned := identity.SplitStaleAddrs(d, now.Add(-ttl))
		if pruned == 0 {
			return 0, nil
		}
		updated := d
		updated.Addrs = kept
		updated.AddrStamps = keptStamps
		if !VerifyRosterEntry(s.root.Public, updated, sig) {
			return 0, identity.ErrStaleEntry
		}
		s.roster[i] = updated
		s.version++
		return pruned, nil
	}
	return 0, errors.New("memStore: peer not in roster")
}

func (s *memStore) Revoke(peer core.PeerID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, e := range s.roster {
		if e.PeerID == peer {
			s.roster = append(s.roster[:i], s.roster[i+1:]...)
			s.version++
			break
		}
	}
	// Recorded even for an unknown peer, as FileStore does: a revoked
	// identity stays revoked if a signed entry for it shows up later.
	s.revoked[peer] = true
	return nil
}

// IsRevoked reports whether peer is in the revocation list (the
// RevocationChecker extension the server consults in handleConn).
func (s *memStore) IsRevoked(peer core.PeerID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revoked[peer]
}

// Revoked lists the revoked PeerIDs (the RevocationLister extension
// the sync handler ships with the roster).
func (s *memStore) Revoked() ([]core.PeerID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]core.PeerID, 0, len(s.revoked))
	for p := range s.revoked {
		out = append(out, p)
	}
	return out, nil
}

// SetManager records the managing device (mirrors
// FileStore.SetManager).
func (s *memStore) SetManager(peer core.PeerID, addrs []netip.AddrPort) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.manager = identity.ManagerRecord{Peer: peer, Addrs: append([]netip.AddrPort(nil), addrs...)}
	s.hasManager = true
	return nil
}

// Manager returns the recorded managing device (mirrors
// FileStore.Manager).
func (s *memStore) Manager() (identity.ManagerRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasManager {
		return identity.ManagerRecord{}, identity.ErrNoManager
	}
	return s.manager, nil
}

// ApplySyncedRoster mirrors FileStore.ApplySyncedRoster: same root,
// no version rollback, revocations merged (union).
func (s *memStore) ApplySyncedRoster(entry identity.RosterEntry, revoked []core.PeerID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry.Self.PeerID != s.self {
		return errors.New("memStore: synced roster is for a different device")
	}
	if s.hasRoot && string(s.root.Public) != string(entry.Root) {
		return errors.New("memStore: synced roster is from a different network")
	}
	if entry.Version < s.version {
		return fmt.Errorf("memStore: synced roster version %d is older than local version %d; refusing to roll back", entry.Version, s.version)
	}
	s.root.Public = append(ed25519.PublicKey(nil), entry.Root...)
	s.hasRoot = true
	s.roster = append([]core.Device(nil), entry.Roster...)
	found := false
	for _, d := range s.roster {
		if d.PeerID == s.self {
			found = true
		}
	}
	if !found {
		s.roster = append(s.roster, entry.Self)
	}
	for _, p := range revoked {
		s.revoked[p] = true
	}
	s.version = entry.Version
	return nil
}

func (s *memStore) RosterVersion() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.version, nil
}

// RootPublic returns the root public key (the memStore analogue of
// FileStore.RootPublic, for tests that verify root-signed configs).
func (s *memStore) RootPublic() (ed25519.PublicKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasRoot {
		return nil, errors.New("memStore: no root public key")
	}
	return s.root.Public, nil
}

// ImportJoin persists a Join result: root public key + roster + version.
func (s *memStore) ImportJoin(entry *identity.RosterEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.root.Public = append(ed25519.PublicKey(nil), entry.Root...)
	s.hasRoot = true
	s.roster = append([]core.Device(nil), entry.Roster...)
	s.version = entry.Version
}

// ---- in-memory join-code book ----

type codeEntry struct {
	expires time.Time
	revoked bool
	used    bool
}

type memCodeBook struct {
	mu    sync.Mutex
	codes map[string]codeEntry
}

func newMemCodeBook() *memCodeBook { return &memCodeBook{codes: map[string]codeEntry{}} }

func (b *memCodeBook) Issue(code string, ttl time.Duration) {
	b.mu.Lock()
	b.codes[code] = codeEntry{expires: time.Now().Add(ttl)}
	b.mu.Unlock()
}

func (b *memCodeBook) Revoke(code string) {
	b.mu.Lock()
	if e, ok := b.codes[code]; ok {
		e.revoked = true
		b.codes[code] = e
	}
	b.mu.Unlock()
}

// CheckCode validates a code without consuming it.
func (b *memCodeBook) CheckCode(code string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.checkLocked(code)
}

// ConsumeCode spends a code so it can never admit a second device.
// It re-validates first, so a concurrent spend loses here.
func (b *memCodeBook) ConsumeCode(code string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkLocked(code); err != nil {
		return err
	}
	e := b.codes[code]
	e.used = true
	b.codes[code] = e
	return nil
}

func (b *memCodeBook) checkLocked(code string) error {
	e, ok := b.codes[code]
	if !ok {
		return errors.New("unknown join code")
	}
	if e.revoked {
		return errors.New("join code revoked")
	}
	if e.used {
		return errors.New("join code already used")
	}
	if time.Now().After(e.expires) {
		return errors.New("join code expired")
	}
	return nil
}

// ---- test helpers ----

func makeTestCert(t *testing.T, id core.PeerID, priv ed25519.PrivateKey) *x509.Certificate {
	t.Helper()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: fmt.Sprintf("%x", id)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func mustAddr(s string) netip.AddrPort {
	a, err := netip.ParseAddrPort(s)
	if err != nil {
		panic(err)
	}
	return a
}

func newRootKey(t *testing.T) identity.RootKey {
	t.Helper()
	_, priv, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return identity.RootKey{Public: priv.Public().(ed25519.PublicKey), Private: priv}
}

// TestPeerIDFromCertificate exercises the D4 extraction used by the real
// QUIC adapter: the ed25519 public key in the cert IS the PeerID.
func TestPeerIDFromCertificate(t *testing.T) {
	id, priv, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cert := makeTestCert(t, id, priv)
	got, err := PeerIDFromCertificate(cert)
	if err != nil {
		t.Fatal(err)
	}
	if got != id {
		t.Fatalf("PeerID mismatch: got %x want %x", got, id)
	}
	// A connection state carrying that cert yields the same PeerID.
	cs := quic.ConnectionState{TLS: tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}}
	got2, err := PeerIDFromConnectionState(cs)
	if err != nil {
		t.Fatal(err)
	}
	if got2 != id {
		t.Fatalf("connection-state PeerID mismatch: got %x want %x", got2, id)
	}
	// No certificate at all is an error, not a zero identity.
	if _, err := PeerIDFromConnectionState(quic.ConnectionState{}); err == nil {
		t.Fatal("expected error for connection without peer certificate")
	}
}

// TestFakeConnOpenStreamAfterRemoteClose (I4 flake fix): opening a
// stream on a connection whose remote end is already closed must fail
// fast. Before the fix OpenStream handed out a net.Pipe stream whose
// far end nobody would ever read or close — the buffered inCh send
// succeeded even though the remote was gone — so the next write
// blocked forever. That hung TestRevokedPeerConnectionRefused under
// -race, where the server refuses the revoked peer before serving
// any stream and the client's identify write had nowhere to go.
func TestFakeConnOpenStreamAfterRemoteClose(t *testing.T) {
	hub := newFakeHub()
	serverTr := newFakeTransport(t, hub)
	addr := mustAddr("127.0.0.1:14490")
	if err := serverTr.Listen(addr); err != nil {
		t.Fatal(err)
	}
	clientTr := newFakeTransport(t, hub)
	conn, err := clientTr.Dial(context.Background(), serverTr.self, []netip.AddrPort{addr})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	srvConn, err := serverTr.Accept(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Remote end gone before the client opens any stream.
	if err := srvConn.Close(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := conn.OpenStream(transport.StreamControl)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("OpenStream on a remotely-closed connection succeeded, want an error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("OpenStream on a remotely-closed connection hung")
	}

	// Control: a stream opened while the remote is alive fails its
	// first write fast (not hangs) once the remote closes.
	conn2, err := clientTr.Dial(context.Background(), serverTr.self, []netip.AddrPort{addr})
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	srvConn2, err := serverTr.Accept(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	s, err := conn2.OpenStream(transport.StreamControl)
	if err != nil {
		t.Fatalf("OpenStream on a live connection: %v", err)
	}
	if err := srvConn2.Close(); err != nil {
		t.Fatal(err)
	}
	writeDone := make(chan error, 1)
	go func() {
		_, err := s.Write([]byte{0x01})
		writeDone <- err
	}()
	select {
	case err := <-writeDone:
		if err == nil {
			t.Fatal("write on a stream whose remote closed succeeded, want an error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("write on a stream whose remote closed hung")
	}
}
