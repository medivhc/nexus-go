package doctor

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/transport"
	"github.com/quic-go/quic-go"
)

// fakeStore is an IdentityReader with scripted results.
type fakeStore struct {
	selfID      core.PeerID
	selfPriv    ed25519.PrivateKey
	root        identity.RootKey
	rootErr     error
	rootPub     ed25519.PublicKey
	rootPubErr  error
	roster      []core.Device
	rosterErr   error
	recovery    identity.RecoveryCheck
	recoveryErr error
}

func (f *fakeStore) Self() (core.PeerID, ed25519.PrivateKey) { return f.selfID, f.selfPriv }
func (f *fakeStore) Root() (identity.RootKey, error)         { return f.root, f.rootErr }
func (f *fakeStore) RootPublic() (ed25519.PublicKey, error)  { return f.rootPub, f.rootPubErr }
func (f *fakeStore) Roster() ([]core.Device, error)          { return f.roster, f.rosterErr }
func (f *fakeStore) RecoveryCheck() (identity.RecoveryCheck, error) {
	return f.recovery, f.recoveryErr
}

func testIdentity(t *testing.T) (core.PeerID, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var id core.PeerID
	copy(id[:], pub)
	return id, priv
}

// fakeConn is a transport.Conn that does nothing.
type fakeConn struct{}

func (fakeConn) OpenStream(kind transport.StreamKind) (transport.Stream, error) {
	return nil, nil
}
func (fakeConn) AcceptStream(ctx context.Context) (transport.Stream, error) {
	return nil, nil
}
func (fakeConn) SendDatagram([]byte) error                           { return nil }
func (fakeConn) ReceiveDatagram(ctx context.Context) ([]byte, error) { return nil, nil }
func (fakeConn) Paths() []core.Path                                  { return nil }
func (fakeConn) ConnectionState() quic.ConnectionState               { return quic.ConnectionState{} }
func (fakeConn) RemotePeerID() core.PeerID                           { return core.PeerID{} }
func (fakeConn) Close() error                                        { return nil }

// fakeTransport dials with a scripted outcome per peer.
type fakeTransport struct {
	dialErr   error
	dialed    []core.PeerID
	dialAddrs [][]netip.AddrPort
}

func (f *fakeTransport) Dial(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (transport.Conn, error) {
	f.dialed = append(f.dialed, peer)
	f.dialAddrs = append(f.dialAddrs, addrs)
	if f.dialErr != nil {
		return nil, f.dialErr
	}
	return fakeConn{}, nil
}
func (f *fakeTransport) Listen(addr netip.AddrPort) error { return nil }
func (f *fakeTransport) Accept(ctx context.Context) (transport.Conn, error) {
	return nil, errors.New("not implemented")
}
func (f *fakeTransport) Close() error { return nil }

func testDevice(name string, online bool, lastSeen time.Time) core.Device {
	pub, _, _ := ed25519.GenerateKey(nil)
	var id core.PeerID
	copy(id[:], pub)
	return core.Device{
		PeerID:   id,
		Name:     core.NodeID(name),
		Addrs:    []netip.AddrPort{netip.MustParseAddrPort("10.0.0.2:4433")},
		LastSeen: lastSeen,
		Online:   online,
	}
}

func newTestRunner(t *testing.T, homeDir string, store IdentityReader, tr transport.Transport) *Runner {
	t.Helper()
	r, err := NewRunner(Options{
		HomeDir:   homeDir,
		Store:     store,
		Transport: tr,
		Now:       func() time.Time { return time.Date(2026, 12, 9, 0, 30, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func runAll(t *testing.T, r *Runner) (Report, []Check) {
	t.Helper()
	var emitted []Check
	report := r.Run(context.Background(), func(c Check) { emitted = append(emitted, c) })
	return report, emitted
}

func findCheck(t *testing.T, checks []Check, name string) Check {
	t.Helper()
	for _, c := range checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("check %q not found in %v", name, checks)
	return Check{}
}

func TestNewRunnerRequiresStore(t *testing.T) {
	if _, err := NewRunner(Options{}); err == nil {
		t.Fatal("expected error without Store")
	}
}

func TestResolveHomeDirEnv(t *testing.T) {
	t.Setenv("NEXUS_HOME", "/tmp/nexus-test-home")
	dir, err := ResolveHomeDir()
	if err != nil || dir != "/tmp/nexus-test-home" {
		t.Fatalf("ResolveHomeDir() = %q, %v", dir, err)
	}
}

func TestStateDir(t *testing.T) {
	id, priv := testIdentity(t)
	pub, _, _ := ed25519.GenerateKey(nil)
	rootPub := ed25519.PublicKey(pub)

	t.Run("missing dir fails with hint", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "no-such-dir")
		r := newTestRunner(t, home, &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}}, nil)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "state-dir")
		if c.Status != StatusFail || c.Hint == "" {
			t.Fatalf("state-dir = %+v, want fail with hint", c)
		}
	})

	t.Run("existing writable dir passes", func(t *testing.T) {
		home := t.TempDir()
		r := newTestRunner(t, home, &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}}, nil)
		report, _ := runAll(t, r)
		if c := findCheck(t, report.Checks, "state-dir"); c.Status != StatusPass {
			t.Fatalf("state-dir = %+v, want pass", c)
		}
	})

	t.Run("state path is a file fails", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(home, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		r := newTestRunner(t, home, &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}}, nil)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "state-dir")
		if c.Status != StatusFail || c.Hint == "" {
			t.Fatalf("state-dir = %+v, want fail with hint", c)
		}
	})
}

func TestIdentity(t *testing.T) {
	id, priv := testIdentity(t)
	pub, _, _ := ed25519.GenerateKey(nil)
	rootPub := ed25519.PublicKey(pub)

	t.Run("valid key passes", func(t *testing.T) {
		r := newTestRunner(t, t.TempDir(), &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}}, nil)
		report, _ := runAll(t, r)
		if c := findCheck(t, report.Checks, "identity"); c.Status != StatusPass {
			t.Fatalf("identity = %+v, want pass", c)
		}
	})

	t.Run("missing key fails with hint", func(t *testing.T) {
		r := newTestRunner(t, t.TempDir(), &fakeStore{root: identity.RootKey{Public: rootPub}}, nil)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "identity")
		if c.Status != StatusFail || c.Hint == "" || !strings.Contains(c.Hint, "nexus join") {
			t.Fatalf("identity = %+v, want fail with join hint", c)
		}
	})

	t.Run("mismatched peer id fails", func(t *testing.T) {
		otherID, _ := testIdentity(t)
		r := newTestRunner(t, t.TempDir(), &fakeStore{selfID: otherID, selfPriv: priv, root: identity.RootKey{Public: rootPub}}, nil)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "identity")
		if c.Status != StatusFail || c.Hint == "" {
			t.Fatalf("identity = %+v, want fail with hint", c)
		}
	})
}

func TestRoster(t *testing.T) {
	id, priv := testIdentity(t)
	pub, _, _ := ed25519.GenerateKey(nil)
	rootPub := ed25519.PublicKey(pub)
	now := time.Date(2026, 12, 9, 0, 30, 0, 0, time.UTC)

	t.Run("empty roster warns with join hint", func(t *testing.T) {
		r := newTestRunner(t, t.TempDir(), &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}, roster: []core.Device{}}, nil)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "roster")
		if c.Status != StatusWarn || !strings.Contains(c.Hint, "nexus join") {
			t.Fatalf("roster = %+v, want warn with join hint", c)
		}
	})

	t.Run("non-empty roster passes", func(t *testing.T) {
		r := newTestRunner(t, t.TempDir(), &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}, roster: []core.Device{testDevice("xc", true, now)}}, nil)
		report, _ := runAll(t, r)
		if c := findCheck(t, report.Checks, "roster"); c.Status != StatusPass {
			t.Fatalf("roster = %+v, want pass", c)
		}
	})

	t.Run("roster error fails with hint", func(t *testing.T) {
		r := newTestRunner(t, t.TempDir(), &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}, rosterErr: errors.New("disk error")}, nil)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "roster")
		if c.Status != StatusFail || c.Hint == "" {
			t.Fatalf("roster = %+v, want fail with hint", c)
		}
	})
}

func TestRootKey(t *testing.T) {
	id, priv := testIdentity(t)
	pub, _, _ := ed25519.GenerateKey(nil)
	rootPub := ed25519.PublicKey(pub)
	_, rootPriv, _ := ed25519.GenerateKey(nil)

	t.Run("public only passes as non-managing", func(t *testing.T) {
		r := newTestRunner(t, t.TempDir(), &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}}, nil)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "root-key")
		if c.Status != StatusPass || !strings.Contains(c.Detail, "not a managing device") {
			t.Fatalf("root-key = %+v, want pass non-managing", c)
		}
	})

	t.Run("private present passes as managing", func(t *testing.T) {
		r := newTestRunner(t, t.TempDir(), &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub, Private: rootPriv}}, nil)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "root-key")
		if c.Status != StatusPass || !strings.Contains(c.Detail, "managing device") {
			t.Fatalf("root-key = %+v, want pass managing", c)
		}
	})

	// Regression (live test 2026-12-09): a joined member's Root()
	// fails with ErrNotManagingDevice even though the public key is
	// saved; the check must fall back to RootPublic instead of
	// reporting the key missing.
	t.Run("not-managing error falls back to root public key", func(t *testing.T) {
		r := newTestRunner(t, t.TempDir(), &fakeStore{selfID: id, selfPriv: priv, rootErr: identity.ErrNotManagingDevice, rootPub: rootPub}, nil)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "root-key")
		if c.Status != StatusPass || !strings.Contains(c.Detail, "not a managing device") {
			t.Fatalf("root-key = %+v, want pass non-managing via RootPublic", c)
		}
	})

	t.Run("missing root fails with hint", func(t *testing.T) {
		r := newTestRunner(t, t.TempDir(), &fakeStore{selfID: id, selfPriv: priv, rootErr: errors.New("no root.pub")}, nil)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "root-key")
		if c.Status != StatusFail || c.Hint == "" {
			t.Fatalf("root-key = %+v, want fail with hint", c)
		}
	})
}

func TestListener(t *testing.T) {
	id, priv := testIdentity(t)
	pub, _, _ := ed25519.GenerateKey(nil)
	rootPub := ed25519.PublicKey(pub)
	store := &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}, roster: []core.Device{}}

	writeDaemonJSON := func(t *testing.T, home, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(home, "daemon.json"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("no daemon.json warns daemon not running", func(t *testing.T) {
		r := newTestRunner(t, t.TempDir(), store, nil)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "listener")
		if c.Status != StatusWarn || !strings.Contains(c.Detail, "does not appear to be running") {
			t.Fatalf("listener = %+v, want warn daemon-not-running", c)
		}
	})

	t.Run("malformed daemon.json warns", func(t *testing.T) {
		home := t.TempDir()
		writeDaemonJSON(t, home, "{not json")
		r := newTestRunner(t, home, store, nil)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "listener")
		if c.Status != StatusWarn || c.Hint == "" {
			t.Fatalf("listener = %+v, want warn with hint", c)
		}
	})

	t.Run("UDP port occupied passes", func(t *testing.T) {
		home := t.TempDir()
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		port := pc.LocalAddr().(*net.UDPAddr).Port
		writeDaemonJSON(t, home, fmt.Sprintf(`{"pid":1,"listen_addr":":%d"}`, port))
		r := newTestRunner(t, home, store, nil)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "listener")
		if c.Status != StatusPass {
			t.Fatalf("listener = %+v, want pass", c)
		}
	})

	t.Run("UDP port free fails", func(t *testing.T) {
		home := t.TempDir()
		// Pick a free port by binding then releasing it.
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := pc.LocalAddr().(*net.UDPAddr).Port
		pc.Close()
		writeDaemonJSON(t, home, fmt.Sprintf(`{"pid":1,"listen_addr":":%d"}`, port))
		r := newTestRunner(t, home, store, nil)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "listener")
		if c.Status != StatusFail || c.Hint == "" {
			t.Fatalf("listener = %+v, want fail with hint", c)
		}
	})

	t.Run("concrete non-loopback listen address is not probed on loopback (N10)", func(t *testing.T) {
		home := t.TempDir()
		// Occupy the port on loopback: under the old rewrite the
		// probe would have tested 127.0.0.1 and passed, even
		// though daemon.json names 10.255.255.1 — an address this
		// machine does not have. The check must not pass for a
		// listener it never probed.
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		port := pc.LocalAddr().(*net.UDPAddr).Port
		writeDaemonJSON(t, home, fmt.Sprintf(`{"pid":1,"listen_addr":"10.255.255.1:%d"}`, port))
		r := newTestRunner(t, home, store, nil)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "listener")
		if c.Status == StatusPass {
			t.Fatalf("listener = %+v, want not-pass: 10.255.255.1 is not loopback", c)
		}
	})

	t.Run("control plane reachable passes", func(t *testing.T) {
		home := t.TempDir()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
		writeDaemonJSON(t, home, fmt.Sprintf(`{"pid":1,"listen_addr":":4433","control_addr":%q}`, ln.Addr().String()))
		r := newTestRunner(t, home, store, nil)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "listener")
		if c.Status != StatusPass {
			t.Fatalf("listener = %+v, want pass", c)
		}
	})

	t.Run("control plane unreachable fails", func(t *testing.T) {
		home := t.TempDir()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close() // nothing listening now
		writeDaemonJSON(t, home, fmt.Sprintf(`{"pid":1,"listen_addr":":4433","control_addr":%q}`, addr))
		r := newTestRunner(t, home, store, nil)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "listener")
		if c.Status != StatusFail || c.Hint == "" {
			t.Fatalf("listener = %+v, want fail with hint", c)
		}
	})
}

func TestPeerDial(t *testing.T) {
	id, priv := testIdentity(t)
	pub, _, _ := ed25519.GenerateKey(nil)
	rootPub := ed25519.PublicKey(pub)
	now := time.Date(2026, 12, 9, 0, 30, 0, 0, time.UTC)

	t.Run("nil transport warns", func(t *testing.T) {
		peer := testDevice("xc", true, now)
		r := newTestRunner(t, t.TempDir(), &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}, roster: []core.Device{peer}}, nil)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "peer-dial")
		if c.Status != StatusWarn {
			t.Fatalf("peer-dial = %+v, want warn", c)
		}
	})

	t.Run("online peer dial ok passes per peer", func(t *testing.T) {
		peer := testDevice("xc", true, now)
		tr := &fakeTransport{}
		r := newTestRunner(t, t.TempDir(), &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}, roster: []core.Device{peer}}, tr)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "peer-dial/xc")
		if c.Status != StatusPass || !strings.Contains(c.Detail, "rtt") {
			t.Fatalf("peer-dial/xc = %+v, want pass with rtt", c)
		}
		if len(tr.dialed) != 1 || tr.dialed[0] != peer.PeerID {
			t.Fatalf("dialed = %v, want [%x]", tr.dialed, peer.PeerID[:4])
		}
	})

	t.Run("dial failure fails with hint, offline peer skipped", func(t *testing.T) {
		peer := testDevice("xc", true, now)
		off := testDevice("nu", false, now)
		tr := &fakeTransport{dialErr: errors.New("connection refused")}
		r := newTestRunner(t, t.TempDir(), &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}, roster: []core.Device{peer, off}}, tr)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "peer-dial/xc")
		if c.Status != StatusFail || c.Hint == "" {
			t.Fatalf("peer-dial/xc = %+v, want fail with hint", c)
		}
		if len(tr.dialed) != 1 {
			t.Fatalf("dialed %d peers, want 1 (offline skipped)", len(tr.dialed))
		}
	})

	t.Run("revoked peer dial fails naming the revocation", func(t *testing.T) {
		// I4, legacy 5: since the handshake itself refuses a
		// revoked peer, the doctor's dial-only probe now detects
		// revocation — before the fix the dial succeeded (the
		// handshake completed; only stream service was withheld)
		// and the probe passed a revoked peer. The probe surfaces
		// the transport's revocation error verbatim, so the detail
		// names the revocation instead of looking like a network
		// failure.
		peer := testDevice("xc", true, now)
		tr := &fakeTransport{dialErr: errors.New("transport: dial refused: peer 01020304 is revoked")}
		r := newTestRunner(t, t.TempDir(), &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}, roster: []core.Device{peer}}, tr)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "peer-dial/xc")
		if c.Status != StatusFail {
			t.Fatalf("peer-dial/xc = %+v, want fail", c)
		}
		if !strings.Contains(c.Detail, "revoked") {
			t.Fatalf("peer-dial/xc detail = %q, want it to mention the revocation", c.Detail)
		}
	})

	t.Run("self excluded, empty roster passes", func(t *testing.T) {
		self := core.Device{PeerID: id, Name: "self", Addrs: []netip.AddrPort{netip.MustParseAddrPort("10.0.0.1:4433")}, LastSeen: now, Online: true}
		tr := &fakeTransport{}
		r := newTestRunner(t, t.TempDir(), &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}, roster: []core.Device{self}}, tr)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "peer-dial")
		if c.Status != StatusPass {
			t.Fatalf("peer-dial = %+v, want pass (no peers)", c)
		}
		if len(tr.dialed) != 0 {
			t.Fatalf("dialed self: %v", tr.dialed)
		}
	})

	t.Run("no online peers warns", func(t *testing.T) {
		off := testDevice("nu", false, now)
		tr := &fakeTransport{}
		r := newTestRunner(t, t.TempDir(), &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}, roster: []core.Device{off}}, tr)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "peer-dial")
		if c.Status != StatusWarn {
			t.Fatalf("peer-dial = %+v, want warn", c)
		}
	})
}

func TestClock(t *testing.T) {
	id, priv := testIdentity(t)
	pub, _, _ := ed25519.GenerateKey(nil)
	rootPub := ed25519.PublicKey(pub)
	now := time.Date(2026, 12, 9, 0, 30, 0, 0, time.UTC)

	t.Run("sane clock passes", func(t *testing.T) {
		peer := testDevice("xc", true, now.Add(-time.Minute))
		r := newTestRunner(t, t.TempDir(), &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}, roster: []core.Device{peer}}, nil)
		report, _ := runAll(t, r)
		if c := findCheck(t, report.Checks, "clock"); c.Status != StatusPass {
			t.Fatalf("clock = %+v, want pass", c)
		}
	})

	t.Run("future LastSeen warns", func(t *testing.T) {
		peer := testDevice("xc", true, now.Add(2*time.Hour))
		r := newTestRunner(t, t.TempDir(), &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}, roster: []core.Device{peer}}, nil)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "clock")
		if c.Status != StatusWarn || !strings.Contains(c.Detail, "xc") || c.Hint == "" {
			t.Fatalf("clock = %+v, want warn naming xc with hint", c)
		}
	})

	t.Run("roster error warns", func(t *testing.T) {
		r := newTestRunner(t, t.TempDir(), &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}, rosterErr: errors.New("boom")}, nil)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "clock")
		if c.Status != StatusWarn {
			t.Fatalf("clock = %+v, want warn", c)
		}
	})
}

func TestRunStreamsInOrderAndCounts(t *testing.T) {
	id, priv := testIdentity(t)
	pub, _, _ := ed25519.GenerateKey(nil)
	rootPub := ed25519.PublicKey(pub)
	now := time.Date(2026, 12, 9, 0, 30, 0, 0, time.UTC)
	peer := testDevice("xc", true, now)
	store := &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}, roster: []core.Device{peer}}

	r := newTestRunner(t, t.TempDir(), store, &fakeTransport{})
	report, emitted := runAll(t, r)
	if len(emitted) != len(report.Checks) {
		t.Fatalf("emitted %d checks, report has %d", len(emitted), len(report.Checks))
	}
	for i := range emitted {
		if emitted[i] != report.Checks[i] {
			t.Fatalf("emitted[%d] != report.Checks[%d]", i, i)
		}
	}
	wantOrder := []string{"state-dir", "identity", "roster", "root-key", "recovery", "listener", "startup", "tun", "controller", "relay-counters", "peer-dial/xc", "clock"}
	if len(report.Checks) != len(wantOrder) {
		t.Fatalf("got %d checks, want %d: %v", len(report.Checks), len(wantOrder), report.Checks)
	}
	for i, name := range wantOrder {
		if report.Checks[i].Name != name {
			t.Fatalf("check %d = %q, want %q", i, report.Checks[i].Name, name)
		}
	}
	// state-dir passes (TempDir), identity/roster/root-key pass,
	// recovery passes (public-only root: not a managing device),
	// listener warns (no daemon.json), startup warns (no daemon.json),
	// tun warns (no daemon.json), controller warns (no daemon.json),
	// relay-counters passes (no activity yet), peer-dial passes,
	// clock passes.
	if report.Passed != 8 || report.Warned != 4 || report.Failed != 0 {
		t.Fatalf("counts = %d/%d/%d, want 8/4/0", report.Passed, report.Warned, report.Failed)
	}
	if report.HasFailure() {
		t.Fatal("HasFailure true, want false")
	}
	if report.Summary != "8 passed, 4 warning, 0 failed" {
		t.Fatalf("summary = %q", report.Summary)
	}
}

func TestReportJSONRoundTrip(t *testing.T) {
	id, priv := testIdentity(t)
	pub, _, _ := ed25519.GenerateKey(nil)
	rootPub := ed25519.PublicKey(pub)
	r := newTestRunner(t, t.TempDir(), &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}, roster: []core.Device{}}, nil)
	report, _ := runAll(t, r)
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.Summary != report.Summary || len(back.Checks) != len(report.Checks) {
		t.Fatalf("round trip mismatch: %+v vs %+v", back, report)
	}
	if !strings.Contains(string(raw), `"status":"pass"`) {
		t.Fatalf("JSON missing pass status: %s", raw)
	}
	// Every failing check must carry a hint.
	for _, c := range back.Checks {
		if c.Status == StatusFail && c.Hint == "" {
			t.Fatalf("failing check %q has no hint", c.Name)
		}
	}
}

func TestLoopbackAddr(t *testing.T) {
	cases := map[string]string{
		":4433":          "127.0.0.1:4433",
		"0.0.0.0:4433":   "127.0.0.1:4433",
		"[::]:4433":      "127.0.0.1:4433",
		"127.0.0.1:4433": "127.0.0.1:4433",
		// N10: a concrete listen address is probed as written —
		// rewriting it to loopback would probe a different
		// listener and could pass or fail for the wrong daemon.
		"10.144.144.4:4433": "10.144.144.4:4433",
		"192.168.1.10:4433": "192.168.1.10:4433",
		"daemon.local:4433": "daemon.local:4433",
		"localhost:4433":    "localhost:4433",
		"not-an-address":    "not-an-address",
	}
	for in, want := range cases {
		if got := loopbackAddr(in); got != want {
			t.Fatalf("loopbackAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestRunnerSkipRemote: the DoctorService RunChecks include_remote=false
// case — peer-dial checks are omitted entirely and the transport is
// never dialled. The default (SkipRemote false) still dials, so a
// regression here would silently re-enable remote probes.
func TestRunnerSkipRemote(t *testing.T) {
	id, priv := testIdentity(t)
	pub, _, _ := ed25519.GenerateKey(nil)
	rootPub := ed25519.PublicKey(pub)
	now := time.Date(2026, 12, 9, 0, 30, 0, 0, time.UTC)
	peer := testDevice("xc", true, now)
	store := &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}, roster: []core.Device{peer}}
	tr := &fakeTransport{}

	skipped, err := NewRunner(Options{
		HomeDir:    t.TempDir(),
		Store:      store,
		Transport:  tr,
		SkipRemote: true,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	report, _ := runAll(t, skipped)
	for _, c := range report.Checks {
		if strings.HasPrefix(c.Name, "peer-dial") {
			t.Fatalf("SkipRemote run emitted %q, want no peer-dial check", c.Name)
		}
	}
	if len(tr.dialed) != 0 {
		t.Fatalf("SkipRemote dialled %d peers, want 0", len(tr.dialed))
	}

	// Same store, SkipRemote false: the peer is dialled exactly once.
	full, err := NewRunner(Options{
		HomeDir:   t.TempDir(),
		Store:     store,
		Transport: tr,
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	report, _ = runAll(t, full)
	if c := findCheck(t, report.Checks, "peer-dial/xc"); c.Status != StatusPass {
		t.Fatalf("full run peer-dial/xc = %+v, want pass", c)
	}
	if len(tr.dialed) != 1 {
		t.Fatalf("full run dialled %d peers, want 1", len(tr.dialed))
	}

	// WithSkipRemote derives a skipping runner without mutating the
	// original: the original still dials afterwards.
	derived := full.WithSkipRemote()
	report, _ = runAll(t, derived)
	for _, c := range report.Checks {
		if strings.HasPrefix(c.Name, "peer-dial") {
			t.Fatalf("WithSkipRemote run emitted %q, want no peer-dial check", c.Name)
		}
	}
	if len(tr.dialed) != 1 {
		t.Fatalf("WithSkipRemote dialled, want 0 extra dials (got %d total)", len(tr.dialed))
	}
	report, _ = runAll(t, full)
	if c := findCheck(t, report.Checks, "peer-dial/xc"); c.Status != StatusPass {
		t.Fatalf("original runner after WithSkipRemote: peer-dial/xc = %+v, want pass", c)
	}
}

func TestTUNCheck(t *testing.T) {
	id, priv := testIdentity(t)
	pub, _, _ := ed25519.GenerateKey(nil)
	rootPub := ed25519.PublicKey(pub)
	store := &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}, roster: []core.Device{}}

	// fakeIfaces is the injected interface list: nexus0 holding
	// 100.64.1.2, plus loopback.
	fakeIfaces := func() ([]InterfaceInfo, error) {
		return []InterfaceInfo{
			{Name: "lo", Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
			{Name: "nexus0", Addrs: []netip.Addr{netip.MustParseAddr("100.64.1.2")}},
		}, nil
	}
	newRunner := func(t *testing.T, home string, ifaces func() ([]InterfaceInfo, error)) *Runner {
		t.Helper()
		r, err := NewRunner(Options{
			HomeDir: home, Store: store, Transport: nil,
			ListInterfaces: ifaces,
			Now:            func() time.Time { return time.Date(2026, 12, 9, 0, 30, 0, 0, time.UTC) },
		})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	writeDaemonJSON := func(t *testing.T, home, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(home, "daemon.json"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("no daemon.json warns", func(t *testing.T) {
		r := newRunner(t, t.TempDir(), fakeIfaces)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "tun")
		if c.Status != StatusWarn || !strings.Contains(c.Detail, "does not appear to be running") {
			t.Fatalf("tun = %+v, want warn daemon-not-running", c)
		}
	})

	t.Run("daemon.json without TUN status warns", func(t *testing.T) {
		home := t.TempDir()
		writeDaemonJSON(t, home, `{"pid":1,"listen_addr":":4433"}`)
		r := newRunner(t, home, fakeIfaces)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "tun")
		if c.Status != StatusWarn || !strings.Contains(c.Detail, "predates TUN") {
			t.Fatalf("tun = %+v, want warn predates-TUN", c)
		}
	})

	t.Run("tun_ok false warns with the recorded reason", func(t *testing.T) {
		home := t.TempDir()
		writeDaemonJSON(t, home, `{"pid":1,"listen_addr":":4433","tun_name":"nexus0","tun_addr":"100.64.1.2","tun_ok":false,"tun_error":"permission denied creating the TUN device"}`)
		r := newRunner(t, home, fakeIfaces)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "tun")
		if c.Status != StatusWarn || !strings.Contains(c.Detail, "permission denied") {
			t.Fatalf("tun = %+v, want warn with the recorded reason", c)
		}
	})

	t.Run("tun_ok true with the live interface passes", func(t *testing.T) {
		home := t.TempDir()
		writeDaemonJSON(t, home, `{"pid":1,"listen_addr":":4433","tun_name":"nexus0","tun_addr":"100.64.1.2","tun_ok":true}`)
		r := newRunner(t, home, fakeIfaces)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "tun")
		if c.Status != StatusPass || !strings.Contains(c.Detail, "100.64.0.0/10") {
			t.Fatalf("tun = %+v, want pass naming the TUN network", c)
		}
	})

	// Live regression (xc 2026-12-09): net.ParseCIDR hands back a
	// 16-byte IPv4-mapped IPv6 slice, so a lister that does not
	// Unmap reports the interface address as ::ffff:100.64.1.2
	// and the check failed on a healthy interface. The comparison
	// must match the 4-in-6 form too.
	t.Run("tun_ok true with a 4-in-6 interface address passes", func(t *testing.T) {
		home := t.TempDir()
		writeDaemonJSON(t, home, `{"pid":1,"listen_addr":":4433","tun_name":"nexus0","tun_addr":"100.64.1.2","tun_ok":true}`)
		r := newRunner(t, home, func() ([]InterfaceInfo, error) {
			return []InterfaceInfo{
				{Name: "lo", Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
				{Name: "nexus0", Addrs: []netip.Addr{netip.MustParseAddr("::ffff:100.64.1.2")}},
			}, nil
		})
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "tun")
		if c.Status != StatusPass {
			t.Fatalf("tun = %+v, want pass for the 4-in-6 form of the recorded address", c)
		}
	})

	t.Run("tun_ok true but the interface lost its address fails", func(t *testing.T) {
		home := t.TempDir()
		writeDaemonJSON(t, home, `{"pid":1,"listen_addr":":4433","tun_name":"nexus0","tun_addr":"100.64.9.9","tun_ok":true}`)
		r := newRunner(t, home, fakeIfaces)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "tun")
		if c.Status != StatusFail || c.Hint == "" {
			t.Fatalf("tun = %+v, want fail with hint", c)
		}
	})

	t.Run("tun_ok true but the interface is gone fails", func(t *testing.T) {
		home := t.TempDir()
		writeDaemonJSON(t, home, `{"pid":1,"listen_addr":":4433","tun_name":"nexus0","tun_addr":"100.64.1.2","tun_ok":true}`)
		r := newRunner(t, home, func() ([]InterfaceInfo, error) {
			return []InterfaceInfo{{Name: "lo", Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}}, nil
		})
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "tun")
		if c.Status != StatusFail || !strings.Contains(c.Detail, "no such interface") {
			t.Fatalf("tun = %+v, want fail missing-interface", c)
		}
	})

	t.Run("tun_ok true with an unusable address fails", func(t *testing.T) {
		home := t.TempDir()
		writeDaemonJSON(t, home, `{"pid":1,"listen_addr":":4433","tun_name":"nexus0","tun_addr":"not-an-address","tun_ok":true}`)
		r := newRunner(t, home, fakeIfaces)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "tun")
		if c.Status != StatusFail {
			t.Fatalf("tun = %+v, want fail bad-address", c)
		}
	})

	t.Run("interface listing error warns", func(t *testing.T) {
		home := t.TempDir()
		writeDaemonJSON(t, home, `{"pid":1,"listen_addr":":4433","tun_name":"nexus0","tun_addr":"100.64.1.2","tun_ok":true}`)
		r := newRunner(t, home, func() ([]InterfaceInfo, error) {
			return nil, errors.New("cannot list interfaces")
		})
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "tun")
		if c.Status != StatusWarn {
			t.Fatalf("tun = %+v, want warn list-error", c)
		}
	})
}

// TestControllerCheck (I5-D6, M7 note): the external-controller
// check reads daemon.json's controller_ok (start-time status) and
// live-probes /version, so a controller that died after start is
// caught too. Severity is warn throughout — the controller is the
// diagnosis API only; the daemon keeps serving QUIC and the entry
// with it down.
func TestControllerCheck(t *testing.T) {
	id, priv := testIdentity(t)
	pub, _, _ := ed25519.GenerateKey(nil)
	rootPub := ed25519.PublicKey(pub)
	store := &fakeStore{selfID: id, selfPriv: priv, root: identity.RootKey{Public: rootPub}, roster: []core.Device{}}
	newRunner := func(t *testing.T, home string) *Runner {
		t.Helper()
		r, err := NewRunner(Options{
			HomeDir: home, Store: store, Transport: nil,
			Now: func() time.Time { return time.Date(2026, 12, 9, 0, 30, 0, 0, time.UTC) },
		})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	writeDaemonJSON := func(t *testing.T, home, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(home, "daemon.json"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// versionServer answers /version the way mihomo's controller
	// does; its addr (host:port, no scheme) goes into daemon.json.
	versionServer := func(t *testing.T, body string) (addr string) {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/version" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, body)
		}))
		t.Cleanup(srv.Close)
		return strings.TrimPrefix(srv.URL, "http://")
	}
	deadAddr := func(t *testing.T) string {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close()
		return addr
	}

	t.Run("no daemon.json warns", func(t *testing.T) {
		r := newRunner(t, t.TempDir())
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "controller")
		if c.Status != StatusWarn || !strings.Contains(c.Detail, "does not appear to be running") {
			t.Fatalf("controller = %+v, want warn daemon-not-running", c)
		}
	})

	t.Run("no controller configured passes", func(t *testing.T) {
		home := t.TempDir()
		writeDaemonJSON(t, home, `{"pid":1,"listen_addr":":4433"}`)
		r := newRunner(t, home)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "controller")
		if c.Status != StatusPass || !strings.Contains(c.Detail, "not configured") {
			t.Fatalf("controller = %+v, want pass not-configured", c)
		}
	})

	t.Run("controller_ok false warns with the recorded reason", func(t *testing.T) {
		home := t.TempDir()
		writeDaemonJSON(t, home, `{"pid":1,"listen_addr":":4433","controller_ok":false,"controller_error":"external-controller 127.0.0.1:9090 already in use: bind: address already in use","controller_addr":"127.0.0.1:9090"}`)
		r := newRunner(t, home)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "controller")
		if c.Status != StatusWarn || !strings.Contains(c.Detail, "already in use") {
			t.Fatalf("controller = %+v, want warn with the recorded reason", c)
		}
		if c.Hint == "" {
			t.Fatalf("controller = %+v, want a hint", c)
		}
	})

	t.Run("controller_ok true with a live controller passes", func(t *testing.T) {
		home := t.TempDir()
		addr := versionServer(t, `{"version":"Meta v1.19.34"}`)
		writeDaemonJSON(t, home, fmt.Sprintf(`{"pid":1,"listen_addr":":4433","controller_ok":true,"controller_addr":%q}`, addr))
		r := newRunner(t, home)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "controller")
		if c.Status != StatusPass || !strings.Contains(c.Detail, "answering /version") {
			t.Fatalf("controller = %+v, want pass answering-/version", c)
		}
	})

	t.Run("controller_ok true but the controller is gone warns", func(t *testing.T) {
		home := t.TempDir()
		writeDaemonJSON(t, home, fmt.Sprintf(`{"pid":1,"listen_addr":":4433","controller_ok":true,"controller_addr":%q}`, deadAddr(t)))
		r := newRunner(t, home)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "controller")
		if c.Status != StatusWarn || !strings.Contains(c.Detail, "does not answer now") {
			t.Fatalf("controller = %+v, want warn dead-after-start", c)
		}
	})

	t.Run("controller_ok true but a squatter answers without a version warns", func(t *testing.T) {
		home := t.TempDir()
		addr := versionServer(t, `{}`)
		writeDaemonJSON(t, home, fmt.Sprintf(`{"pid":1,"listen_addr":":4433","controller_ok":true,"controller_addr":%q}`, addr))
		r := newRunner(t, home)
		report, _ := runAll(t, r)
		c := findCheck(t, report.Checks, "controller")
		if c.Status != StatusWarn || !strings.Contains(c.Detail, "does not answer now") {
			t.Fatalf("controller = %+v, want warn: a bare TCP listener is not mihomo's controller", c)
		}
	})
}

// TestRecoveryCheck (R144, I5-C3): the recovery check passes for a
// verified manager and for non-managers (the code lives elsewhere),
// warns for an unverified manager, and passes with no network yet.
func TestRecoveryCheck(t *testing.T) {
	id, priv := testIdentity(t)
	pub := priv.Public().(ed25519.PublicKey)
	managerRoot := identity.RootKey{Public: pub, Private: priv}
	now := time.Date(2026, 12, 9, 0, 30, 0, 0, time.UTC)

	cases := []struct {
		name   string
		store  *fakeStore
		status Status
	}{
		{"verified manager", &fakeStore{selfID: id, selfPriv: priv, root: managerRoot,
			recovery: identity.RecoveryCheck{Generation: 1, Verified: true, VerifiedAt: now}}, StatusPass},
		{"unverified manager", &fakeStore{selfID: id, selfPriv: priv, root: managerRoot,
			recovery: identity.RecoveryCheck{Generation: 1}}, StatusWarn},
		{"non-manager", &fakeStore{selfID: id, selfPriv: priv,
			root: identity.RootKey{Public: pub}}, StatusPass},
		{"no network", &fakeStore{selfID: id, selfPriv: priv, rootErr: identity.ErrNoRoot}, StatusPass},
		{"recovery read error", &fakeStore{selfID: id, selfPriv: priv, root: managerRoot,
			recoveryErr: errors.New("boom")}, StatusWarn},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newTestRunner(t, t.TempDir(), tc.store, nil)
			if got := r.checkRecovery(); got.Status != tc.status {
				t.Fatalf("checkRecovery = %q (%s), want %q", got.Status, got.Detail, tc.status)
			}
		})
	}
}

// TestStartupCheck (R154, I5-C3): the startup check reports the
// redacted args summary, and warns when a restart is pending —
// either because an upgrade is staged awaiting restart, or because
// the binary on disk no longer matches the hash the running daemon
// recorded at start.
func TestStartupCheck(t *testing.T) {
	id, priv := testIdentity(t)
	store := &fakeStore{selfID: id, selfPriv: priv}
	writeDaemon := func(t *testing.T, dir string, st daemonStatus) {
		t.Helper()
		raw, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "daemon.json"), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("no daemon", func(t *testing.T) {
		r := newTestRunner(t, t.TempDir(), store, nil)
		if got := r.checkStartup(); got.Status != StatusWarn {
			t.Fatalf("checkStartup = %q, want warn", got.Status)
		}
	})
	t.Run("running, args shown, no restart pending", func(t *testing.T) {
		dir := t.TempDir()
		writeDaemon(t, dir, daemonStatus{Version: "0.1.0",
			StartedAtUnix: time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC).Unix(),
			ArgsSummary:   "nexus daemon --listen :4433",
			BinarySHA256:  executableSHA256Prefix()})
		r := newTestRunner(t, dir, store, nil)
		got := r.checkStartup()
		if got.Status != StatusPass {
			t.Fatalf("checkStartup = %q (%s), want pass", got.Status, got.Detail)
		}
		if !strings.Contains(got.Detail, "nexus daemon --listen :4433") {
			t.Fatalf("detail %q does not contain the args summary", got.Detail)
		}
	})
	t.Run("binary replaced under the daemon", func(t *testing.T) {
		dir := t.TempDir()
		writeDaemon(t, dir, daemonStatus{Version: "0.1.0",
			StartedAtUnix: time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC).Unix(),
			ArgsSummary:   "nexus daemon",
			BinarySHA256:  "deadbeefdeadbeef"})
		r := newTestRunner(t, dir, store, nil)
		got := r.checkStartup()
		if got.Status != StatusWarn || !strings.Contains(got.Detail, "restart pending") {
			t.Fatalf("checkStartup = %q (%s), want warn with restart pending", got.Status, got.Detail)
		}
	})
	t.Run("upgrade staged awaiting restart", func(t *testing.T) {
		dir := t.TempDir()
		writeDaemon(t, dir, daemonStatus{Version: "0.1.0",
			StartedAtUnix: time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC).Unix(),
			ArgsSummary:   "nexus daemon",
			BinarySHA256:  executableSHA256Prefix()})
		up := `{"state":"awaiting-restart","target_version":"0.1.1"}`
		if err := os.WriteFile(filepath.Join(dir, "upgrade.json"), []byte(up), 0o600); err != nil {
			t.Fatal(err)
		}
		r := newTestRunner(t, dir, store, nil)
		got := r.checkStartup()
		if got.Status != StatusWarn || !strings.Contains(got.Detail, "restart pending: upgrade to 0.1.1") {
			t.Fatalf("checkStartup = %q (%s), want warn with staged upgrade", got.Status, got.Detail)
		}
	})
}
