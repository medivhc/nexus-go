package relay

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// flakyAcceptTransport wraps a Transport and fails its first Accept
// with a handshake-style error, then delegates. It simulates a client
// that connects and aborts mid-handshake (e.g. a parallel-dial loser
// closed with "dial: superseded").
type flakyAcceptTransport struct {
	Transport
	mu      sync.Mutex
	failed  bool
	failErr error
}

func (f *flakyAcceptTransport) Accept(ctx context.Context) (Conn, error) {
	f.mu.Lock()
	if !f.failed {
		f.failed = true
		err := f.failErr
		f.mu.Unlock()
		return nil, err
	}
	f.mu.Unlock()
	return f.Transport.Accept(ctx)
}

// TestServeSurvivesFailedHandshake (live-test catch 2026-12-09): the xc
// daemon died on the first aborted handshake — Serve returned the first
// Accept error. A failed handshake must be logged and skipped, and the
// server must keep serving the next connection.
func TestServeSurvivesFailedHandshake(t *testing.T) {
	hub := newFakeHub()
	tr := newFakeTransport(t, hub)
	addr := mustAddr("127.0.0.1:14481")
	if err := tr.Listen(addr); err != nil {
		t.Fatal(err)
	}
	root := newRootKey(t)
	store := newMemStore(tr.self, tr.priv, root)
	manager := core.Device{
		PeerID:   tr.self,
		Name:     "manager",
		Addrs:    []netip.AddrPort{addr},
		Caps:     DefaultCaps(),
		Version:  Version,
		LastSeen: time.Now(),
		Online:   true,
	}
	sig, err := SignRosterEntry(root, manager)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddDevice(manager, sig); err != nil {
		t.Fatal(err)
	}
	codes := newMemCodeBook()
	code := "ABCDEF-GHIJKL"
	codes.Issue(code, 10*time.Minute)
	flaky := &flakyAcceptTransport{
		Transport: tr,
		failErr:   errors.New("transport: accept handshake: read handshake: Application error 0x0 (remote): dial: superseded"),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := &Server{Transport: flaky, Store: store, Verifier: codes, Self: tr.self}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx) }()
	t.Cleanup(func() { _ = tr.Close() })

	// The first Accept fails; the join after it must still succeed,
	// proving Serve kept running.
	joiner := newFakeTransport(t, hub)
	entry, err := Join(context.Background(), joiner, []netip.AddrPort{addr}, code, "laptop", []string{"127.0.0.1:14482"}, joiner.self)
	if err != nil {
		t.Fatalf("join after a failed handshake: %v", err)
	}
	if entry == nil || len(entry.Roster) != 2 {
		t.Fatalf("join entry = %+v, want 2-device roster", entry)
	}
	select {
	case err := <-serveErr:
		t.Fatalf("Serve returned early: %v", err)
	default:
	}
}

// alwaysFailAcceptTransport fails every Accept with the same error: a
// client hammering failing handshakes (I5-A4 accept-pressure test).
type alwaysFailAcceptTransport struct {
	Transport
	failErr error
}

func (f *alwaysFailAcceptTransport) Accept(ctx context.Context) (Conn, error) {
	return nil, f.failErr
}

// TestServeAcceptPressureLogs (I5-A4, M-1): when failed accepts arrive
// in a burst (inbound handshakes faster than the serial Accept drain),
// Serve logs one "accept pressure" line per window with per-reason
// counts — the early-warning signal the 2026-12-09 storm lacked — and
// keeps serving. The detector fires at 10 failures in 10s; Serve's
// 50ms error-path pause paces this to ~0.5s.
func TestServeAcceptPressureLogs(t *testing.T) {
	hub := newFakeHub()
	tr := newFakeTransport(t, hub)
	addr := mustAddr("127.0.0.1:14483")
	if err := tr.Listen(addr); err != nil {
		t.Fatal(err)
	}
	root := newRootKey(t)
	store := newMemStore(tr.self, tr.priv, root)
	lg := &testLogger{}
	failErr := errors.New("transport: accept handshake: read handshake: Application error 0x0 (remote): dial: superseded")
	flaky := &alwaysFailAcceptTransport{Transport: tr, failErr: failErr}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := &Server{Transport: flaky, Store: store, Self: tr.self, Logger: lg}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx) }()
	t.Cleanup(func() { _ = tr.Close() })

	deadline := time.Now().Add(10 * time.Second)
	for {
		if strings.Contains(lg.String(), "accept pressure:") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no accept-pressure line in 10s, log so far: %q", lg.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := lg.String(); !strings.Contains(got, "superseded=10") {
		t.Fatalf("pressure line lacks superseded=10: %q", got)
	}
	select {
	case err := <-serveErr:
		t.Fatalf("Serve returned early: %v", err)
	default:
	}
}

// TestServeAcceptPressureLogsRefused (I5-B4, M-2): a burst of refused
// accepts is counted under its own refused= bucket, not lumped into
// other= — ClassifyDialError returns "refused" for these errors, so
// the pressure line's switch must have a case for it.
func TestServeAcceptPressureLogsRefused(t *testing.T) {
	hub := newFakeHub()
	tr := newFakeTransport(t, hub)
	addr := mustAddr("127.0.0.1:14484")
	if err := tr.Listen(addr); err != nil {
		t.Fatal(err)
	}
	root := newRootKey(t)
	store := newMemStore(tr.self, tr.priv, root)
	lg := &testLogger{}
	failErr := errors.New("transport: accept handshake: read handshake: dial tcp 10.0.0.1:4433: connect: connection refused")
	flaky := &alwaysFailAcceptTransport{Transport: tr, failErr: failErr}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := &Server{Transport: flaky, Store: store, Self: tr.self, Logger: lg}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx) }()
	t.Cleanup(func() { _ = tr.Close() })

	deadline := time.Now().Add(10 * time.Second)
	for {
		if strings.Contains(lg.String(), "accept pressure:") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no accept-pressure line in 10s, log so far: %q", lg.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := lg.String(); !strings.Contains(got, "refused=10") {
		t.Fatalf("pressure line lacks refused=10: %q", got)
	}
	if got := lg.String(); !strings.Contains(got, "other=0") {
		t.Fatalf("pressure line lacks other=0 (refused must not fall into other): %q", got)
	}
	select {
	case err := <-serveErr:
		t.Fatalf("Serve returned early: %v", err)
	default:
	}
}

// TestRevokedPeerConnectionRefused (M2): a revoked peer's connection is
// closed in handleConn before any stream is served, so its join fails
// even though the QUIC-level dial itself succeeds.
func TestRevokedPeerConnectionRefused(t *testing.T) {
	m := setupManager(t, 10*time.Minute)
	joiner := newFakeTransport(t, m.hub)
	if err := m.store.Revoke(joiner.self); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := Join(context.Background(), joiner, []netip.AddrPort{mustAddr(m.addr)}, m.code, "laptop", []string{"127.0.0.1:14434"}, joiner.self); err == nil {
		t.Fatal("expected join from a revoked peer to fail")
	}
	// Control: a peer that was never revoked still joins.
	if _, err := m.join(t, m.code, "laptop"); err != nil {
		t.Fatalf("join from a non-revoked peer failed: %v", err)
	}
}

// TestRevokedPeerRefusalLogged checks the handleConn log line directly.
func TestRevokedPeerRefusalLogged(t *testing.T) {
	hub := newFakeHub()
	tr := newFakeTransport(t, hub)
	addr := mustAddr("127.0.0.1:14480")
	if err := tr.Listen(addr); err != nil {
		t.Fatal(err)
	}
	root := newRootKey(t)
	store := newMemStore(tr.self, tr.priv, root)
	lg := &testLogger{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := &Server{Transport: tr, Store: store, Self: tr.self, Logger: lg}
	go func() { _ = srv.Serve(ctx) }()
	t.Cleanup(func() { _ = tr.Close() })

	peer := newFakeTransport(t, hub)
	if err := store.Revoke(peer.self); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	// Dial only: the server must close the connection without serving.
	conn, err := peer.Dial(context.Background(), tr.self, []netip.AddrPort{addr})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if strings.Contains(lg.String(), "revoked") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected revoked-refusal log line, got: %q", lg.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}
