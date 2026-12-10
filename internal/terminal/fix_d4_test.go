package terminal

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// I5-D4 regression tests: (a) the M6 SIGTERM wedge — Manager.Close
// must return when m.mu is held forever; (b) the remote.go:30
// nil-conn panic — Dial must never return (nil, nil).

// TestDialNeverReturnsNilConn (I5-D4 (b)): Dial must never return
// (nil, nil). Dialer.Dial's race() used to return (nil, nil) when
// the winning attempt and the all-done signal became ready together:
// the select picked doneCh, and errors.Join of zero collected
// attempt errors is nil. The caller (openTerminalStream) then
// panicked dereferencing conn.OpenStream (remote.go:30). A tight
// loop of instant dials makes the select collision likely; pre-fix
// this test fails with a nil conn.
func TestDialNeverReturnsNilConn(t *testing.T) {
	direct := &memConn{open: func(byte) (Stream, error) { return nil, nil }}
	d := &Dialer{
		Direct: func(ctx context.Context, p core.PeerID, addrs []netip.AddrPort) (Conn, error) {
			return direct, nil
		},
	}
	for i := 0; i < 3000; i++ {
		conn, err := d.Dial(context.Background(), testPeer(1), testAddrs())
		if err != nil {
			t.Fatalf("dial %d: unexpected error: %v", i, err)
		}
		if conn == nil {
			t.Fatalf("dial %d: Dial returned (nil, nil)", i)
		}
	}
}

// TestDialNilConnIsError (I5-D4 (b)): a dial function that returns
// (nil, nil) — a contract violation by the injected dialer — must
// surface as an error, never as a (nil, nil) Dial result.
func TestDialNilConnIsError(t *testing.T) {
	d := &Dialer{
		Direct: func(ctx context.Context, p core.PeerID, addrs []netip.AddrPort) (Conn, error) {
			return nil, nil
		},
	}
	conn, err := d.Dial(context.Background(), testPeer(1), testAddrs())
	if err == nil {
		t.Fatal("Dial with a (nil, nil) direct attempt returned no error")
	}
	if conn != nil {
		t.Fatal("Dial with a (nil, nil) direct attempt returned a connection")
	}
}

// TestOpenTerminalStreamNilConnGuard (I5-D4 (b)): even if a Dialer
// ever returns (nil, nil), openTerminalStream must fail the exchange
// with an error, never panic on conn.OpenStream (remote.go:30) and
// take the daemon's terminal RPC handler — and the daemon — down
// with it.
func TestOpenTerminalStreamNilConnGuard(t *testing.T) {
	m := NewManager(t.TempDir(), "alpha", testPeer(1), newFakeRoster(), &fakeExecutor{}, &Dialer{
		Direct: func(ctx context.Context, p core.PeerID, addrs []netip.AddrPort) (Conn, error) {
			return nil, nil
		},
	})
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("openTerminalStream panicked on a (nil, nil) dial: %v", r)
		}
	}()
	dev := core.Device{PeerID: testPeer(2), Name: "beta"}
	_, _, err := m.openTerminalStream(context.Background(), dev)
	if err == nil {
		t.Fatal("openTerminalStream with a (nil, nil) dial returned no error")
	}
}

// TestCloseReturnsWhileManagerWedged (I5-D4 (a), M6): fault
// injection — a goroutine holds m.mu forever, the exact lock state
// B1's AttachRemote self-deadlock produced (a handler goroutine
// parked holding m.mu; the deadlock itself is NOT reintroduced — no
// code path here calls saveSoon under m.mu). The daemon's SIGTERM
// shutdown calls termMgr.Close(), which used to block on m.mu
// forever, so the daemon ignored SIGTERM until SIGKILL. Close must
// return within its bound with a wedge error, letting shutdown
// proceed (sessions are not killed or saved in that case — the same
// outcome as a SIGKILL, reached via SIGTERM instead).
func TestCloseReturnsWhileManagerWedged(t *testing.T) {
	m := NewManager(t.TempDir(), "alpha", testPeer(1), newFakeRoster(), &fakeExecutor{}, nil)
	m.closeMuTimeout = 200 * time.Millisecond
	// Hold m.mu like the deadlocked handler did; never release it
	// while Close runs.
	m.mu.Lock()
	done := make(chan error, 1)
	go func() { done <- m.Close() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Close on a wedged manager returned nil error; want a wedge error")
		}
		t.Logf("Close returned wedge error as designed: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("Close blocked past its bound on a wedged manager (SIGTERM would hang forever)")
	}
	m.mu.Unlock()
	// The wedged Close returned before marking the manager closed,
	// so a second Close runs the normal path (cleanup).
	if err := m.Close(); err != nil {
		t.Fatalf("second Close after unwedging: %v", err)
	}
}
