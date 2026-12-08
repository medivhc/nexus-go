package relay

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/transport"
)

// openRelayStream dials a node, opens a 0x05 stream and sends one
// establishment frame for target; it returns the stream for reading the
// relay's status answer.
func openRelayStream(t *testing.T, hub *fakeHub, from *fakeTransport, dst string, target core.PeerID) Stream {
	return openRelayStreamStamped(t, hub, from, dst, target, nil)
}

// openRelayStreamStamped is openRelayStream with an establishment-frame
// payload (the originator stamp): it lets a test present a forged
// originator and check that the relay does not believe it.
func openRelayStreamStamped(t *testing.T, hub *fakeHub, from *fakeTransport, dst string, target core.PeerID, payload []byte) Stream {
	t.Helper()
	conn, err := from.Dial(context.Background(), core.PeerID{}, []netip.AddrPort{mustAddr(dst)})
	if err != nil {
		t.Fatalf("dial %s: %v", dst, err)
	}
	t.Cleanup(func() { conn.Close() })
	stream, err := conn.OpenStream(transport.StreamRelay)
	if err != nil {
		t.Fatalf("open relay stream: %v", err)
	}
	if err := WriteKind(stream, byte(transport.StreamRelay)); err != nil {
		t.Fatalf("write kind: %v", err)
	}
	if err := WriteFrame(stream, &nexusv1.RelayFrame{TargetPeerId: append([]byte(nil), target[:]...), Payload: payload}); err != nil {
		t.Fatalf("write establishment frame: %v", err)
	}
	return stream
}

func TestNonRosterRelayRequestRefused(t *testing.T) {
	n := setupRelayNet(t)
	// Outsider: an identity that is in no roster anywhere.
	outsider := newFakeTransport(t, n.hub)
	target := n.devs["target"].PeerID

	stream := openRelayStream(t, n.hub, outsider, "127.0.0.1:14452", target)
	if _, err := ReadStatusFrame(stream); err == nil {
		t.Fatal("expected non-roster relay request to be refused")
	} else if !strings.Contains(err.Error(), "not a roster member") {
		t.Fatalf("refusal should mention roster membership, got: %v", err)
	}
}

func TestRelayToNonRosterTargetRefused(t *testing.T) {
	n := setupRelayNet(t)
	unknown, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	// The requester IS in relay2's roster, but the target is not.
	stream := openRelayStream(t, n.hub, n.requester, "127.0.0.1:14452", unknown)
	if _, err := ReadStatusFrame(stream); err == nil {
		t.Fatal("expected relay to non-roster target to be refused")
	} else if !strings.Contains(err.Error(), "not a roster member") {
		t.Fatalf("refusal should mention roster membership, got: %v", err)
	}
}

// TestForwarderRefusalLogged checks the R129 log line directly against a
// Forwarder wired to a capturing logger (no server involved).
func TestForwarderRefusalLogged(t *testing.T) {
	hub := newFakeHub()
	root := newRootKey(t)
	relayTr := newFakeTransport(t, hub)
	relayAddr := mustAddr("127.0.0.1:14460")
	if err := relayTr.Listen(relayAddr); err != nil {
		t.Fatal(err)
	}
	relayDev := core.Device{PeerID: relayTr.self, Name: "relay", Addrs: []netip.AddrPort{relayAddr}, Caps: map[string]string{"relay": "1"}, Version: Version, LastSeen: time.Now(), Online: true}
	targetTr := newFakeTransport(t, hub)
	targetDev := core.Device{PeerID: targetTr.self, Name: "target", Addrs: []netip.AddrPort{mustAddr("127.0.0.1:14461")}, Version: Version, LastSeen: time.Now(), Online: true}
	// rosterStore keeps only the public key in the store; signing uses the full root.
	store := rosterStore(t, relayTr.self, relayTr.priv, root, relayDev, targetDev)

	lg := &testLogger{}
	fwd := &Forwarder{Self: relayTr.self, Store: store, Transport: relayTr, Logger: lg}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			conn, err := relayTr.Accept(ctx)
			if err != nil {
				return
			}
			go func(c Conn) {
				defer c.Close()
				for {
					s, err := c.AcceptStream(ctx)
					if err != nil {
						return
					}
					go func(st Stream) {
						defer st.Close()
						kind, err := ReadKind(st)
						if err != nil || transport.StreamKind(kind) != transport.StreamRelay {
							return
						}
						_ = fwd.Handle(ctx, c, st)
					}(s)
				}
			}(conn)
		}
	}()

	outsider := newFakeTransport(t, hub)
	stream := openRelayStream(t, hub, outsider, relayAddr.String(), targetDev.PeerID)
	if _, err := ReadStatusFrame(stream); err == nil {
		t.Fatal("expected refusal for outsider")
	}
	// Give the logger a moment to be written by the handler goroutine.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if strings.Contains(lg.String(), "refused") && strings.Contains(lg.String(), "not a roster member") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected refusal log line, got: %q", lg.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestRelayIgnoresForgedOriginatorFromNonMember: an outsider that stamps
// a member's PeerID into the establishment payload is still refused —
// the membership check on the immediate (authenticated) peer runs first,
// so a non-member's payload is never read as an identity.
func TestRelayIgnoresForgedOriginatorFromNonMember(t *testing.T) {
	n := setupRelayNet(t)
	outsider := newFakeTransport(t, n.hub)
	target := n.devs["target"].PeerID
	// Forge the originator stamp as the (member) requester.
	forged := append([]byte(nil), n.requester.self[:]...)
	stream := openRelayStreamStamped(t, n.hub, outsider, "127.0.0.1:14452", target, forged)
	if _, err := ReadStatusFrame(stream); err == nil {
		t.Fatal("expected forged-originator relay request to be refused")
	} else if !strings.Contains(err.Error(), "not a roster member") {
		t.Fatalf("refusal should mention roster membership, got: %v", err)
	}
}

// ---- downstream ack read deadline (N3) ----

// TestForwardDownstreamAckReadDeadline: a target that accepts the
// downstream leg and then goes silent must not hold the forwarder
// goroutine (and the downstream leg) forever — the ack read fails on
// the read deadline and the requester is refused promptly.
func TestForwardDownstreamAckReadDeadline(t *testing.T) {
	old := joinReadTimeout
	joinReadTimeout = 200 * time.Millisecond
	t.Cleanup(func() { joinReadTimeout = old })

	hub := newFakeHub()
	root := newRootKey(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Silent target: listens, reads the kind byte and the
	// establishment frame, then never acks.
	targetTr := newFakeTransport(t, hub)
	targetAddr := mustAddr("127.0.0.1:14480")
	if err := targetTr.Listen(targetAddr); err != nil {
		t.Fatal(err)
	}
	targetDev := core.Device{PeerID: targetTr.self, Name: "silent", Addrs: []netip.AddrPort{targetAddr}, Caps: map[string]string{}, Version: Version, LastSeen: time.Now(), Online: true}
	go func() {
		for {
			conn, err := targetTr.Accept(ctx)
			if err != nil {
				return
			}
			go func(c Conn) {
				defer c.Close()
				for {
					s, err := c.AcceptStream(ctx)
					if err != nil {
						return
					}
					go func(st Stream) {
						defer st.Close()
						if _, err := ReadKind(st); err != nil {
							return
						}
						if _, err := ReadRawFrame(st); err != nil {
							return
						}
						<-ctx.Done()
					}(s)
				}
			}(conn)
		}
	}()

	relayTr := newFakeTransport(t, hub)
	relayAddr := mustAddr("127.0.0.1:14481")
	if err := relayTr.Listen(relayAddr); err != nil {
		t.Fatal(err)
	}
	relayDev := core.Device{PeerID: relayTr.self, Name: "relay", Addrs: []netip.AddrPort{relayAddr}, Caps: map[string]string{"relay": "1"}, Version: Version, LastSeen: time.Now(), Online: true}
	requesterTr := newFakeTransport(t, hub)
	requesterDev := core.Device{PeerID: requesterTr.self, Name: "requester", Addrs: []netip.AddrPort{mustAddr("127.0.0.1:14482")}, Caps: map[string]string{"relay": "1"}, Version: Version, LastSeen: time.Now(), Online: true}
	relayStore := rosterStore(t, relayTr.self, relayTr.priv, root, requesterDev, relayDev, targetDev)
	relaySrv := &Server{Transport: relayTr, Store: relayStore, Self: relayTr.self}
	go func() { _ = relaySrv.Serve(ctx) }()

	t.Cleanup(func() {
		_ = targetTr.Close()
		_ = relayTr.Close()
	})

	stream := openRelayStream(t, hub, requesterTr, relayAddr.String(), targetDev.PeerID)
	// Guarded by a timeout, not a bare blocking read: without the
	// fix the forwarder hangs on the silent ack forever, and the
	// test must fail in seconds instead of hanging the suite.
	type statusResult struct {
		body []byte
		err  error
	}
	statusCh := make(chan statusResult, 1)
	go func() {
		body, err := ReadStatusFrame(stream)
		statusCh <- statusResult{body, err}
	}()
	start := time.Now()
	select {
	case r := <-statusCh:
		if r.err == nil {
			t.Fatal("expected refusal when the target never acks the downstream leg")
		} else if !strings.Contains(r.err.Error(), "target refused") {
			t.Fatalf("refusal should mention the target, got: %v", r.err)
		}
		if dt := time.Since(start); dt > 5*time.Second {
			t.Fatalf("forwarder held the silent target's ack read for %v (no read deadline?)", dt)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("forwarder hung on the silent target's ack read (no read deadline?)")
	}
}

// ---- ack / refusal write deadlines (m4) ----

// TestForwarderRefuseWriteDeadline: refuse() writes its refusal to a
// peer that has stopped reading; the write must be bounded by
// joinWriteTimeout (N5 budget) instead of holding the handler
// goroutine forever. The remote end of the pipe never reads, so
// without the deadline the write would block indefinitely.
func TestForwarderRefuseWriteDeadline(t *testing.T) {
	old := joinWriteTimeout
	joinWriteTimeout = 200 * time.Millisecond
	t.Cleanup(func() { joinWriteTimeout = old })

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	// b is never read: a's writes block until the deadline fires.
	requester, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	fwd := &Forwarder{}
	done := make(chan error, 1)
	go func() {
		done <- fwd.refuse(&fakeStream{Conn: a}, requester, "test refusal")
	}()
	start := time.Now()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "test refusal") {
			t.Fatalf("refuse err = %v, want the refusal reason", err)
		}
		if dt := time.Since(start); dt > 5*time.Second {
			t.Fatalf("refuse held the stalled write for %v (no write deadline?)", dt)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("refuse hung on the stalled refusal write (no write deadline?)")
	}
}

// TestForwarderTerminateAckWriteDeadline: terminate() writes its ack to
// a peer that has stopped reading; the write must be bounded by
// joinWriteTimeout instead of holding the goroutine forever — same
// shape as the refusal write above, same budget.
func TestForwarderTerminateAckWriteDeadline(t *testing.T) {
	old := joinWriteTimeout
	joinWriteTimeout = 200 * time.Millisecond
	t.Cleanup(func() { joinWriteTimeout = old })

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	from, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	fwd := &Forwarder{Endpoint: echoEndpoint{}}
	done := make(chan error, 1)
	go func() {
		done <- fwd.terminate(context.Background(), nil, &fakeStream{Conn: a}, from, from)
	}()
	start := time.Now()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "write ack") {
			t.Fatalf("terminate err = %v, want a write-ack error", err)
		}
		if dt := time.Since(start); dt > 5*time.Second {
			t.Fatalf("terminate held the stalled ack write for %v (no write deadline?)", dt)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("terminate hung on the stalled ack write (no write deadline?)")
	}
}
