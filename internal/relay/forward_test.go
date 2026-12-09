package relay

import (
	"context"
	"encoding/binary"
	"io"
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

// captureEndpoint records the originator (`from`) the Forwarder
// terminated a relayed stream with.
type captureEndpoint struct {
	ch chan core.PeerID
}

func (e *captureEndpoint) ServeRelay(ctx context.Context, from core.PeerID, r io.Reader, w io.Writer) error {
	select {
	case e.ch <- from:
	default:
	}
	return nil
}

// TestForwarderIgnoresForgedOriginatorFromMember (Mj1): a member stamps
// another member's PeerID into the establishment frame as a bare 32-byte
// stamp — the Forwarder must resolve the originator to the authenticated
// requester, not the stamp.
//
// Since I4 the bare stamp is never believed from anyone (not even a
// relay): only a verifiable signed stamp is. The forger here carries
// production DefaultCaps (relay=1, as every member does), so this test
// is the production-default case the old synthetic-caps version of it
// could not prove.
func TestForwarderIgnoresForgedOriginatorFromMember(t *testing.T) {
	n := setupRelayNet(t)
	relay2ID := n.devs["relay2"].PeerID
	// The forger is the target device: a roster member with production
	// DefaultCaps (relay=1, like every member).
	forger := n.devs["target"]
	forged := n.devs["requester"].PeerID

	store := rosterStore(t, n.relay2.self, n.relay2.priv, n.root,
		n.devs["requester"], n.devs["relay1"], n.devs["relay2"], n.devs["target"])
	ep := &captureEndpoint{ch: make(chan core.PeerID, 1)}
	fwd := &Forwarder{Self: n.devs["relay2"].PeerID, Store: store, Endpoint: ep}
	conn := newFakeConn(n.devs["relay2"].PeerID, forger.PeerID)

	clientEnd, serverEnd := net.Pipe()
	defer clientEnd.Close()
	defer serverEnd.Close()
	done := make(chan error, 1)
	go func() { done <- fwd.Handle(context.Background(), conn, &fakeStream{Conn: serverEnd}) }()

	// Establishment frame: target is the relay itself (terminate
	// here), payload is the forged 32-byte stamp.
	if err := WriteFrame(clientEnd, &nexusv1.RelayFrame{
		TargetPeerId: append([]byte(nil), relay2ID[:]...),
		Payload:      append([]byte(nil), forged[:]...),
	}); err != nil {
		t.Fatalf("write establishment frame: %v", err)
	}
	// The terminate path acks before serving the endpoint.
	if _, err := ReadStatusFrame(clientEnd); err != nil {
		t.Fatalf("read ack: %v", err)
	}
	select {
	case from := <-ep.ch:
		if from != forger.PeerID {
			t.Fatalf("endpoint got originator %x, want the authenticated requester %x (forged stamp %x must be ignored)", from, forger.PeerID, forged)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("endpoint never served the relayed stream")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Handle: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Handle did not return")
	}
}

// TestForwarderTrustsSignedStampFromRelay (Mj1): a relay-attested stamp
// IS believed — that is how a multi-hop originator (and a first join via
// relay) reaches the terminating node. The attestation is a signature by
// the relayer over (target, originator), verifiable under the relayer's
// key; a bare 32-byte stamp from the same peer is not (see
// TestForwarderIgnoresForgedOriginatorFromMember).
func TestForwarderTrustsSignedStampFromRelay(t *testing.T) {
	n := setupRelayNet(t)
	relay2ID := n.devs["relay2"].PeerID
	relayer := n.devs["requester"] // Caps relay=1 in setupRelayNet
	stamped := n.devs["target"].PeerID

	store := rosterStore(t, n.relay2.self, n.relay2.priv, n.root,
		n.devs["requester"], n.devs["relay1"], n.devs["relay2"], n.devs["target"])
	ep := &captureEndpoint{ch: make(chan core.PeerID, 1)}
	fwd := &Forwarder{Self: n.devs["relay2"].PeerID, Store: store, Endpoint: ep}
	conn := newFakeConn(n.devs["relay2"].PeerID, relayer.PeerID)

	clientEnd, serverEnd := net.Pipe()
	defer clientEnd.Close()
	defer serverEnd.Close()
	done := make(chan error, 1)
	go func() { done <- fwd.Handle(context.Background(), conn, &fakeStream{Conn: serverEnd}) }()

	// Relay attestation: the relayer signs (target, stamped) with its
	// own key. The forwarder verifies the signature and the relayer's
	// roster membership, then believes the attested originator.
	attested := SignOriginatorStamp(n.requester.priv, relayer.PeerID, relay2ID, stamped, time.Now())
	if err := WriteFrame(clientEnd, &nexusv1.RelayFrame{
		TargetPeerId: append([]byte(nil), relay2ID[:]...),
		Payload:      attested,
	}); err != nil {
		t.Fatalf("write establishment frame: %v", err)
	}
	if _, err := ReadStatusFrame(clientEnd); err != nil {
		t.Fatalf("read ack: %v", err)
	}
	select {
	case from := <-ep.ch:
		if from != stamped {
			t.Fatalf("endpoint got originator %x, want the relay-attested %x", from, stamped)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("endpoint never served the relayed stream")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Handle: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Handle did not return")
	}
}

// TestForwarderRejectsForgedSignedStamp (Mj1): a member presents a
// stamp-sized payload claiming another member as originator, but the
// signature does not verify under the claimed signer — the stream is
// refused outright (fail-closed), and the endpoint never sees it.
func TestForwarderRejectsForgedSignedStamp(t *testing.T) {
	n := setupRelayNet(t)
	relay2ID := n.devs["relay2"].PeerID
	forger := n.devs["target"] // production DefaultCaps member
	victim := n.devs["requester"].PeerID

	store := rosterStore(t, n.relay2.self, n.relay2.priv, n.root,
		n.devs["requester"], n.devs["relay1"], n.devs["relay2"], n.devs["target"])
	ep := &captureEndpoint{ch: make(chan core.PeerID, 1)}
	fwd := &Forwarder{Self: n.devs["relay2"].PeerID, Store: store, Endpoint: ep}
	conn := newFakeConn(n.devs["relay2"].PeerID, forger.PeerID)

	clientEnd, serverEnd := net.Pipe()
	defer clientEnd.Close()
	defer serverEnd.Close()
	done := make(chan error, 1)
	go func() { done <- fwd.Handle(context.Background(), conn, &fakeStream{Conn: serverEnd}) }()

	// Forgery: a stamp claiming the victim as originator, signed by
	// the FORGER's key but naming the victim as signer — the signature
	// cannot verify under the victim's key.
	forged := make([]byte, stampLen)
	forged[0] = stampVersion
	copy(forged[1:33], victim[:])
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(time.Now().Unix()))
	copy(forged[33:41], ts[:])
	copy(forged[105:137], victim[:])
	// Signature bytes (41:105) are zero: they cannot verify.
	if err := WriteFrame(clientEnd, &nexusv1.RelayFrame{
		TargetPeerId: append([]byte(nil), relay2ID[:]...),
		Payload:      forged,
	}); err != nil {
		t.Fatalf("write establishment frame: %v", err)
	}
	if _, err := ReadStatusFrame(clientEnd); err == nil {
		t.Fatal("expected a forged stamp to be refused")
	} else if !strings.Contains(err.Error(), "stamp") {
		t.Fatalf("refusal should mention the stamp, got: %v", err)
	}
	select {
	case from := <-ep.ch:
		t.Fatalf("endpoint served a forged stream as %x", from)
	case <-time.After(200 * time.Millisecond):
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Handle should report the refusal")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Handle did not return")
	}
}

// TestForwarderRejectsStaleStamp (Mj1): a stamp with a valid signature
// but a timestamp far outside the skew window is refused — a captured
// stamp does not stay usable.
func TestForwarderRejectsStaleStamp(t *testing.T) {
	n := setupRelayNet(t)
	relay2ID := n.devs["relay2"].PeerID
	requester := n.devs["requester"]

	store := rosterStore(t, n.relay2.self, n.relay2.priv, n.root,
		n.devs["requester"], n.devs["relay1"], n.devs["relay2"], n.devs["target"])
	ep := &captureEndpoint{ch: make(chan core.PeerID, 1)}
	fwd := &Forwarder{Self: n.devs["relay2"].PeerID, Store: store, Endpoint: ep}
	conn := newFakeConn(n.devs["relay2"].PeerID, requester.PeerID)

	clientEnd, serverEnd := net.Pipe()
	defer clientEnd.Close()
	defer serverEnd.Close()
	done := make(chan error, 1)
	go func() { done <- fwd.Handle(context.Background(), conn, &fakeStream{Conn: serverEnd}) }()

	stale := SignOriginatorStamp(n.requester.priv, requester.PeerID, relay2ID, requester.PeerID, time.Now().Add(-10*time.Minute))
	if err := WriteFrame(clientEnd, &nexusv1.RelayFrame{
		TargetPeerId: append([]byte(nil), relay2ID[:]...),
		Payload:      stale,
	}); err != nil {
		t.Fatalf("write establishment frame: %v", err)
	}
	if _, err := ReadStatusFrame(clientEnd); err == nil {
		t.Fatal("expected a stale stamp to be refused")
	} else if !strings.Contains(err.Error(), "stamp") {
		t.Fatalf("refusal should mention the stamp, got: %v", err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Handle should report the refusal")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Handle did not return")
	}
}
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
