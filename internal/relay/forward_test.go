package relay

import (
	"context"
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
