package relay

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
)

// TestStampSignVerifyRoundTrip: a self-stamp signs and verifies; any
// tampering with the covered fields (target, originator, timestamp) or
// the signature itself fails verification.
func TestStampSignVerifyRoundTrip(t *testing.T) {
	id, priv, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	target, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	isMember := func(p core.PeerID) bool { return p == id }
	now := time.Now()

	stamp := SignOriginatorStamp(priv, id, target, id, now)
	if len(stamp) != stampLen {
		t.Fatalf("stamp length = %d, want %d", len(stamp), stampLen)
	}
	got, err := verifyStamp(stamp, target, isMember, now)
	if err != nil {
		t.Fatalf("verify valid stamp: %v", err)
	}
	if got != id {
		t.Fatalf("originator = %x, want %x", got, id)
	}

	// Tamper with the originator: the signature no longer matches.
	bad := append([]byte(nil), stamp...)
	bad[1] ^= 0xff
	if _, err := verifyStamp(bad, target, isMember, now); err == nil {
		t.Fatal("tampered originator verified")
	}
	// Tamper with the target: a stamp for one target is not valid for
	// another (the signature covers the target).
	otherTarget, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyStamp(stamp, otherTarget, isMember, now); err == nil {
		t.Fatal("stamp for another target verified")
	}
	// Tamper with the signature bytes.
	badSig := append([]byte(nil), stamp...)
	badSig[50] ^= 0xff
	if _, err := verifyStamp(badSig, target, isMember, now); err == nil {
		t.Fatal("tampered signature verified")
	}
	// A signer that is not a roster member is refused even with a
	// valid signature — but only for an ATTESTATION (signer !=
	// originator). A self-stamp needs no membership: the signature
	// itself proves key ownership (see verifyStamp).
	other, otherPriv, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	attested := SignOriginatorStamp(otherPriv, other, target, id, now)
	if _, err := verifyStamp(attested, target, func(core.PeerID) bool { return false }, now); err == nil {
		t.Fatal("non-member attestation verified")
	} else if !strings.Contains(err.Error(), "not a roster member") {
		t.Fatalf("wrong error for non-member attester: %v", err)
	}
	// The same non-member's SELF-stamp verifies: it proves the sender
	// holds that key, and admission (not the stamp) decides whether
	// the sender may use the relay.
	selfStamped := SignOriginatorStamp(otherPriv, other, target, other, now)
	if _, err := verifyStamp(selfStamped, target, func(core.PeerID) bool { return false }, now); err != nil {
		t.Fatalf("non-member self-stamp should verify (key ownership is the proof): %v", err)
	}
	// A stale stamp (valid signature, old timestamp) is refused.
	stale := SignOriginatorStamp(priv, id, target, id, now.Add(-10*time.Minute))
	if _, err := verifyStamp(stale, target, isMember, now); err == nil {
		t.Fatal("stale stamp verified")
	}
	// A stamp from the near future beyond the skew window is refused.
	future := SignOriginatorStamp(priv, id, target, id, now.Add(10*time.Minute))
	if _, err := verifyStamp(future, target, isMember, now); err == nil {
		t.Fatal("futuristic stamp verified")
	}
}

// stampNet is a fake network for the stamp end-to-end tests:
// requester -> relay -> target (capture endpoint). Every member carries
// production DefaultCaps (relay=1 for all).
type stampNet struct {
	hub       *fakeHub
	root      identity.RootKey
	requester *fakeTransport
	relay     *fakeTransport
	target    *fakeTransport
	devs      map[string]core.Device
	ep        *captureEndpoint
	cancel    context.CancelFunc
}

func setupStampNet(t *testing.T) *stampNet {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	hub := newFakeHub()
	root := newRootKey(t)

	mk := func(addr string) (*fakeTransport, core.Device) {
		tr := newFakeTransport(t, hub)
		d := core.Device{
			PeerID:   tr.self,
			Name:     core.NodeID("node-" + addr[len(addr)-2:]),
			Addrs:    []netip.AddrPort{mustAddr(addr)},
			Caps:     DefaultCaps(),
			Version:  Version,
			LastSeen: time.Now(),
			Online:   true,
		}
		return tr, d
	}
	requesterTr, requesterDev := mk("127.0.0.1:14550")
	relayTr, relayDev := mk("127.0.0.1:14551")
	targetTr, targetDev := mk("127.0.0.1:14553")

	all := []core.Device{requesterDev, relayDev, targetDev}
	relayStore := rosterStore(t, relayTr.self, relayTr.priv, root, all...)
	targetStore := rosterStore(t, targetTr.self, targetTr.priv, root, all...)

	if err := relayTr.Listen(mustAddr("127.0.0.1:14551")); err != nil {
		t.Fatal(err)
	}
	if err := targetTr.Listen(mustAddr("127.0.0.1:14553")); err != nil {
		t.Fatal(err)
	}
	ep := &captureEndpoint{ch: make(chan core.PeerID, 1)}
	relaySrv := &Server{Transport: relayTr, Store: relayStore, Self: relayTr.self}
	targetSrv := &Server{Transport: targetTr, Store: targetStore, Self: targetTr.self, Endpoint: ep}
	go func() { _ = relaySrv.Serve(ctx) }()
	go func() { _ = targetSrv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = relayTr.Close()
		_ = targetTr.Close()
	})
	return &stampNet{
		hub: hub, root: root,
		requester: requesterTr, relay: relayTr, target: targetTr,
		devs: map[string]core.Device{
			"requester": requesterDev, "relay": relayDev,
			"target": targetDev,
		},
		ep: ep, cancel: cancel,
	}
}

// TestForwarderAcceptsValidSelfStampEndToEnd (Mj1 closing evidence):
// a normal relayed stream through a relay, with every member on
// production DefaultCaps, terminates at the target with the TRUE
// originator — the dialer's self-stamp is verified hop by hop. This is
// the test the old synthetic-caps gate test could not be: the same
// network where a forger's stamp is refused (see
// TestForwarderRejectsForgedSignedStamp) still delivers honest traffic.
func TestForwarderAcceptsValidSelfStampEndToEnd(t *testing.T) {
	n := setupStampNet(t)
	store := rosterStore(t, n.requester.self, n.requester.priv, n.root,
		n.devs["requester"], n.devs["relay"], n.devs["target"])
	pool := NewPool(n.requester, store, n.requester.self)

	conn, err := pool.DialVia(n.devs["relay"].PeerID, n.devs["target"].PeerID)
	if err != nil {
		t.Fatalf("DialVia through relay: %v", err)
	}
	defer conn.Close()
	// The terminating endpoint is served during establishment (the
	// relay acks only after the downstream leg is up, and the endpoint
	// runs right after the ack): wait for it to record the originator.
	// No stream write is needed — the capture endpoint returns as soon
	// as it records `from`, which closes the stream before a write
	// could land.
	select {
	case from := <-n.ep.ch:
		if from != n.requester.self {
			t.Fatalf("endpoint got originator %x, want the requester %x", from, n.requester.self)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("target endpoint never served the relayed stream")
	}
}

// TestRelayAttestsUnstampedOriginator: an UNSTAMPED originator (a client
// that sends an empty establishment payload, as pre-I4 clients did)
// still reaches the target with the true originator: the relay attests
// its authenticated peer, and the target verifies the attestation.
// (True multi-hop chaining, R132, is the m6 track's work: the Forwarder
// forwards a valid stamp verbatim, so the protocol composes with it;
// this test covers the attestation half here.)
func TestRelayAttestsUnstampedOriginator(t *testing.T) {
	n := setupStampNet(t)
	// Open a relay stream from the requester to the relay with an EMPTY
	// establishment payload (no stamp at all).
	stream := openRelayStream(t, n.hub, n.requester, "127.0.0.1:14551", n.devs["target"].PeerID)
	defer stream.Close()
	if _, err := ReadStatusFrame(stream); err != nil {
		t.Fatalf("relay ack: %v", err)
	}
	select {
	case from := <-n.ep.ch:
		if from != n.requester.self {
			t.Fatalf("endpoint got originator %x, want the requester %x (first-hop attestation lost the originator)", from, n.requester.self)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("target endpoint never served the relayed stream")
	}
}
