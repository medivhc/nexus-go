package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/identity"
)

// TestIdentifyRoundTrip: the identify pre-flight against a real manager
// Server returns the manager's PeerID and root public key, verified
// against the manager's device key. This is the end-to-end manager
// authentication that the join exchange now runs before the code is
// presented — including over a relay, where TLS ends at the relay.
func TestIdentifyRoundTrip(t *testing.T) {
	m := setupManager(t, 10*time.Minute)
	client := newFakeTransport(t, m.hub)
	res, err := IdentifyManager(context.Background(), client, []netip.AddrPort{mustAddr(m.addr)}, JoinOptions{})
	if err != nil {
		t.Fatalf("IdentifyManager failed: %v", err)
	}
	if res.Manager != m.manager.PeerID {
		t.Fatalf("identified manager = %x, want %x", res.Manager, m.manager.PeerID)
	}
	var wantRoot [32]byte
	copy(wantRoot[:], m.root.Public)
	if !bytes.Equal(res.Root, wantRoot[:]) {
		t.Fatalf("identified root = %x, want %x", res.Root, wantRoot)
	}
}

// TestIdentifyRejectsWrongPeer: with --expect-peer set to a PeerID that
// is not the manager, identify fails before any join code is presented.
func TestIdentifyRejectsWrongPeer(t *testing.T) {
	m := setupManager(t, 10*time.Minute)
	client := newFakeTransport(t, m.hub)
	wrong, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := IdentifyManager(context.Background(), client, []netip.AddrPort{mustAddr(m.addr)}, JoinOptions{ExpectPeer: wrong}); err == nil {
		t.Fatal("expected IdentifyManager with a wrong --expect-peer to fail")
	} else if !strings.Contains(err.Error(), "identity mismatch") {
		t.Fatalf("error should mention identity mismatch, got: %v", err)
	}
}

// TestIdentifyRejectsWrongRoot: with --expect-root-fingerprint set to a
// root that is not the manager's, identify fails before the code is
// presented.
func TestIdentifyRejectsWrongRoot(t *testing.T) {
	m := setupManager(t, 10*time.Minute)
	client := newFakeTransport(t, m.hub)
	wrong, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := IdentifyManager(context.Background(), client, []netip.AddrPort{mustAddr(m.addr)}, JoinOptions{ExpectRootFingerprint: wrong}); err == nil {
		t.Fatal("expected IdentifyManager with a wrong root fingerprint to fail")
	} else if !strings.Contains(err.Error(), "identity mismatch") {
		t.Fatalf("error should mention identity mismatch, got: %v", err)
	}
}

// TestIdentifyHandlerRefusesNonManager: a node that holds a device key
// but no root (not a managing device) refuses identify instead of
// signing a root it does not hold.
func TestIdentifyHandlerRefusesNonManager(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hub := newFakeHub()
	tr := newFakeTransport(t, hub)
	addr := mustAddr("127.0.0.1:14480")
	if err := tr.Listen(addr); err != nil {
		t.Fatal(err)
	}
	store := newMemStore(tr.self, tr.priv, identity.RootKey{})
	srv := &Server{Transport: tr, Store: store, Self: tr.self}
	go func() {
		_ = srv.Serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		_ = tr.Close()
	})
	client := newFakeTransport(t, hub)
	if _, err := IdentifyManager(ctx, client, []netip.AddrPort{addr}, JoinOptions{}); err == nil {
		t.Fatal("expected IdentifyManager against a non-manager to fail")
	} else if !strings.Contains(err.Error(), "not the manager") {
		t.Fatalf("error should mention not the manager, got: %v", err)
	}
}

// TestIdentifySignatureBindsNonce: the identify signature covers the
// nonce, so a signature captured from one attempt does not verify under
// another attempt's nonce — a replayed identify answer cannot
// authenticate a fresh challenge.
func TestIdentifySignatureBindsNonce(t *testing.T) {
	pub, priv, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var root [32]byte
	copy(root[:], pub[:])
	nonceA := [32]byte{1}
	nonceB := [32]byte{2}
	sig := ed25519.Sign(priv, identifySigningBytes(nonceA[:], pub, root[:]))
	if !ed25519.Verify(pub[:], identifySigningBytes(nonceA[:], pub, root[:]), sig) {
		t.Fatal("identify signature does not verify under its own nonce")
	}
	if ed25519.Verify(pub[:], identifySigningBytes(nonceB[:], pub, root[:]), sig) {
		t.Fatal("identify signature verifies under a different nonce: replayable")
	}
	// Tampering with the manager or the root also breaks the signature.
	var otherRoot [32]byte
	otherRoot[0] = 0xff
	if ed25519.Verify(pub[:], identifySigningBytes(nonceA[:], pub, otherRoot[:]), sig) {
		t.Fatal("identify signature verifies under a different root")
	}
}
