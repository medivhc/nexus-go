package relay

import (
	"strings"
	"testing"
	"time"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"net/netip"
)

// signTestFixture is a manager identity (root + device key) with a
// two-device roster, for response-signature tests.
type signTestFixture struct {
	root    identity.RootKey
	store   *memStore
	manager core.Device
	other   core.Device
}

func setupSignFixture(t *testing.T) *signTestFixture {
	t.Helper()
	hub := newFakeHub()
	tr := newFakeTransport(t, hub)
	root := newRootKey(t)
	store := newMemStore(tr.self, tr.priv, root)
	manager := core.Device{
		PeerID: tr.self, Name: "manager",
		Addrs: []netip.AddrPort{mustAddr("127.0.0.1:14433")},
		Caps:  DefaultCaps(), Version: Version, LastSeen: time.Now(), Online: true,
	}
	sig, err := SignRosterEntry(root, manager)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddDevice(manager, sig); err != nil {
		t.Fatal(err)
	}
	otherTr := newFakeTransport(t, hub)
	other := core.Device{
		PeerID: otherTr.self, Name: "laptop",
		Addrs: []netip.AddrPort{mustAddr("127.0.0.1:14434")},
		Caps:  DefaultCaps(), Version: Version, LastSeen: time.Now(), Online: true,
	}
	sig, err = SignRosterEntry(root, other)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddDevice(other, sig); err != nil {
		t.Fatal(err)
	}
	return &signTestFixture{root: root, store: store, manager: manager, other: other}
}

func (f *signTestFixture) signed(t *testing.T) *nexusv1.JoinResponse {
	t.Helper()
	roster, err := f.store.Roster()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := signJoinResponse(f.store, f.other, roster, 2)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func (f *signTestFixture) unsigned(t *testing.T) *nexusv1.JoinResponse {
	t.Helper()
	roster, err := f.store.Roster()
	if err != nil {
		t.Fatal(err)
	}
	return &nexusv1.JoinResponse{
		Self:          deviceToProto(f.other),
		RootPublicKey: append([]byte(nil), f.root.Public...),
		Roster:        devicesToProto(roster),
		RosterVersion: 2,
	}
}

func TestVerifyJoinResponseSigned(t *testing.T) {
	f := setupSignFixture(t)
	if err := verifyJoinResponse(f.signed(t), f.manager.PeerID, true, false, nil); err != nil {
		t.Fatalf("signed response rejected: %v", err)
	}
	// Without an expectation it verifies the same way.
	if err := verifyJoinResponse(f.signed(t), f.manager.PeerID, false, false, nil); err != nil {
		t.Fatalf("signed response without expectation rejected: %v", err)
	}
}

func TestVerifyJoinResponseTamperedEntry(t *testing.T) {
	f := setupSignFixture(t)
	resp := f.signed(t)
	resp.Roster[0].Name = "mallory"
	if err := verifyJoinResponse(resp, f.manager.PeerID, true, false, nil); err == nil {
		t.Fatal("tampered roster entry accepted")
	} else if !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("tamper error = %v, want a signature complaint", err)
	}
}

func TestVerifyJoinResponseSwappedSignatures(t *testing.T) {
	f := setupSignFixture(t)
	resp := f.signed(t)
	if len(resp.Roster) < 2 || len(resp.RosterSignatures) < 2 {
		t.Fatalf("fixture has %d roster entries, want at least 2", len(resp.Roster))
	}
	resp.RosterSignatures[0], resp.RosterSignatures[1] = resp.RosterSignatures[1], resp.RosterSignatures[0]
	if err := verifyJoinResponse(resp, f.manager.PeerID, true, false, nil); err == nil {
		t.Fatal("swapped roster signatures accepted")
	} else if !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("swap error = %v, want a signature complaint", err)
	}
}

func TestVerifyJoinResponseWrongKey(t *testing.T) {
	f := setupSignFixture(t)
	// A response signed by a different manager (different root and
	// device key) must fail even though its own roster signatures
	// verify under its own root: the response signature is checked
	// against the expected manager, not the claimed one.
	attacker := setupSignFixture(t)
	resp := attacker.signed(t)
	if err := verifyJoinResponse(resp, f.manager.PeerID, true, false, nil); err == nil {
		t.Fatal("response signed by another manager accepted")
	} else if !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("wrong-key error = %v, want a signature complaint", err)
	}
}

func TestVerifyJoinResponseLengthMismatch(t *testing.T) {
	f := setupSignFixture(t)
	resp := f.signed(t)
	resp.RosterSignatures = resp.RosterSignatures[:1]
	if err := verifyJoinResponse(resp, f.manager.PeerID, true, false, nil); err == nil {
		t.Fatal("signature/roster length mismatch accepted")
	} else if !strings.Contains(err.Error(), "roster signatures") {
		t.Fatalf("length error = %v, want a count complaint", err)
	}
}

func TestVerifyJoinResponseUnsignedExpectationFails(t *testing.T) {
	f := setupSignFixture(t)
	if err := verifyJoinResponse(f.unsigned(t), f.manager.PeerID, true, false, nil); err == nil {
		t.Fatal("unsigned response with an expectation accepted")
	} else if !strings.Contains(err.Error(), "unsigned") {
		t.Fatalf("unsigned error = %v, want an unsigned complaint", err)
	}
}

func TestVerifyJoinResponseUnsignedDowngrades(t *testing.T) {
	f := setupSignFixture(t)
	var logged []string
	logf := func(format string, args ...any) {
		logged = append(logged, "logged")
	}
	if err := verifyJoinResponse(f.unsigned(t), f.manager.PeerID, false, false, logf); err != nil {
		t.Fatalf("unsigned response without expectation rejected: %v", err)
	}
	if len(logged) != 1 {
		t.Fatalf("downgrade logged %d times, want 1", len(logged))
	}
}

func TestVerifyJoinResponseUnsignedWhenIdentifiedFails(t *testing.T) {
	f := setupSignFixture(t)
	// The manager authenticated via identify but the answer carries
	// no signatures: that is a substitution, not an old manager.
	if err := verifyJoinResponse(f.unsigned(t), f.manager.PeerID, false, true, nil); err == nil {
		t.Fatal("unsigned response from an identified manager accepted")
	} else if !strings.Contains(err.Error(), "unsigned") {
		t.Fatalf("identified-unsigned error = %v, want an unsigned complaint", err)
	}
}

func TestVerifyJoinResponseUnknownAnchorFails(t *testing.T) {
	f := setupSignFixture(t)
	if err := verifyJoinResponse(f.signed(t), core.PeerID{}, true, false, nil); err == nil {
		t.Fatal("signed response with no manager anchor accepted")
	} else if !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("unknown-anchor error = %v, want an unknown-identity complaint", err)
	}
}
