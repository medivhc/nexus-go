package identity

import (
	"errors"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

func TestJoinCodeFormat(t *testing.T) {
	mgr := openTestStore(t)
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	code, err := NewJoinCode(root, time.Hour)
	if err != nil {
		t.Fatalf("NewJoinCode: %v", err)
	}
	if err := ValidateJoinCodeFormat(code); err != nil {
		t.Fatalf("fresh code fails format check: %v (%q)", err, code)
	}
	for _, bad := range []string{
		"", "ABCDEF", "ABCDEF-GHIJK", "ABCDEF-GHIJKLM", // wrong lengths
		"ABCDEF_GHIJKL", // wrong separator
		"ABCDE0-GHIJKL", // 0 not in alphabet
		"ABCDEI-GHIJKL", // I not in alphabet
		"ABCDEL-GHIJKL", // L not in alphabet
		"abcdef-ghijkl", // lower case
	} {
		if err := ValidateJoinCodeFormat(bad); err == nil {
			t.Fatalf("code %q passed format check, want rejection", bad)
		}
	}
	// Non-positive TTL and missing root are refused at issue time.
	if _, err := NewJoinCode(root, 0); err == nil {
		t.Fatal("NewJoinCode with zero TTL succeeded, want error")
	}
	if _, err := NewJoinCode(RootKey{}, time.Hour); err == nil {
		t.Fatal("NewJoinCode without a root succeeded, want error")
	}
}

func TestJoinCodeSingleUseAndExpiry(t *testing.T) {
	mgr := openTestStore(t)
	if _, err := mgr.InitAsManager(); err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	// A code that expires before it is used fails.
	short, err := mgr.IssueJoinCode(20 * time.Millisecond)
	if err != nil {
		t.Fatalf("IssueJoinCode: %v", err)
	}
	time.Sleep(40 * time.Millisecond)
	if err := mgr.VerifyJoinCode(short); !errors.Is(err, ErrJoinCodeExpired) {
		t.Fatalf("expired code verify = %v, want ErrJoinCodeExpired", err)
	}
	// A good code verifies exactly once.
	code, err := mgr.IssueJoinCode(time.Hour)
	if err != nil {
		t.Fatalf("IssueJoinCode: %v", err)
	}
	if err := mgr.VerifyJoinCode(code); err != nil {
		t.Fatalf("first verify: %v", err)
	}
	if err := mgr.VerifyJoinCode(code); !errors.Is(err, ErrJoinCodeUsed) {
		t.Fatalf("second verify = %v, want ErrJoinCodeUsed", err)
	}
	// A code that was never issued is not found.
	if err := mgr.VerifyJoinCode("AAAAAA-AAAAAA"); !errors.Is(err, ErrJoinCodeNotFound) {
		t.Fatalf("unknown code verify = %v, want ErrJoinCodeNotFound", err)
	}
	// A revoked code is refused even before use.
	rev, err := mgr.IssueJoinCode(time.Hour)
	if err != nil {
		t.Fatalf("IssueJoinCode: %v", err)
	}
	if err := mgr.RevokeJoinCode(rev); err != nil {
		t.Fatalf("RevokeJoinCode: %v", err)
	}
	if err := mgr.VerifyJoinCode(rev); !errors.Is(err, ErrJoinCodeRevoked) {
		t.Fatalf("revoked code verify = %v, want ErrJoinCodeRevoked", err)
	}
}

// TestJoinCodeCheckConsumeSplit: Check leaves the code usable (repeatable
// and non-consuming); Consume spends it; a second Consume, and a Check
// after Consume, both report already-used.
func TestJoinCodeCheckConsumeSplit(t *testing.T) {
	mgr := openTestStore(t)
	if _, err := mgr.InitAsManager(); err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	code, err := mgr.IssueJoinCode(time.Hour)
	if err != nil {
		t.Fatalf("IssueJoinCode: %v", err)
	}
	// Check twice: still valid, still unspent.
	for i := 0; i < 2; i++ {
		if err := mgr.CheckJoinCode(code); err != nil {
			t.Fatalf("check %d: %v", i, err)
		}
	}
	if err := mgr.ConsumeJoinCode(code); err != nil {
		t.Fatalf("consume: %v", err)
	}
	if err := mgr.CheckJoinCode(code); !errors.Is(err, ErrJoinCodeUsed) {
		t.Fatalf("check after consume = %v, want ErrJoinCodeUsed", err)
	}
	if err := mgr.ConsumeJoinCode(code); !errors.Is(err, ErrJoinCodeUsed) {
		t.Fatalf("second consume = %v, want ErrJoinCodeUsed", err)
	}
	// Consume of an unknown / expired / revoked code fails without effect.
	if err := mgr.ConsumeJoinCode("AAAAAA-AAAAAA"); !errors.Is(err, ErrJoinCodeNotFound) {
		t.Fatalf("consume unknown = %v, want ErrJoinCodeNotFound", err)
	}
}

func TestJoinCodeNeedsManager(t *testing.T) {
	plain := openTestStore(t) // never initialised as a manager
	if _, err := plain.IssueJoinCode(time.Hour); !errors.Is(err, ErrNoRoot) {
		t.Fatalf("IssueJoinCode without root = %v, want ErrNoRoot", err)
	}
}

func TestJoinLocalPath(t *testing.T) {
	mgr := openTestStore(t)
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	code, err := mgr.IssueJoinCode(time.Hour)
	if err != nil {
		t.Fatalf("IssueJoinCode: %v", err)
	}
	entry, err := mgr.Join(code)
	if err != nil {
		t.Fatalf("Join: %v", err)
	}
	if string(entry.Root) != string(root.Public) {
		t.Fatal("Join entry carries the wrong root public key")
	}
	selfID, _ := mgr.Self()
	if entry.Self.PeerID != selfID {
		t.Fatal("Join entry Self is not the local device")
	}
	if len(entry.Roster) == 0 {
		t.Fatal("Join entry has an empty roster")
	}
	v, err := mgr.RosterVersion()
	if err != nil {
		t.Fatalf("RosterVersion: %v", err)
	}
	if entry.Version != v {
		t.Fatalf("Join entry version %d, want %d", entry.Version, v)
	}
	// The same code cannot admit a second device.
	if _, err := mgr.Join(code); !errors.Is(err, ErrJoinCodeUsed) {
		t.Fatalf("second Join = %v, want ErrJoinCodeUsed", err)
	}
	// A mistyped code fails before any store lookup.
	if _, err := mgr.Join("not-a-code"); !errors.Is(err, ErrJoinCodeInvalid) {
		t.Fatalf("Join with bad format = %v, want ErrJoinCodeInvalid", err)
	}
}

func TestApplyJoinResult(t *testing.T) {
	mgr := openTestStore(t)
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	// Simulate the remote flow: the manager admits the joiner's device
	// (signed roster entry), then ships a RosterEntry addressed to it.
	joiner := openTestStore(t)
	joinerID, _ := joiner.Self()
	joinerDev := core.Device{PeerID: joinerID, Name: "laptop", Version: "0.1.0"}
	sig, err := SignDevice(root, joinerDev)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	if err := mgr.AddDevice(joinerDev, sig); err != nil {
		t.Fatalf("AddDevice: %v", err)
	}
	roster, err := mgr.Roster()
	if err != nil {
		t.Fatalf("Roster: %v", err)
	}
	version, err := mgr.RosterVersion()
	if err != nil {
		t.Fatalf("RosterVersion: %v", err)
	}
	entry := RosterEntry{Self: joinerDev, Root: root.Public, Roster: roster, Version: version}

	// A fresh device applies the entry it received from the manager.
	if err := joiner.ApplyJoinResult(entry); err != nil {
		t.Fatalf("ApplyJoinResult: %v", err)
	}
	pub, err := joiner.RootPublic()
	if err != nil {
		t.Fatalf("joiner RootPublic: %v", err)
	}
	if string(pub) != string(entry.Root) {
		t.Fatal("joiner stored the wrong root public key")
	}
	if _, err := joiner.Root(); !errors.Is(err, ErrNotManagingDevice) {
		t.Fatalf("joiner Root = %v, want ErrNotManagingDevice", err)
	}
	joinerRoster, err := joiner.Roster()
	if err != nil {
		t.Fatalf("joiner Roster: %v", err)
	}
	if len(joinerRoster) != len(entry.Roster) {
		t.Fatalf("joiner roster has %d devices, want %d", len(joinerRoster), len(entry.Roster))
	}
	// An entry addressed to a different device is refused.
	other := openTestStore(t)
	if err := other.ApplyJoinResult(entry); err == nil {
		t.Fatal("ApplyJoinResult for another device succeeded, want error")
	}
	// A second network's entry is refused on the already-joined device.
	mgr2 := openTestStore(t)
	root2, err := mgr2.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	sig2, err := SignDevice(root2, joinerDev)
	if err != nil {
		t.Fatalf("SignDevice: %v", err)
	}
	if err := mgr2.AddDevice(joinerDev, sig2); err != nil {
		t.Fatalf("AddDevice: %v", err)
	}
	roster2, _ := mgr2.Roster()
	version2, _ := mgr2.RosterVersion()
	entry2 := RosterEntry{Self: joinerDev, Root: root2.Public, Roster: roster2, Version: version2}
	if err := joiner.ApplyJoinResult(entry2); err == nil {
		t.Fatal("ApplyJoinResult for a different network succeeded, want error")
	}
}
