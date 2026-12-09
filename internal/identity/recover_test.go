package identity

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
)

func TestShamirRoundTrip(t *testing.T) {
	mgr := openTestStore(t)
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	gen, err := mgr.RootGeneration()
	if err != nil {
		t.Fatalf("RootGeneration: %v", err)
	}
	shares, err := SplitRoot(root, gen)
	if err != nil {
		t.Fatalf("SplitRoot: %v", err)
	}
	if len(shares) != 3 {
		t.Fatalf("SplitRoot returned %d shares, want 3", len(shares))
	}
	// Every pair of the 3 shares must recover the root.
	for i := 0; i < 3; i++ {
		for j := i + 1; j < 3; j++ {
			got, gotGen, err := CombineRoot([]string{shares[i], shares[j]})
			if err != nil {
				t.Fatalf("CombineRoot shares %d,%d: %v", i, j, err)
			}
			if gotGen != gen {
				t.Fatalf("CombineRoot generation %d, want %d", gotGen, gen)
			}
			if string(got.Public) != string(root.Public) {
				t.Fatalf("CombineRoot shares %d,%d rebuilt the wrong key", i, j)
			}
		}
	}
	// All three together also work.
	got, _, err := CombineRoot(shares)
	if err != nil {
		t.Fatalf("CombineRoot all shares: %v", err)
	}
	if string(got.Public) != string(root.Public) {
		t.Fatal("CombineRoot with all shares rebuilt the wrong key")
	}
}

func TestShamirLosingOneShareRecoversLosingTwoFails(t *testing.T) {
	mgr := openTestStore(t)
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	shares, err := mgr.SplitRecoveryShares()
	if err != nil {
		t.Fatalf("SplitRecoveryShares: %v", err)
	}
	// Lose any one share: the remaining two recover.
	for drop := 0; drop < 3; drop++ {
		var kept []string
		for i, s := range shares {
			if i != drop {
				kept = append(kept, s)
			}
		}
		got, _, err := CombineRoot(kept)
		if err != nil {
			t.Fatalf("CombineRoot without share %d: %v", drop, err)
		}
		if string(got.Public) != string(root.Public) {
			t.Fatalf("CombineRoot without share %d rebuilt the wrong key", drop)
		}
	}
	// Lose two shares: one share alone must fail, explicitly.
	for i, s := range shares {
		if _, _, err := CombineRoot([]string{s}); err == nil {
			t.Fatalf("CombineRoot with only share %d succeeded, want failure", i)
		}
	}
	if _, _, err := CombineRoot(nil); err == nil {
		t.Fatal("CombineRoot with no shares succeeded, want failure")
	}
}

func TestShamirSharesFromDifferentCodesDoNotMix(t *testing.T) {
	mgr := openTestStore(t)
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	gen, _ := mgr.RootGeneration()
	a, err := SplitRoot(root, gen)
	if err != nil {
		t.Fatalf("SplitRoot: %v", err)
	}
	b, err := SplitRoot(root, gen)
	if err != nil {
		t.Fatalf("SplitRoot: %v", err)
	}
	// Two shares with the same x from different splits: duplicate-x
	// rejection, or a wrong key — never a silent success with the
	// right key from mismatched material. Mixing share 0 of A with
	// share 1 of B interpolates a different polynomial.
	got, _, err := CombineRoot([]string{a[0], b[1]})
	if err == nil && string(got.Public) == string(root.Public) {
		t.Fatal("mixed shares from two splits rebuilt the original key (should be impossible)")
	}
	// Duplicate share (same x twice) is rejected.
	if _, _, err := CombineRoot([]string{a[0], a[0]}); err == nil {
		t.Fatal("CombineRoot with a duplicated share succeeded, want failure")
	}
}

func TestShareChecksumCatchesTypos(t *testing.T) {
	mgr := openTestStore(t)
	if _, err := mgr.InitAsManager(); err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	shares, err := mgr.SplitRecoveryShares()
	if err != nil {
		t.Fatalf("SplitRecoveryShares: %v", err)
	}
	// Flip one base32 character in the middle of a share.
	bad := []rune(shares[0])
	for i, r := range bad {
		if r != '-' {
			if r == 'A' {
				bad[i] = 'B'
			} else {
				bad[i] = 'A'
			}
			break
		}
	}
	if _, _, err := CombineRoot([]string{string(bad), shares[1]}); err == nil {
		t.Fatal("CombineRoot with a mistyped share succeeded, want failure")
	}
	// Separators and case are tolerated; a truncated share is not.
	compact := strings.ReplaceAll(shares[0], "-", "")
	compact = strings.ToLower(compact)
	if _, _, err := CombineRoot([]string{compact, shares[1]}); err != nil {
		t.Fatalf("CombineRoot with separators stripped / lowercased: %v", err)
	}
	if _, _, err := CombineRoot([]string{shares[0][:20], shares[1]}); err == nil {
		t.Fatal("CombineRoot with a truncated share succeeded, want failure")
	}
}

func TestRecoverRootOnFreshDevice(t *testing.T) {
	mgr := openTestStore(t)
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	shares, err := mgr.SplitRecoveryShares()
	if err != nil {
		t.Fatalf("SplitRecoveryShares: %v", err)
	}
	// A fresh device (no root at all) recovers the manager identity.
	fresh := openTestStore(t)
	if err := fresh.RecoverRoot(shares[:2]); err != nil {
		t.Fatalf("RecoverRoot: %v", err)
	}
	got, err := fresh.Root()
	if err != nil {
		t.Fatalf("Root after recovery: %v", err)
	}
	if string(got.Public) != string(root.Public) {
		t.Fatal("recovered root public key does not match the original")
	}
	// The recovered device is now a manager: it can verify its own shares.
	if err := fresh.VerifyRecoveryShares(shares[1:]); err != nil {
		t.Fatalf("VerifyRecoveryShares after recovery: %v", err)
	}
	// Shares from another network do not install.
	other := openTestStore(t)
	if _, err := other.InitAsManager(); err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	otherShares, err := other.SplitRecoveryShares()
	if err != nil {
		t.Fatalf("SplitRecoveryShares: %v", err)
	}
	if err := fresh.RecoverRoot(otherShares[:2]); !errors.Is(err, ErrRecoveryMismatch) {
		t.Fatalf("RecoverRoot with foreign shares = %v, want ErrRecoveryMismatch", err)
	}
	// SplitRoot refuses a non-manager root.
	plain := openTestStore(t)
	if _, err := SplitRoot(RootKey{Public: ed25519.PublicKey(make([]byte, 32))}, 1); err == nil {
		t.Fatal("SplitRoot without a private key succeeded, want error")
	}
	_ = plain
}

// TestContainsRecoveryShareEmbedded (m5, fix-i4-review1): a share
// embedded in a longer token — e.g. a JSON blob — must still be
// found. The old token-split missed it (the token carries the
// "share":" prefix and the closing quote), so such a value could
// have been stored in the Vault, violating R145.
func TestContainsRecoveryShareEmbedded(t *testing.T) {
	mgr := openTestStore(t)
	root, err := mgr.InitAsManager()
	if err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	gen, err := mgr.RootGeneration()
	if err != nil {
		t.Fatalf("RootGeneration: %v", err)
	}
	shares, err := SplitRoot(root, gen)
	if err != nil {
		t.Fatalf("SplitRoot: %v", err)
	}
	share := shares[0]
	bare := strings.ReplaceAll(share, "-", "")
	// Corrupt the last character with a *different* canonical final
	// character. A share's last base32 character carries only its top
	// 2 bits (39 bytes = 312 bits over 63 chars), so the only
	// canonical final characters are "0", "8", "G", "R" (values
	// 0/8/16/24) — and the decoder ignores the low 3 trailing bits,
	// so e.g. "V" still parses exactly as "R". The old fixed "0"
	// was a no-op whenever the share already ended in "0" (1/4 of
	// shares, uniform over the four), so the corrupt case flaked
	// about one run in four (CI + sandbox -count=50 reproduction).
	last := share[len(share)-1]
	repl := byte('0')
	if last == '0' {
		repl = '8'
	}
	corrupt := share[:len(share)-1] + string(repl)
	cases := []struct {
		name  string
		value string
		want  bool
	}{
		{"bare share", share, true},
		{"json grouped", `{"share":"` + share + `","note":"x"}`, true},
		{"json bare", `{"share":"` + bare + `"}`, true},
		{"prefixed", "share=" + share, true},
		{"suffixed", share + ";", true},
		{"three shares space-separated", strings.Join(shares, " "), true},
		{"random secret", "top-secret-value-123", false},
		{"random 63-char crockford run", strings.Repeat("A", 63), false},
		{"corrupt share in json", `{"share":"` + corrupt + `"}`, false},
	}
	for _, c := range cases {
		if got := ContainsRecoveryShare(c.value); got != c.want {
			t.Errorf("ContainsRecoveryShare(%s) = %v, want %v", c.name, got, c.want)
		}
	}
	// Every other canonical final character must also fail: the
	// checksum covers the last character's significant bits, so a
	// genuine last-character change is always caught.
	for _, alt := range []byte{'0', '8', 'G', 'R'} {
		if alt == share[len(share)-1] {
			continue
		}
		if got := ContainsRecoveryShare(`{"share":"` + share[:len(share)-1] + string(alt) + `"}`); got {
			t.Errorf("ContainsRecoveryShare(corrupt last char %q) = true, want false", alt)
		}
	}
}

// TestRecoveryCheckRecord (R144, I5-C3): the verification record is
// absent until the operator records it, survives a store reopen,
// and resets on rotation (the new code has not been copied yet).
func TestRecoveryCheckRecord(t *testing.T) {
	mgr := openTestStore(t)
	if _, err := mgr.InitAsManager(); err != nil {
		t.Fatalf("InitAsManager: %v", err)
	}
	check, err := mgr.RecoveryCheck()
	if err != nil {
		t.Fatalf("RecoveryCheck: %v", err)
	}
	if check.Verified || check.Generation != 1 {
		t.Fatalf("fresh check = %+v, want unverified generation 1", check)
	}
	if err := mgr.RecordRecoveryVerified(); err != nil {
		t.Fatalf("RecordRecoveryVerified: %v", err)
	}
	check, err = mgr.RecoveryCheck()
	if err != nil {
		t.Fatalf("RecoveryCheck after record: %v", err)
	}
	if !check.Verified || check.Generation != 1 || check.VerifiedAt.IsZero() {
		t.Fatalf("recorded check = %+v, want verified generation 1", check)
	}
	// A rotation invalidates the record: the new generation's code
	// has not been copied or verified.
	if _, err := mgr.RotateRoot(); err != nil {
		t.Fatalf("RotateRoot: %v", err)
	}
	check, err = mgr.RecoveryCheck()
	if err != nil {
		t.Fatalf("RecoveryCheck after rotation: %v", err)
	}
	if check.Verified || check.Generation != 2 {
		t.Fatalf("post-rotation check = %+v, want unverified generation 2", check)
	}
	// Verifying the new code records generation 2.
	if err := mgr.RecordRecoveryVerified(); err != nil {
		t.Fatalf("RecordRecoveryVerified after rotation: %v", err)
	}
	check, err = mgr.RecoveryCheck()
	if err != nil {
		t.Fatalf("RecoveryCheck after second record: %v", err)
	}
	if !check.Verified || check.Generation != 2 {
		t.Fatalf("second recorded check = %+v, want verified generation 2", check)
	}
}
