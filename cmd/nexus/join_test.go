package main

import (
	"strings"
	"testing"
)

// TestJoinExpectPeerBadHex: a malformed --expect-peer fails fast with a
// clear message, before any store or transport is touched.
func TestJoinExpectPeerBadHex(t *testing.T) {
	err := cmdJoin([]string{"ABCDEF-GHIJKL", "--via", "127.0.0.1:14433", "--expect-peer", "xyz"})
	if err == nil {
		t.Fatal("expected error for malformed --expect-peer")
	}
	if !strings.Contains(err.Error(), "bad --expect-peer") {
		t.Fatalf("error = %v, want a bad --expect-peer message", err)
	}
}

// TestJoinExpectPeerShortHex: a hex value of the wrong length (62
// characters, 31 bytes) is rejected, not silently truncated.
func TestJoinExpectPeerShortHex(t *testing.T) {
	short := strings.Repeat("ab", 31)
	err := cmdJoin([]string{"ABCDEF-GHIJKL", "--via", "127.0.0.1:14433", "--expect-peer", short})
	if err == nil {
		t.Fatal("expected error for short --expect-peer")
	}
	if !strings.Contains(err.Error(), "bad --expect-peer") {
		t.Fatalf("error = %v, want a bad --expect-peer message", err)
	}
}

// TestJoinExpectPeerAllZero: the all-zero value is rejected, not treated
// as "no expectation". relay uses the zero PeerID as the sentinel for an
// unset ExpectPeer, so accepting 0000…0 would silently disable the check
// the user explicitly asked for (live-test catch 2026-12-09).
func TestJoinExpectPeerAllZero(t *testing.T) {
	zero := strings.Repeat("00", 32)
	err := cmdJoin([]string{"ABCDEF-GHIJKL", "--via", "127.0.0.1:14433", "--expect-peer", zero})
	if err == nil {
		t.Fatal("expected error for all-zero --expect-peer")
	}
	if !strings.Contains(err.Error(), "bad --expect-peer") {
		t.Fatalf("error = %v, want a bad --expect-peer message", err)
	}
}

// TestJoinExpectRootFingerprintBadHex: a malformed
// --expect-root-fingerprint fails fast with a clear message, before
// any store or transport is touched.
func TestJoinExpectRootFingerprintBadHex(t *testing.T) {
	err := cmdJoin([]string{"ABCDEF-GHIJKL", "--via", "127.0.0.1:14433", "--expect-root-fingerprint", "xyz"})
	if err == nil {
		t.Fatal("expected error for malformed --expect-root-fingerprint")
	}
	if !strings.Contains(err.Error(), "bad --expect-root-fingerprint") {
		t.Fatalf("error = %v, want a bad --expect-root-fingerprint message", err)
	}
}

// TestJoinExpectRootFingerprintShortHex: a hex value of the wrong
// length (62 characters, 31 bytes) is rejected, not silently
// truncated.
func TestJoinExpectRootFingerprintShortHex(t *testing.T) {
	short := strings.Repeat("ab", 31)
	err := cmdJoin([]string{"ABCDEF-GHIJKL", "--via", "127.0.0.1:14433", "--expect-root-fingerprint", short})
	if err == nil {
		t.Fatal("expected error for short --expect-root-fingerprint")
	}
	if !strings.Contains(err.Error(), "bad --expect-root-fingerprint") {
		t.Fatalf("error = %v, want a bad --expect-root-fingerprint message", err)
	}
}

// TestJoinExpectRootFingerprintAllZero: the all-zero value is rejected,
// not treated as "no expectation" — the same sentinel collision as
// --expect-peer (relay uses the zero PeerID for an unset expectation).
func TestJoinExpectRootFingerprintAllZero(t *testing.T) {
	zero := strings.Repeat("00", 32)
	err := cmdJoin([]string{"ABCDEF-GHIJKL", "--via", "127.0.0.1:14433", "--expect-root-fingerprint", zero})
	if err == nil {
		t.Fatal("expected error for all-zero --expect-root-fingerprint")
	}
	if !strings.Contains(err.Error(), "bad --expect-root-fingerprint") {
		t.Fatalf("error = %v, want a bad --expect-root-fingerprint message", err)
	}
}
