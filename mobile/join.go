package mobile

import (
	"strings"

	"github.com/medivhc/nexus-go/internal/identity"
)

// ValidateJoinCode reports whether code is a well-formed join code
// (R79). It checks the 6+6 shape and alphabet only — the same check
// the CLI runs before spending a rendezvous round-trip. It does not
// consult any store and cannot tell whether the code is live, used
// or revoked; the daemon answers that when the app submits it.
// Returns "" when the code is well-formed, otherwise a short
// human-readable reason (never the code itself).
func ValidateJoinCode(code string) string {
	if err := identity.ValidateJoinCodeFormat(NormalizeJoinCode(code)); err != nil {
		return "join code must be 6 characters, a dash, then 6 characters (A-Z, 2-9, no I/L/O/0/1)"
	}
	return ""
}

// NormalizeJoinCode trims surrounding whitespace, removes inner
// spaces (scanners and keyboards both insert them), and upper-cases.
// A QR scan of "abcd ef-ghijk l" and a typed "ABCDEF-GHIJKL" are
// the same code after this.
func NormalizeJoinCode(code string) string {
	code = strings.TrimSpace(code)
	code = strings.ReplaceAll(code, " ", "")
	code = strings.ReplaceAll(code, "\t", "")
	return strings.ToUpper(code)
}

// JoinCodeLooksComplete is the UI helper for the join screen: true
// once the field holds 13 characters in the 6+6 shape, so the app
// can enable the Join button before the user taps it.
func JoinCodeLooksComplete(code string) bool {
	return ValidateJoinCode(code) == ""
}
