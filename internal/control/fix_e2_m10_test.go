package control

import (
	"errors"
	"fmt"
	"testing"

	"connectrpc.com/connect"

	"github.com/medivhc/nexus-go/internal/share"
)

// TestIsDefinitiveUnusableSentinel (I5-E2, m10): the definitive
// "known but unusable" answer is recognised by the typed sentinel,
// never by a substring of the error text.
//
//   - In-process (or a test fake), errors.Is finds the sentinel
//     through connect.Error's Unwrap chain.
//   - Across the wire connect-go preserves only code + message, so a
//     decoded error is recognised by FailedPrecondition plus the
//     sentinel's exact whole message (simulated here with a fresh
//     errors.New of the same text, which is exactly what the wire
//     decoder builds).
//   - A FailedPrecondition whose message merely CONTAINS the phrase
//     ("... known but unusable ...") must NOT count: the old
//     strings.Contains matched it and would have misread an unrelated
//     failure as evidence the share is dead at its origin.
func TestIsDefinitiveUnusableSentinel(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"bare sentinel", share.ErrKnownUnusable, true},
		{"wrapped sentinel", fmt.Errorf("resolve: %w", share.ErrKnownUnusable), true},
		{"connect-wrapped sentinel", connect.NewError(connect.CodeFailedPrecondition, share.ErrKnownUnusable), true},
		{"wire-decoded sentinel", connect.NewError(connect.CodeFailedPrecondition, errors.New(share.ErrKnownUnusable.Error())), true},
		{"wrong code", connect.NewError(connect.CodeNotFound, share.ErrKnownUnusable), true}, // errors.Is still finds the sentinel in-process
		{"substring false positive", connect.NewError(connect.CodeFailedPrecondition, errors.New("store: entry known but unusable after restart")), false},
		{"plain FailedPrecondition", connect.NewError(connect.CodeFailedPrecondition, errors.New("something else failed")), false},
		{"plain error", errors.New("known but unusable"), false},
	}
	for _, tc := range cases {
		if got := isDefinitiveUnusable(tc.err); got != tc.want {
			t.Errorf("%s: isDefinitiveUnusable(%v) = %v, want %v", tc.name, tc.err, got, tc.want)
		}
	}
}
