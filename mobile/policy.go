package mobile

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/medivhc/nexus-go/internal/routing"
)

// Policy cache (R153). The daemon is the source of truth for the
// policy: it assigns the monotonically increasing version (routing
// Engine.RulesVersion) and pushes bundles to the node. The Android
// side keeps the last version it has applied plus the time it
// arrived, so the UI can show the effective version and the app can
// raise a notification the moment a new version lands ("变更发通知
// 即生效"). The rules themselves are validated with the same
// routing.ValidateRule the daemon uses, so a bundle the daemon
// would reject can never be marked applied here.
//
// The policy version and the app-exit version (appexit.go) are
// separate counters on purpose: the daemon owns the former, the
// Android app owns the latter. Merging them would let a local
// per-app edit masquerade as a daemon policy change.

// ApplyPolicy validates a policy bundle and records it as applied.
// rulesJSON is a JSON array of routing.Rule objects (same field
// names as the daemon's rules file). version must be greater than
// the currently applied version — an old or duplicate bundle is
// rejected, never silently re-applied. On success the applied
// version becomes version and the arrival time is recorded.
// Returns "" on success, otherwise a reason string.
//
// The version crosses as int64, not the daemon's uint64: gobind
// silently skips any method mentioning uint64 (bind/genjava.go:
// "TODO(crawshaw): case types.Uint, ... Uint64"), so the exported
// API uses int64 throughout and converts at the boundary.
func (n *Node) ApplyPolicy(rulesJSON string, version int64) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if version <= 0 {
		return fmt.Sprintf("policy version %d is not positive", version)
	}
	if uint64(version) <= n.policyVersion && n.policyVersion != 0 {
		return fmt.Sprintf("stale policy version %d (already at v%d)", version, n.policyVersion)
	}
	var rules []routing.Rule
	dec := json.NewDecoder(strings.NewReader(rulesJSON))
	if err := dec.Decode(&rules); err != nil {
		return "policy is not a valid rules list: " + err.Error()
	}
	for i := range rules {
		if err := routing.ValidateRule(rules[i]); err != nil {
			return fmt.Sprintf("policy rule %d invalid: %s", i, err.Error())
		}
	}
	n.policyRules = rules
	n.policyVersion = uint64(version)
	n.policyChangedMs = nowUnixMilli()
	return ""
}

// PolicyVersion returns the last applied daemon policy version
// (R153), 0 when no policy has ever arrived.
func (n *Node) PolicyVersion() int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return int64(n.policyVersion)
}

// PolicyChangedMs returns the Unix-millisecond arrival time of the
// last applied policy, 0 when none has arrived.
func (n *Node) PolicyChangedMs() int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.policyChangedMs
}

// PolicyChangedSince reports whether a newer policy than version
// has been applied — the Kotlin side polls this after the daemon
// signals a push, and raises the R153 notification when it flips.
func (n *Node) PolicyChangedSince(version int64) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return int64(n.policyVersion) > version
}

// PolicyRuleCount returns how many rules the applied policy holds.
func (n *Node) PolicyRuleCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.policyRules)
}
