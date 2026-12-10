package mobile

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/medivhc/nexus-go/internal/routing"
)

// Per-app exit selection (R112). The desktop app rules (R150)
// already exist in routing; Android reuses the same Rule type and
// matching semantics, scoped to the app: an Android rule is always
// L2 (app only, no domain/CIDR), ActionVia, ViaTarget
// "exit:<device>". The Kotlin side enumerates installed packages
// and offers the roster exits; the Go side validates, stores and
// resolves. Rules persist as JSON in the app files dir the Kotlin
// side passes in (app-exits.json, same atomic-rename style as the
// daemon's rules.json).

// appExitFile is the on-disk form.
type appExitFile struct {
	Version uint64         `json:"version"`
	Rules   []routing.Rule `json:"rules"`
}

// SetAppExit records that traffic from app should leave via exit
// (a roster device name, e.g. "xc-pc-linux"). app is the Android
// package name (e.g. "com.example.browser"); exit "" removes the
// app's rule. Returns "" on success, otherwise a reason string.
// (Single string return: gobind cannot bind two non-error return
// values; read the new version back with AppExitVersion.)
func (n *Node) SetAppExit(app, exit string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	app = strings.TrimSpace(app)
	if app == "" {
		return "app package name is empty"
	}
	if strings.ContainsAny(app, " \t\n/") {
		return "app package name must not contain spaces or slashes"
	}
	for i, r := range n.appExits {
		if strings.EqualFold(r.App, app) {
			if exit == "" {
				n.appExits = append(n.appExits[:i], n.appExits[i+1:]...)
			} else {
				n.appExits[i] = appExitRule(app, exit)
			}
			n.bumpAppExitVersionLocked()
			return ""
		}
	}
	if exit == "" {
		return ""
	}
	n.appExits = append(n.appExits, appExitRule(app, exit))
	n.bumpAppExitVersionLocked()
	return ""
}

func appExitRule(app, exit string) routing.Rule {
	return routing.Rule{
		App:       app,
		Action:    routing.ActionVia,
		ViaTarget: "exit:" + exit,
		Priority:  10,
	}
}

// bumpAppExitVersionLocked bumps the version with mu held (only
// called from SetAppExit).
func (n *Node) bumpAppExitVersionLocked() int64 {
	n.appExitVersion++
	return int64(n.appExitVersion)
}

// AppExitVersion returns the Android-local per-app rules version
// (int64 at the boundary: gobind skips uint64, see policy.go).
func (n *Node) AppExitVersion() int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return int64(n.appExitVersion)
}

// AppExitFor resolves the exit for app (R112): the ViaTarget of
// the matching rule ("exit:<device>"), or "" when no rule matches
// the app (default exit applies). dst is accepted for symmetry
// with routing.MatchRule — Android rules are app-only, so it is
// currently unused beyond the match call.
func (n *Node) AppExitFor(app, dst string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	rule, ok := routing.MatchRule(n.appExits, app, dst)
	if !ok {
		return ""
	}
	return rule.ViaTarget
}

// AppExitCount returns how many per-app rules are stored.
func (n *Node) AppExitCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.appExits)
}

// AppExitsJSON returns the stored per-app rules as JSON (for the
// settings UI list), or "[]" when none exist.
func (n *Node) AppExitsJSON() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.appExits) == 0 {
		return "[]"
	}
	b, err := json.Marshal(n.appExits)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// SaveAppExits persists the per-app rules to dir/app-exits.json
// (R112). The write is atomic (temp file + rename) so a killed app
// never leaves a half-written file.
func (n *Node) SaveAppExits(dir string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	f := appExitFile{Version: n.appExitVersion, Rules: n.appExits}
	b, err := json.Marshal(f)
	if err != nil {
		return "cannot encode app exits: " + err.Error()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "cannot create dir: " + err.Error()
	}
	tmp := filepath.Join(dir, "app-exits.json.tmp")
	dst := filepath.Join(dir, "app-exits.json")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return "cannot write app exits: " + err.Error()
	}
	if err := os.Rename(tmp, dst); err != nil {
		return "cannot store app exits: " + err.Error()
	}
	return ""
}

// LoadAppExits restores per-app rules from dir/app-exits.json.
// A missing file is not an error (fresh install). A corrupt file
// is an error and the in-memory rules are left untouched.
func (n *Node) LoadAppExits(dir string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	b, err := os.ReadFile(filepath.Join(dir, "app-exits.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		return "cannot read app exits: " + err.Error()
	}
	var f appExitFile
	if err := json.Unmarshal(b, &f); err != nil {
		return "app exits file is corrupt: " + err.Error()
	}
	for i := range f.Rules {
		if err := routing.ValidateRule(f.Rules[i]); err != nil {
			return fmt.Sprintf("app exits rule %d invalid: %s", i, err.Error())
		}
	}
	n.appExits = f.Rules
	n.appExitVersion = f.Version
	return ""
}
