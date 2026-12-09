package routing

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// Rules engine (I4, R150/R100/R107/R108/R110/R125).
//
// A Rule matches traffic by app x domain/CIDR. Four layers (R150),
// most specific first:
//
//	L1  app AND (domain or CIDR) — e.g. "chrome x example.com"
//	L2  app only                 — e.g. "chrome x *"
//	L3  domain or CIDR only      — e.g. "* x example.com"
//	L4  catch-all (no app, no domain, no CIDR) — the MATCH rule
//
// Within a layer the higher Priority wins; ties break by specificity
// (exact domain beats suffix, longer CIDR prefix beats shorter,
// longer domain beats shorter), then by file order (first wins —
// deterministic, no silent reordering).
//
// Matching semantics (one rule): App must match (empty matches any
// app); Domain and CIDR are alternatives — a hostname is tested
// against Domain, an IP literal against CIDR; a rule with both set
// matches a destination if either side matches. Domain "" means "any
// name", CIDR "" means "any address". Exact (R100 --domain-exact)
// requires the hostname to equal the domain exactly; otherwise the
// domain is a suffix match (the domain itself and any subdomain).
//
// Persistence: rules live in <dir>/rules.json (same atomic-rename
// style as services.json), with a monotonically increasing version
// and up to maxRuleHistory prior snapshots. SetRule bumps the
// version; Rollback restores a snapshotted version (R125). The
// built-in DefaultRule (.internal -> direct) is never persisted and
// always sorts below user rules.
//
// Wire note: proto Rule carries exact/via_target/region/fixed
// (P-R2, approved I4); the control adapter maps them straight
// through, and the policy file keeps the same JSON field names.

const (
	// maxRuleHistory is how many prior policy snapshots rules.json keeps.
	maxRuleHistory = 8
	// ReservedInternalPort is the daemon's own mihomo hand-off port
	// (B8): never a user service port, never an entry port.
	ReservedInternalPort = 18081
)

// Exit is one named egress point (R107/R108): a roster device (Peer
// is its .internal name) that may serve as an exit, in a region.
// Region is an opaque label ("cn-east", "us-west", ...); matching is
// exact string equality — no geo-IP lookup is done or implied.
type Exit struct {
	Name   string `json:"name"`
	Region string `json:"region"`
	Peer   string `json:"peer"` // roster device name, e.g. "xc-pc-linux"
}

// ExitPolicy is the egress constraint set (R107): a region all exits
// must satisfy, and/or one fixed exit. When BlockUnmet is true (the
// default for a fixed constraint) an unsatisfiable constraint blocks
// traffic instead of drifting to another exit — "满足不了就阻断、不漂移".
type ExitPolicy struct {
	Region     string `json:"region,omitempty"`
	FixedExit  string `json:"fixed_exit,omitempty"`
	BlockUnmet bool   `json:"block_unmet"`
}

// rulesFile is the on-disk form of the rule set + exits + policy.
type rulesFile struct {
	Version uint64      `json:"version"`
	Rules   []Rule      `json:"rules"`
	Exits   []Exit      `json:"exits,omitempty"`
	Policy  ExitPolicy  `json:"policy"`
	History []rulesSnap `json:"history,omitempty"`
}

// rulesSnap is one prior policy snapshot for Rollback (R125).
type rulesSnap struct {
	Version uint64     `json:"version"`
	Rules   []Rule     `json:"rules"`
	Exits   []Exit     `json:"exits,omitempty"`
	Policy  ExitPolicy `json:"policy"`
}

// RuleJSON is the on-disk field set for Rule (same names as the
// struct; kept explicit so a future field rename does not silently
// change the file format).
type ruleJSON struct {
	App       string `json:"app,omitempty"`
	Domain    string `json:"domain,omitempty"`
	CIDR      string `json:"cidr,omitempty"`
	Action    Action `json:"action"`
	Priority  int    `json:"priority"`
	Exact     bool   `json:"exact,omitempty"`
	ViaTarget string `json:"via_target,omitempty"`
	Region    string `json:"region,omitempty"`
	Fixed     bool   `json:"fixed,omitempty"`
}

// MarshalJSON keeps the rules file stable and explicit.
func (r Rule) MarshalJSON() ([]byte, error) {
	return json.Marshal(ruleJSON{
		App: r.App, Domain: r.Domain, CIDR: r.CIDR, Action: r.Action,
		Priority: r.Priority, Exact: r.Exact, ViaTarget: r.ViaTarget,
		Region: r.Region, Fixed: r.Fixed,
	})
}

// UnmarshalJSON reads the rules file form.
func (r *Rule) UnmarshalJSON(data []byte) error {
	var j ruleJSON
	if err := json.Unmarshal(data, &j); err != nil {
		return err
	}
	*r = Rule{
		App: j.App, Domain: j.Domain, CIDR: j.CIDR, Action: j.Action,
		Priority: j.Priority, Exact: j.Exact, ViaTarget: j.ViaTarget,
		Region: j.Region, Fixed: j.Fixed,
	}
	return nil
}

func (e *Engine) rulesPath() string {
	return filepath.Join(e.Dir, "rules.json")
}

func (e *Engine) loadRulesFile() (*rulesFile, error) {
	data, err := os.ReadFile(e.rulesPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &rulesFile{Version: 0}, nil
		}
		return nil, fmt.Errorf("routing: read rules file: %w", err)
	}
	var f rulesFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("routing: rules file is corrupt: %w", err)
	}
	return &f, nil
}

func (e *Engine) saveRulesFile(f *rulesFile) error {
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(e.Dir, ".rules-*.tmp")
	if err != nil {
		return fmt.Errorf("routing: write rules file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("routing: write rules file: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return fmt.Errorf("routing: write rules file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("routing: write rules file: %w", err)
	}
	if err := os.Rename(tmpName, e.rulesPath()); err != nil {
		return fmt.Errorf("routing: write rules file: %w", err)
	}
	return nil
}

// snapshotOf captures the current policy for the history list.
func snapshotOf(f *rulesFile) rulesSnap {
	return rulesSnap{
		Version: f.Version, Rules: append([]Rule(nil), f.Rules...),
		Exits: append([]Exit(nil), f.Exits...), Policy: f.Policy,
	}
}

// ValidateRule checks one rule before it is stored. It does not check
// shadowing (see CheckRules) — a shadowed rule is stored, with the
// check reporting it, so an operator can see the conflict instead of
// having the write silently refused.
func ValidateRule(r Rule) error {
	if r.Action != ActionDirect && r.Action != ActionVia && r.Action != ActionBlock {
		return fmt.Errorf("routing: rule action must be direct, via or block, got %q", r.Action)
	}
	if r.App == "" && r.Domain == "" && r.CIDR == "" {
		return errors.New("routing: rule matches everything (no app, domain or CIDR): set at least one selector, or use the built-in default")
	}
	if r.Domain != "" {
		d := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(r.Domain, ".")))
		if d == "" || strings.ContainsAny(d, " \t/") {
			return fmt.Errorf("routing: bad rule domain %q", r.Domain)
		}
		for _, label := range strings.Split(d, ".") {
			if !validLabel(label) && label != "*" {
				return fmt.Errorf("routing: bad rule domain %q (label %q)", r.Domain, label)
			}
		}
		if r.Exact && strings.Contains(d, "*") {
			return fmt.Errorf("routing: --domain-exact cannot be combined with a wildcard domain %q", r.Domain)
		}
	}
	if r.App != "" {
		// The app is rendered into a mihomo PROCESS-NAME / AND
		// rule line, which is comma- and parenthesis-delimited:
		// those bytes would break the render (a '/' could never
		// match either — mihomo compares against the executable
		// basename). Fail fast here instead of storing a rule
		// that silently does nothing.
		for _, c := range r.App {
			if c == ',' || c == '(' || c == ')' || c == '/' || c == '\\' || c < ' ' || c == 0x7f {
				return fmt.Errorf("routing: bad rule app %q (must be a process executable basename: no commas, parens, slashes or control characters)", r.App)
			}
		}
		if strings.TrimSpace(r.App) != r.App {
			return fmt.Errorf("routing: bad rule app %q (no surrounding spaces)", r.App)
		}
	}
	if r.CIDR != "" {
		if _, err := netip.ParsePrefix(r.CIDR); err != nil {
			return fmt.Errorf("routing: bad rule CIDR %q: %w", r.CIDR, err)
		}
	}
	if r.Action == ActionVia && r.ViaTarget == "" {
		return errors.New("routing: via rule needs an exit target (ViaTarget: socks5://host:port or exit:<device>)")
	}
	if r.Action != ActionVia && r.ViaTarget != "" {
		return fmt.Errorf("routing: ViaTarget only applies to via rules (action is %q)", r.Action)
	}
	if r.ViaTarget != "" {
		if strings.HasPrefix(r.ViaTarget, "socks5://") {
			rest := strings.TrimPrefix(r.ViaTarget, "socks5://")
			if _, _, err := net.SplitHostPort(rest); err != nil {
				return fmt.Errorf("routing: bad via target %q: %w", r.ViaTarget, err)
			}
		} else if strings.HasPrefix(r.ViaTarget, "exit:") {
			if strings.TrimPrefix(r.ViaTarget, "exit:") == "" {
				return fmt.Errorf("routing: bad via target %q (empty device name)", r.ViaTarget)
			}
		} else {
			return fmt.Errorf("routing: via target %q must be socks5://host:port or exit:<device>", r.ViaTarget)
		}
	}
	return nil
}

// Layer returns the rule's R150 layer: 1 app+(domain|CIDR), 2 app
// only, 3 domain/CIDR only, 4 catch-all.
func (r Rule) Layer() int {
	hasApp := r.App != ""
	hasSel := r.Domain != "" || r.CIDR != ""
	switch {
	case hasApp && hasSel:
		return 1
	case hasApp:
		return 2
	case hasSel:
		return 3
	default:
		return 4
	}
}

// specificity orders rules inside one layer: exact domain first,
// then longer domain, then longer CIDR prefix.
func (r Rule) specificity() (exact int, domainLen int, cidrBits int) {
	if r.Exact {
		exact = 1
	}
	domainLen = len(r.Domain)
	if r.CIDR != "" {
		if p, err := netip.ParsePrefix(r.CIDR); err == nil {
			cidrBits = p.Bits()
		}
	}
	return exact, domainLen, cidrBits
}

// Matches reports whether the rule applies to traffic from app to
// dst, where dst is a hostname or an IP literal. App "" means "any
// app" on the query side and matches only rules with App "" —
// callers that do not know the app pass "" and therefore only see
// app-less rules (layers 3-4), which is the honest reading of an
// app-scoped rule from an app-less query.
func (r Rule) Matches(app, dst string) bool {
	if r.App != "" && !strings.EqualFold(r.App, app) {
		return false
	}
	if r.Domain == "" && r.CIDR == "" {
		return true
	}
	dst = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(dst, ".")))
	if ip, err := netip.ParseAddr(dst); err == nil {
		return r.matchesIP(ip)
	}
	return r.matchesDomain(dst)
}

func (r Rule) matchesDomain(dst string) bool {
	if r.Domain == "" {
		return false
	}
	d := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(r.Domain, ".")))
	if r.Exact {
		return dst == d
	}
	return dst == d || strings.HasSuffix(dst, "."+d)
}

func (r Rule) matchesIP(ip netip.Addr) bool {
	if r.CIDR == "" {
		return false
	}
	p, err := netip.ParsePrefix(r.CIDR)
	if err != nil {
		return false
	}
	return p.Contains(ip)
}

// sortRules orders rules for matching: layer asc, priority desc,
// specificity desc, file order asc (stable).
func sortRules(rules []Rule) []Rule {
	out := append([]Rule(nil), rules...)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Layer() != b.Layer() {
			return a.Layer() < b.Layer()
		}
		if a.Priority != b.Priority {
			return a.Priority > b.Priority
		}
		ae, ad, ac := a.specificity()
		be, bd, bc := b.specificity()
		if ae != be {
			return ae > be
		}
		if ad != bd {
			return ad > bd
		}
		return ac > bc
	})
	return out
}

// MatchRule returns the first matching user rule in R150 order, or
// false when no user rule matches (the caller then falls back to the
// built-in default rule).
func MatchRule(rules []Rule, app, dst string) (Rule, bool) {
	for _, r := range sortRules(rules) {
		if r.Matches(app, dst) {
			return r, true
		}
	}
	return Rule{}, false
}

// --- engine rule operations ---

// Rules returns the stored user rules in R150 match order (most
// specific first). It does not include the built-in default rule;
// ListRules adds that at the end.
func (e *Engine) Rules() ([]Rule, error) {
	e.rulesMu.RLock()
	defer e.rulesMu.RUnlock()
	f, err := e.loadRulesFile()
	if err != nil {
		return nil, err
	}
	return sortRules(f.Rules), nil
}

// RulesVersion returns the current policy version (0 when no rule
// has ever been stored).
func (e *Engine) RulesVersion() (uint64, error) {
	e.rulesMu.RLock()
	defer e.rulesMu.RUnlock()
	f, err := e.loadRulesFile()
	if err != nil {
		return 0, err
	}
	return f.Version, nil
}

// SetRule validates, stores (add or replace by identical selectors)
// and activates one rule. A rule replaces an existing one when app,
// domain, CIDR and exact all match; otherwise it is appended. The
// version bumps, the previous policy is snapshotted for Rollback, and
// the OnRulesChanged hook (mihomo reload, set by the daemon) runs
// after the write. The hook runs outside the lock, so a slow reload
// cannot block concurrent rule reads.
func (e *Engine) SetRule(r Rule) (uint64, error) {
	if err := ValidateRule(r); err != nil {
		return 0, err
	}
	r.Domain = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(r.Domain, ".")))
	e.rulesMu.Lock()
	f, err := e.loadRulesFile()
	if err != nil {
		e.rulesMu.Unlock()
		return 0, err
	}
	f.History = append([]rulesSnap{snapshotOf(f)}, f.History...)
	if len(f.History) > maxRuleHistory {
		f.History = f.History[:maxRuleHistory]
	}
	replaced := false
	for i := range f.Rules {
		if sameSelector(f.Rules[i], r) {
			f.Rules[i] = r
			replaced = true
		}
	}
	if !replaced {
		f.Rules = append(f.Rules, r)
	}
	f.Version++
	if err := e.saveRulesFile(f); err != nil {
		e.rulesMu.Unlock()
		return 0, err
	}
	version := f.Version
	rules := sortRules(f.Rules)
	e.rulesMu.Unlock()
	action := "add"
	if replaced {
		action = "update"
	}
	e.recordRuleChange(r, action, "")
	e.fireRulesChanged(rules)
	return version, nil
}

func sameSelector(a, b Rule) bool {
	return strings.EqualFold(a.App, b.App) &&
		strings.EqualFold(a.Domain, b.Domain) &&
		strings.EqualFold(a.CIDR, b.CIDR) && a.Exact == b.Exact
}

// fireRulesChanged runs the daemon's reload hook, if set.
func (e *Engine) fireRulesChanged(rules []Rule) {
	if e.OnRulesChanged != nil {
		e.OnRulesChanged(rules)
	}
}

// ApplyPolicyBundle replaces the whole policy (rules + exits +
// constraints) at once — the R125 "downlink" shape: one versioned
// bundle, applied atomically, snapshotted for rollback. It is what
// the daemon's --policy-file load uses; SetRule is the single-rule
// equivalent. Invalid rules abort the whole bundle, nothing is
// half-applied.
func (e *Engine) ApplyPolicyBundle(rules []Rule, exits []Exit, policy ExitPolicy) (uint64, error) {
	for _, r := range rules {
		if err := ValidateRule(r); err != nil {
			return 0, err
		}
	}
	for _, ex := range exits {
		if ex.Name == "" || ex.Peer == "" {
			return 0, fmt.Errorf("routing: exit needs a name and a peer device, got %+v", ex)
		}
	}
	e.rulesMu.Lock()
	f, err := e.loadRulesFile()
	if err != nil {
		e.rulesMu.Unlock()
		return 0, err
	}
	f.History = append([]rulesSnap{snapshotOf(f)}, f.History...)
	if len(f.History) > maxRuleHistory {
		f.History = f.History[:maxRuleHistory]
	}
	f.Rules = append([]Rule(nil), rules...)
	f.Exits = append([]Exit(nil), exits...)
	f.Policy = policy
	f.Version++
	if err := e.saveRulesFile(f); err != nil {
		e.rulesMu.Unlock()
		return 0, err
	}
	version := f.Version
	sorted := sortRules(f.Rules)
	e.rulesMu.Unlock()
	e.fireRulesChanged(sorted)
	return version, nil
}

// Rollback restores a snapshotted policy version (R125). The current
// policy is itself snapshotted first, so a rollback can be rolled
// back. Unknown versions are an error, never a silent no-op.
func (e *Engine) Rollback(version uint64) (uint64, error) {
	e.rulesMu.Lock()
	f, err := e.loadRulesFile()
	if err != nil {
		e.rulesMu.Unlock()
		return 0, err
	}
	var snap *rulesSnap
	for i := range f.History {
		if f.History[i].Version == version {
			snap = &f.History[i]
			break
		}
	}
	if snap == nil {
		e.rulesMu.Unlock()
		return 0, fmt.Errorf("routing: no policy snapshot for version %d (current version is %d)", version, f.Version)
	}
	f.History = append([]rulesSnap{snapshotOf(f)}, f.History...)
	if len(f.History) > maxRuleHistory {
		f.History = f.History[:maxRuleHistory]
	}
	f.Rules = append([]Rule(nil), snap.Rules...)
	f.Exits = append([]Exit(nil), snap.Exits...)
	f.Policy = snap.Policy
	f.Version++
	if err := e.saveRulesFile(f); err != nil {
		e.rulesMu.Unlock()
		return 0, err
	}
	newVersion := f.Version
	sorted := sortRules(f.Rules)
	e.rulesMu.Unlock()
	e.fireRulesChanged(sorted)
	return newVersion, nil
}

// Policy returns the current exits + constraints (R107).
func (e *Engine) Policy() ([]Exit, ExitPolicy, error) {
	e.rulesMu.RLock()
	defer e.rulesMu.RUnlock()
	f, err := e.loadRulesFile()
	if err != nil {
		return nil, ExitPolicy{}, err
	}
	return append([]Exit(nil), f.Exits...), f.Policy, nil
}

// SelectExit picks the egress for public traffic under the current
// policy (R107/R108). exits is the registered exit set; policy is
// the active constraint. The returned exit is the first registered
// exit satisfying the constraints (registration order is the
// operator's preference order); when FixedExit names an exit it must
// exist and be in-region. When no exit satisfies the constraints the
// error says so and names the constraint — the caller blocks, it
// must not silently drift to another exit (R107). A zero policy
// (no region, no fixed exit) returns no exit and no error: the
// caller uses the default direct exit.
func SelectExit(exits []Exit, policy ExitPolicy) (Exit, error) {
	if policy.Region == "" && policy.FixedExit == "" {
		return Exit{}, nil
	}
	var candidates []Exit
	for _, ex := range exits {
		if policy.Region != "" && ex.Region != policy.Region {
			continue
		}
		candidates = append(candidates, ex)
	}
	if policy.FixedExit != "" {
		for _, ex := range candidates {
			if ex.Name == policy.FixedExit {
				return ex, nil
			}
		}
		return Exit{}, fmt.Errorf("routing: fixed exit %q is not available%s; blocking instead of drifting (R107)", policy.FixedExit, regionSuffix(policy.Region))
	}
	if len(candidates) == 0 {
		if policy.BlockUnmet || policy.Region != "" {
			return Exit{}, fmt.Errorf("routing: no exit satisfies the constraints%s; blocking instead of drifting (R107)", regionSuffix(policy.Region))
		}
		return Exit{}, nil
	}
	return candidates[0], nil
}

func regionSuffix(region string) string {
	if region == "" {
		return ""
	}
	return fmt.Sprintf(" in region %q", region)
}

// --- rule checks: shadowing / dead rules (R100) ---

// RuleIssue is one finding from CheckRules.
type RuleIssue struct {
	Rule   Rule
	Kind   string // "shadowed" | "dead" | "unmatched-sample"
	Reason string
}

// CheckRules inspects the stored rules and reports shadowing and
// dead rules. A rule is shadowed when a higher-precedence rule
// matches a superset of its traffic, so it can never fire. A rule is
// dead when it can never match anything at all in this network: an
// exact .internal domain for a device that is not in the roster (the
// name can never resolve here). Rules that match none of the known
// sample destinations are reported as "unmatched-sample" (a hint,
// not a verdict — the destination may simply not be in the sample
// set). knownDevices are roster device names; samples are the known
// destination set (see SampleDestinations).
func (e *Engine) CheckRules() ([]RuleIssue, error) {
	rules, err := e.Rules()
	if err != nil {
		return nil, err
	}
	known, err := e.rosterDeviceNames()
	if err != nil {
		return nil, err
	}
	samples := e.SampleDestinations()
	return CheckRulesList(rules, known, samples), nil
}

// CheckRulesList is the pure form of CheckRules (testable without a store).
func CheckRulesList(rules []Rule, knownDevices, samples []string) []RuleIssue {
	sorted := sortRules(rules)
	var issues []RuleIssue
	for i, r := range sorted {
		// Shadowed: some higher-precedence rule subsumes this one.
		for j := 0; j < i; j++ {
			if subsumes(sorted[j], r) {
				issues = append(issues, RuleIssue{
					Rule: r, Kind: "shadowed",
					Reason: fmt.Sprintf("rule %+v is shadowed by higher-precedence rule %+v (it can never fire)", ruleShort(r), ruleShort(sorted[j])),
				})
				break
			}
		}
		// Dead: exact .internal name for a device that does not exist.
		if r.Exact && r.Domain != "" {
			if parsed, ok := ParseInternalName(r.Domain); ok && parsed.Device != "" {
				found := false
				for _, d := range knownDevices {
					if strings.EqualFold(d, parsed.Device) {
						found = true
						break
					}
				}
				if !found {
					issues = append(issues, RuleIssue{
						Rule: r, Kind: "dead",
						Reason: fmt.Sprintf("exact .internal domain %q names device %q, which is not in the roster and can never resolve here", r.Domain, parsed.Device),
					})
				}
			}
		}
		// Hint: matches none of the known samples.
		matched := false
		for _, s := range samples {
			if r.Matches("", s) {
				matched = true
				break
			}
		}
		if !matched {
			issues = append(issues, RuleIssue{
				Rule: r, Kind: "unmatched-sample",
				Reason: fmt.Sprintf("rule %+v matches none of the %d known destinations (it may still match traffic outside the sample set)", ruleShort(r), len(samples)),
			})
		}
	}
	return issues
}

func ruleShort(r Rule) Rule {
	return Rule{App: r.App, Domain: r.Domain, CIDR: r.CIDR, Action: r.Action, Priority: r.Priority, Exact: r.Exact, ViaTarget: r.ViaTarget, Region: r.Region, Fixed: r.Fixed}
}

// subsumes reports whether rule a matches a superset of rule b's
// traffic. Domains and CIDRs live in disjoint universes (hostnames
// vs IP literals), so each side must subsume separately; a rule with
// neither matches everything on that side. App "" subsumes any app.
func subsumes(a, b Rule) bool {
	if a.App != "" && !strings.EqualFold(a.App, b.App) {
		return false
	}
	// Domain side: b's domain set must be inside a's.
	if b.Domain != "" {
		if !domainSubsumes(a.Domain, a.Exact, b.Domain, b.Exact) {
			return false
		}
	} else if a.Domain != "" {
		return false
	}
	// CIDR side: b's CIDR set must be inside a's.
	if b.CIDR != "" {
		if !cidrSubsumes(a.CIDR, b.CIDR) {
			return false
		}
	} else if a.CIDR != "" {
		return false
	}
	return true
}

func domainSubsumes(aDomain string, aExact bool, bDomain string, bExact bool) bool {
	if aDomain == "" {
		return true
	}
	a := strings.ToLower(aDomain)
	b := strings.ToLower(bDomain)
	if aExact {
		return bExact && a == b
	}
	if bExact {
		return a == b
	}
	return a == b || strings.HasSuffix(b, "."+a)
}

func cidrSubsumes(aCIDR, bCIDR string) bool {
	if aCIDR == "" {
		return true
	}
	a, err := netip.ParsePrefix(aCIDR)
	if err != nil {
		return false
	}
	b, err := netip.ParsePrefix(bCIDR)
	if err != nil {
		return false
	}
	if a.Bits() > b.Bits() {
		return false
	}
	return a.Contains(b.Addr())
}

// SampleDestinations is the known destination set used by Simulate
// and CheckRules: every roster device (.internal + its published
// services) plus a small fixed public sample. It is a sample, not a
// census — Simulate says so in its summary.
func (e *Engine) SampleDestinations() []string {
	var out []string
	roster, err := e.Store.Roster()
	if err == nil {
		for _, d := range roster {
			out = append(out, string(d.Name)+".internal")
		}
	}
	if svcs, err := e.ListServices(); err == nil {
		for _, s := range svcs {
			out = append(out, s.Name)
		}
	}
	out = append(out, "example.com", "api.example.com", "github.com")
	return out
}

func (e *Engine) rosterDeviceNames() ([]string, error) {
	roster, err := e.Store.Roster()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(roster))
	for _, d := range roster {
		out = append(out, string(d.Name))
	}
	return out, nil
}

// --- simulation (R110) ---

// SimulateImpact is the result of simulating one rule change.
type SimulateImpact struct {
	// Affected lists destinations whose decision changes, as
	// "dst: old -> new" lines (old/new are "via/action (rule)").
	Affected []string
	// Shadowed is set when the candidate would never fire (a
	// higher-precedence rule already covers all its traffic).
	Shadowed string
	// Shadows lists existing rules the candidate would shadow.
	Shadows []string
	Summary string
}

// Simulate computes the impact of adding rule r, without applying
// it (R110). Decisions are computed for the sample destinations
// (SampleDestinations) with app "" — the app-less reading; a rule
// scoped to an app only affects that app's traffic, which the
// summary says.
func (e *Engine) Simulate(r Rule) (SimulateImpact, error) {
	if err := ValidateRule(r); err != nil {
		return SimulateImpact{}, err
	}
	rules, err := e.Rules()
	if err != nil {
		return SimulateImpact{}, err
	}
	samples := e.SampleDestinations()
	decide := func(rs []Rule, dst string) string {
		if m, ok := MatchRule(rs, "", dst); ok {
			return fmt.Sprintf("%s (rule app=%q domain=%q cidr=%q)", m.Action, m.App, m.Domain, m.CIDR)
		}
		return "direct (built-in default)"
	}
	var impact SimulateImpact
	// Replace scenario (m7, fix-i4-review1): SetRule replaces the
	// existing rule with the same selector, so the candidate
	// supersedes it — the old rule is dropped from the comparison
	// set before both the Affected computation and the Shadowed
	// check. Without this the old rule sorts before the candidate
	// and both shadows it and hides the decision change (MatchRule
	// returns the old rule, so before == after).
	effective := make([]Rule, 0, len(rules))
	for _, old := range rules {
		if !sameSelector(old, r) {
			effective = append(effective, old)
		}
	}
	for _, dst := range samples {
		before := decide(rules, dst)
		after := decide(append(append([]Rule(nil), effective...), r), dst)
		if before != after {
			impact.Affected = append(impact.Affected, fmt.Sprintf("%s: %s -> %s", dst, before, after))
		}
	}
	sorted := sortRules(append(append([]Rule(nil), effective...), r))
	for i, x := range sorted {
		if sameSelector(x, r) {
			for j := 0; j < i; j++ {
				if subsumes(sorted[j], r) {
					impact.Shadowed = fmt.Sprintf("the rule would be shadowed by %+v and never fire", ruleShort(sorted[j]))
					break
				}
			}
			break
		}
	}
	for _, old := range effective {
		if subsumes(r, old) {
			impact.Shadows = append(impact.Shadows, fmt.Sprintf("%+v", ruleShort(old)))
		}
	}
	impact.Summary = fmt.Sprintf("simulated over %d known destinations (roster .internal names + published services + public sample); %d change decision; app-scoped rules only affect that app's traffic", len(samples), len(impact.Affected))
	if impact.Shadowed != "" {
		impact.Summary += "; WARNING: " + impact.Shadowed
	}
	if len(impact.Shadows) > 0 {
		impact.Summary += fmt.Sprintf("; this rule would shadow %d existing rule(s): %s", len(impact.Shadows), strings.Join(impact.Shadows, "; "))
	}
	return impact, nil
}

// --- path measurements (R108 adaptive routing) ---

type measurement struct {
	RTT  time.Duration
	Loss float64
	At   time.Time
}

// RecordMeasurement records a real RTT/loss sample for a peer
// (ExplainProbed feeds it after every probe). pathsFor uses the
// latest sample when scoring, so selection adapts to measured
// reality (R108) instead of the handshake seed.
func (e *Engine) RecordMeasurement(peer core.PeerID, rtt time.Duration, loss float64) {
	e.measureMu.Lock()
	defer e.measureMu.Unlock()
	if e.measurements == nil {
		e.measurements = make(map[core.PeerID]measurement)
	}
	e.measurements[peer] = measurement{RTT: rtt, Loss: loss, At: time.Now()}
}

func (e *Engine) measurementFor(peer core.PeerID) (measurement, bool) {
	e.measureMu.Lock()
	defer e.measureMu.Unlock()
	m, ok := e.measurements[peer]
	return m, ok
}

// --- revoked-device tombstones (遗留 13) ---

// tombstone remembers a roster device name that disappeared from
// the roster, so Explain/Resolve can say "revoked" instead of the
// misleading "not in the roster". The identity store keeps revoked
// PeerIDs but drops the name on revoke, so the engine snapshots
// name->peer mappings as it reads the roster and records the first
// time a known name goes missing. Both the seen names and the
// tombstones persist in tombstones.json, so a revoke that happens
// while the daemon is down is still recognised on the next start.
// A tombstone is local knowledge: it only exists for names this
// daemon has seen in the roster before. The file is best-effort: a
// corrupt file is ignored, never fatal.
type tombstone struct {
	Name        string `json:"name"`
	Peer        string `json:"peer"` // hex PeerID
	RemovedUnix int64  `json:"removed_unix"`
}

type tombstonesFile struct {
	Entries []tombstone       `json:"entries"`
	Seen    map[string]string `json:"seen"` // device name -> hex PeerID, last seen in the roster
}

func (e *Engine) tombstonesPath() string {
	return filepath.Join(e.Dir, "tombstones.json")
}

func (e *Engine) loadTombstonesFile() tombstonesFile {
	f := tombstonesFile{Seen: make(map[string]string)}
	data, err := os.ReadFile(e.tombstonesPath())
	if err != nil {
		return f
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return tombstonesFile{Seen: make(map[string]string)}
	}
	if f.Seen == nil {
		f.Seen = make(map[string]string)
	}
	return f
}

func (e *Engine) saveTombstonesFile(f tombstonesFile) {
	data, err := json.Marshal(f)
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(e.Dir, ".tombstones-*.tmp")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return
	}
	_ = tmp.Chmod(0o644)
	if err := tmp.Close(); err != nil {
		return
	}
	_ = os.Rename(tmpName, e.tombstonesPath())
}

// noteRoster snapshots the roster's name->peer mappings and records
// a tombstone the first time a previously seen name disappears. It
// is called on every roster read the engine makes; the file only
// changes when the roster's name set actually changes.
func (e *Engine) noteRoster(roster []core.Device) {
	e.tombMu.Lock()
	defer e.tombMu.Unlock()
	f := e.loadTombstonesFile()
	present := make(map[string]bool, len(roster))
	changed := false
	for _, d := range roster {
		name := string(d.Name)
		present[name] = true
		hexPeer := fmt.Sprintf("%x", d.PeerID)
		if f.Seen[name] != hexPeer {
			f.Seen[name] = hexPeer
			changed = true
		}
	}
	known := make(map[string]bool, len(f.Entries))
	for _, t := range f.Entries {
		known[t.Name] = true
	}
	// A name that reappears in the roster clears its tombstone
	// (m4, fix-i4-review1): the device is back — a re-join under
	// the same name, or a new device reusing it — and the "was
	// removed" note would be a lie about a live device. The
	// comparison is case-insensitive, matching lookupTombstone.
	presentFold := make(map[string]bool, len(present))
	for name := range present {
		presentFold[strings.ToLower(name)] = true
	}
	kept := f.Entries[:0]
	for _, t := range f.Entries {
		if presentFold[strings.ToLower(t.Name)] {
			changed = true
			continue
		}
		kept = append(kept, t)
	}
	f.Entries = kept
	for name, hexPeer := range f.Seen {
		if present[name] || known[name] {
			continue
		}
		f.Entries = append(f.Entries, tombstone{
			Name: name, Peer: hexPeer,
			RemovedUnix: time.Now().Unix(),
		})
		known[name] = true
		changed = true
	}
	if changed {
		e.saveTombstonesFile(f)
	}
}

// lookupTombstone returns the tombstone for a device name, if this
// daemon has seen that name in the roster before and it is gone now.
func (e *Engine) lookupTombstone(name string) (tombstone, bool) {
	e.tombMu.Lock()
	defer e.tombMu.Unlock()
	for _, t := range e.loadTombstonesFile().Entries {
		if strings.EqualFold(t.Name, name) {
			return t, true
		}
	}
	return tombstone{}, false
}
