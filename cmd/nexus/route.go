package main

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/control"
)

func init() { Register("route", cmdRoute) }

const routeUsage = `usage: nexus route explain <dst> [--app <a>]
       nexus route list
       nexus route set --domain <d> [--app <a>] [--cidr <c>] [--domain-exact] --action direct|via|block [--via-target <t>] [--region <r>] [--fixed] [--priority <n>]
       nexus route simulate --domain <d> [--app <a>] [--cidr <c>] [--domain-exact] --action direct|via|block [--via-target <t>] [--region <r>] [--fixed] [--priority <n>]
       nexus route rollback <version>
       nexus route check

Explain where a destination goes and why (R41); list, set and
simulate routing rules (R150/R100/R110); check the rule set for
shadowed and dead rules (R100).

  nexus route explain code-server.xc-pc-linux.internal
  nexus route explain example.com
  nexus route explain example.com --app chrome
  nexus route list
  nexus route set --domain example.com --action block
  nexus route set --domain internal.example.com --domain-exact --action direct --priority 10
  nexus route set --app chrome --domain example.com --action via --via-target socks5://127.0.0.1:11080
  nexus route set --domain example.com --action via --via-target socks5://127.0.0.1:11080 --region cn-east --fixed
  nexus route simulate --domain example.com --action block
  nexus route rollback 3
  nexus route check

The answer to explain is one of direct, relay, via or blocked, with
the reason — including which rule fired, when one did. A remote
roster device is dialled once to measure the RTT (3s budget, same as
the doctor peer-dial), while local, blocked, public and IP-literal
destinations are never dialled.

Rules are matched in four layers (R150): app+domain/CIDR first, then
app only, then domain/CIDR only, then the built-in default
(.internal -> direct). Within a layer the higher --priority wins.
--domain-exact matches only that exact hostname; without it the
domain matches itself and its subdomains. A via rule needs
--via-target: socks5://host:port (upstream SOCKS5) or exit:<device>
(a roster device exit — needs the exit-forward protocol, I5; until
then it blocks instead of drifting).

Simulate never writes: it reports which known destinations would
change decision and whether the rule would be shadowed. Check
reports shadowed rules (a higher rule covers all their traffic, so
they can never fire) and dead rules (an exact .internal name for a
device that is not in the roster). Rollback restores the policy
version a previous SetRule returned; the daemon reloads mihomo with
the restored rules.
`

func cmdRoute(args []string) error {
	if hasHelp(args) {
		fmt.Print(routeUsage)
		return nil
	}
	pos, flags, err := parseMixedArgs(args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return fmt.Errorf("usage: nexus route explain|list|set|simulate|rollback|check (see --help)")
	}
	switch pos[0] {
	case "explain":
		if len(pos) != 2 {
			return fmt.Errorf("usage: nexus route explain <dst> [--app <name>]")
		}
		if err := checkFlags(flags, "app"); err != nil {
			return err
		}
		return cmdRouteExplain(pos[1], flags["app"])
	case "list":
		if err := checkFlags(flags); err != nil {
			return err
		}
		return cmdRouteList()
	case "set":
		if err := checkFlags(flags, "app", "domain", "cidr", "domain-exact", "action", "via-target", "region", "fixed", "priority"); err != nil {
			return err
		}
		return cmdRouteSet(flags, false)
	case "simulate":
		if err := checkFlags(flags, "app", "domain", "cidr", "domain-exact", "action", "via-target", "region", "fixed", "priority"); err != nil {
			return err
		}
		return cmdRouteSet(flags, true)
	case "rollback":
		if len(pos) != 2 {
			return fmt.Errorf("usage: nexus route rollback <version>")
		}
		if err := checkFlags(flags); err != nil {
			return err
		}
		return cmdRouteRollback(pos[1])
	case "check":
		if err := checkFlags(flags); err != nil {
			return err
		}
		return cmdRouteCheck()
	default:
		return fmt.Errorf("unknown route subcommand %q (want explain|list|set|simulate|rollback|check)", pos[0])
	}
}

func cmdRouteExplain(dst, app string) error {
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := c.Routing
	resp, err := client.ExplainRoute(ctx, connect.NewRequest(&nexusv1.ExplainRouteRequest{Dst: dst, App: app}))
	if err != nil {
		return fmt.Errorf("explain route: %w", err)
	}
	msg := resp.Msg
	fmt.Printf("destination: %s\n", msg.GetDestination())
	fmt.Printf("via:         %s\n", msg.GetVia())
	fmt.Printf("reason:      %s\n", msg.GetReason())
	if msg.GetRttMs() > 0 {
		fmt.Printf("rtt:         %d ms\n", msg.GetRttMs())
	}
	return nil
}

func cmdRouteList() error {
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := c.Routing.ListRules(ctx, connect.NewRequest(&nexusv1.ListRulesRequest{}))
	if err != nil {
		return fmt.Errorf("list rules: %w", err)
	}
	if len(resp.Msg.GetRules()) == 0 {
		fmt.Println("no rules")
		return nil
	}
	for _, r := range resp.Msg.GetRules() {
		fmt.Printf("app=%q domain=%q exact=%v cidr=%q action=%s priority=%d via_target=%q region=%q fixed=%v\n",
			r.GetApp(), r.GetDomain(), r.GetExact(), r.GetCidr(), ruleActionName(r.GetAction()), r.GetPriority(), r.GetViaTarget(), r.GetRegion(), r.GetFixed())
	}
	return nil
}

func ruleActionName(a nexusv1.RuleAction) string {
	switch a {
	case nexusv1.RuleAction_RULE_ACTION_DIRECT:
		return "direct"
	case nexusv1.RuleAction_RULE_ACTION_VIA:
		return "via"
	case nexusv1.RuleAction_RULE_ACTION_BLOCK:
		return "block"
	default:
		return "unspecified"
	}
}

// parseRouteRuleFlags builds a proto Rule from the set/simulate
// flags. --domain-exact maps to Rule.exact; --region/--fixed map to
// the R107 constraint fields; --via-target maps to Rule.via_target.
func parseRouteRuleFlags(flags map[string]string) (*nexusv1.Rule, error) {
	action := flags["action"]
	if action == "" {
		return nil, fmt.Errorf("route set/simulate needs --action direct|via|block")
	}
	var protoAction nexusv1.RuleAction
	switch action {
	case "direct":
		protoAction = nexusv1.RuleAction_RULE_ACTION_DIRECT
	case "via":
		protoAction = nexusv1.RuleAction_RULE_ACTION_VIA
	case "block":
		protoAction = nexusv1.RuleAction_RULE_ACTION_BLOCK
	default:
		return nil, fmt.Errorf("bad --action %q (want direct|via|block)", action)
	}
	_, exact := flags["domain-exact"]
	_, fixed := flags["fixed"]
	priority := 0
	if v := flags["priority"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("bad --priority %q: %w", v, err)
		}
		priority = n
	}
	if flags["app"] == "" && flags["domain"] == "" && flags["cidr"] == "" {
		return nil, fmt.Errorf("route set/simulate needs at least one of --app, --domain, --cidr")
	}
	if action == "via" && flags["via-target"] == "" {
		return nil, fmt.Errorf("a via rule needs --via-target socks5://host:port or exit:<device>")
	}
	if action != "via" && flags["via-target"] != "" {
		return nil, fmt.Errorf("--via-target only applies to via rules")
	}
	if action != "via" && (flags["region"] != "" || fixed) {
		return nil, fmt.Errorf("--region/--fixed only apply to via rules")
	}
	return &nexusv1.Rule{
		App:       flags["app"],
		Domain:    flags["domain"],
		Cidr:      flags["cidr"],
		Action:    protoAction,
		Priority:  int32(priority),
		Exact:     exact,
		ViaTarget: flags["via-target"],
		Region:    flags["region"],
		Fixed:     fixed,
	}, nil
}

// cmdRouteSet implements both `route set` (writes the rule) and
// `route simulate` (dry-run only) — they share the flag surface and
// the rule construction; only the RPC differs.
func cmdRouteSet(flags map[string]string, simulate bool) error {
	rule, err := parseRouteRuleFlags(flags)
	if err != nil {
		return err
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if simulate {
		resp, err := c.Routing.Simulate(ctx, connect.NewRequest(&nexusv1.SimulateRequest{Rule: rule}))
		if err != nil {
			return fmt.Errorf("simulate: %w", err)
		}
		fmt.Println(resp.Msg.GetSummary())
		for _, a := range resp.Msg.GetAffected() {
			fmt.Printf("  %s\n", a)
		}
		return nil
	}
	resp, err := c.Routing.SetRule(ctx, connect.NewRequest(&nexusv1.SetRuleRequest{Rule: rule}))
	if err != nil {
		return fmt.Errorf("set rule: %w", err)
	}
	fmt.Printf("rule set (policy version %d)\n", resp.Msg.GetVersion())
	return nil
}

// cmdRouteRollback restores a previous policy version (R125).
func cmdRouteRollback(version string) error {
	n, err := strconv.ParseUint(version, 10, 64)
	if err != nil {
		return fmt.Errorf("bad rollback version %q: want a non-negative integer", version)
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := c.Routing.RollbackPolicy(ctx, connect.NewRequest(&nexusv1.RollbackPolicyRequest{Version: n}))
	if err != nil {
		return fmt.Errorf("rollback policy: %w", err)
	}
	fmt.Printf("policy rolled back (now at version %d)\n", resp.Msg.GetVersion())
	return nil
}

// cmdRouteCheck lists the rules and reports shadowing/dead findings.
// The check itself runs client-side over ListRules: a rule is
// shadowed when a higher-precedence rule matches a superset of its
// traffic; a rule is dead when its exact .internal domain names a
// device that is not in the roster. Both need only the rule list
// and the roster, which the console's Rules page reuses via the
// same two calls.
func cmdRouteCheck() error {
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rulesResp, err := c.Routing.ListRules(ctx, connect.NewRequest(&nexusv1.ListRulesRequest{}))
	if err != nil {
		return fmt.Errorf("list rules: %w", err)
	}
	devResp, err := c.Node.ListDevices(ctx, connect.NewRequest(&nexusv1.ListDevicesRequest{}))
	if err != nil {
		return fmt.Errorf("list devices: %w", err)
	}
	known := make(map[string]bool, len(devResp.Msg.GetDevices()))
	for _, d := range devResp.Msg.GetDevices() {
		known[strings.ToLower(d.GetName())] = true
	}
	rules := rulesResp.Msg.GetRules()
	user := userRules(rules)
	issues := 0
	for i, r := range user {
		for j := 0; j < i; j++ {
			if ruleSubsumes(user[j], r) {
				fmt.Printf("shadowed: app=%q domain=%q cidr=%q is covered by higher rule app=%q domain=%q cidr=%q and can never fire\n",
					r.GetApp(), r.GetDomain(), r.GetCidr(), user[j].GetApp(), user[j].GetDomain(), user[j].GetCidr())
				issues++
				break
			}
		}
		if r.GetExact() {
			d := r.GetDomain()
			parts := strings.Split(strings.TrimSuffix(d, ".internal"), ".")
			if len(parts) == 2 && strings.HasSuffix(d, ".internal") && !known[strings.ToLower(parts[1])] {
				fmt.Printf("dead: exact domain %q names device %q, which is not in the roster\n", r.GetDomain(), parts[1])
				issues++
			}
		}
	}
	if issues == 0 {
		fmt.Printf("%d user rule(s): no shadowed or dead rules\n", len(user))
	}
	return nil
}

// userRules filters ListRules to the user rules, for route check:
// the built-in default (priority 0, domain ".internal") and
// selector-less rules are not user rules. The built-in carries a
// domain, so the no-selector filter does not catch it on its own —
// counting it is the m-1 bug (1 user rule + built-in reported as
// "2 user rule(s)"). A user rule with priority 0 and the same shape
// is indistinguishable from the built-in, so the match is exact.
func userRules(rules []*nexusv1.Rule) []*nexusv1.Rule {
	var user []*nexusv1.Rule
	for _, r := range rules {
		if r.GetPriority() == 0 && r.GetDomain() == ".internal" && r.GetApp() == "" && r.GetCidr() == "" {
			continue
		}
		if r.GetApp() == "" && r.GetDomain() == "" && r.GetCidr() == "" {
			continue
		}
		user = append(user, r)
	}
	return user
}

// ruleSubsumes is the CLI-side mirror of routing.subsumes, over
// proto Rules in the order ListRules returned them (R150 order —
// earlier rules outrank later ones). Exactness is the Rule.exact
// field, not a Domain prefix.
func ruleSubsumes(a, b *nexusv1.Rule) bool {
	if a.GetApp() != "" && !strings.EqualFold(a.GetApp(), b.GetApp()) {
		return false
	}
	if b.GetDomain() != "" {
		if !domainSubsumes(a.GetDomain(), a.GetExact(), b.GetDomain(), b.GetExact()) {
			return false
		}
	} else if a.GetDomain() != "" {
		return false
	}
	if b.GetCidr() != "" {
		if !cidrSubsumes(a.GetCidr(), b.GetCidr()) {
			return false
		}
	} else if a.GetCidr() != "" {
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
