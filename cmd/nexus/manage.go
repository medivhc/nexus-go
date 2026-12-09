// Manage commands: operator tooling over the local daemon's routing
// policy (R152, I5-C3).
//
//	nexus manage rule preview --domain <d>|--cidr <c> --action <a> [flags]
//	nexus manage rule submit  --domain <d>|--cidr <c> --action <a> [flags] [--expect-version N]
//	nexus manage rule rollback --version N
//	nexus manage rule show
//
// preview runs Simulate against the live policy and prints the
// impact plus the current policy version; submit applies the same
// rule, pinning that version with --expect-version, so a policy that
// changed between preview and submit is refused (FailedPrecondition)
// instead of applied blind. rollback restores a previous version.
//
// Rule flags: --app, --domain, --cidr (one of domain/cidr required),
// --action direct|via|block, --priority (default 100), --exact,
// --via <socks5://host:port|exit:<device>>, --region, --fixed.
// Nothing here prompts for input: every command works
// non-interactively (R20).
package main

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/control"
)

func init() { Register("manage", cmdManage) }

const manageUsage = `usage: nexus manage rule <preview|submit|rollback|show> [flags]

Manage the local daemon's routing policy (R152).

  rule preview --domain <d>|--cidr <c> --action <a> [flags]
      Show what the rule would do (affected destinations, shadowing)
      and the current policy version. Nothing is stored.
  rule submit --domain <d>|--cidr <c> --action <a> [flags] [--expect-version N]
      Apply the rule. With --expect-version, the write applies only
      if the policy version is still N — a policy that changed since
      the preview is refused; re-preview and submit again.
  rule rollback --version N
      Restore the policy snapshot at version N.
  rule show
      List the rules in match order with the current policy version.

Rule flags:
  --app <name>        app scope (empty = any app)
  --domain <d>        domain pattern (e.g. example.com)
  --cidr <c>          CIDR pattern (e.g. 10.0.0.0/8)
  --action <a>        direct | via | block
  --priority <n>      rule priority (default 100; lower wins)
  --exact             match only this hostname, not subdomains
  --via <target>      exit for a via rule: socks5://host:port or exit:<device>
  --region <name>     exit-region constraint name
  --fixed             constraint must be met or traffic is blocked
`

func cmdManage(args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Print(manageUsage)
		return nil
	}
	if args[0] != "rule" {
		return fmt.Errorf("unknown manage target: %s (see nexus manage --help)", args[0])
	}
	if len(args) < 2 {
		return fmt.Errorf("nexus manage rule needs a subcommand: preview, submit, rollback, show")
	}
	switch args[1] {
	case "preview", "submit":
		return cmdManageRuleApply(args[1] == "submit", args[2:])
	case "rollback":
		return cmdManageRuleRollback(args[2:])
	case "show":
		if len(args[2:]) > 0 {
			return fmt.Errorf("nexus manage rule show takes no arguments")
		}
		return cmdManageRuleShow()
	case "--help", "-h":
		fmt.Print(manageUsage)
		return nil
	default:
		return fmt.Errorf("unknown manage rule subcommand: %s (see nexus manage --help)", args[1])
	}
}

// ruleFlags is the parsed --flag set shared by preview and submit.
type ruleFlags struct {
	rule             *nexusv1.Rule
	expectVersion    uint64
	expectVersionSet bool
}

func parseRuleFlags(args []string, submit bool) (*ruleFlags, error) {
	rf := &ruleFlags{rule: &nexusv1.Rule{Priority: 100}}
	var action string
	for i := 0; i < len(args); i++ {
		take := func() (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s needs a value", args[i])
			}
			i++
			return args[i], nil
		}
		var err error
		switch {
		case args[i] == "--help" || args[i] == "-h":
			fmt.Print(manageUsage)
			return nil, errHelp
		case args[i] == "--app":
			rf.rule.App, err = take()
		case args[i] == "--domain":
			rf.rule.Domain, err = take()
		case args[i] == "--cidr":
			rf.rule.Cidr, err = take()
		case args[i] == "--action":
			action, err = take()
		case args[i] == "--priority":
			var v string
			v, err = take()
			if err == nil {
				var n int
				n, err = strconv.Atoi(v)
				if err == nil {
					rf.rule.Priority = int32(n)
				} else {
					err = fmt.Errorf("--priority needs an integer, got %q", v)
				}
			}
		case args[i] == "--exact":
			rf.rule.Exact = true
		case args[i] == "--via":
			rf.rule.ViaTarget, err = take()
		case args[i] == "--region":
			rf.rule.Region, err = take()
		case args[i] == "--fixed":
			rf.rule.Fixed = true
		case args[i] == "--expect-version":
			var v string
			v, err = take()
			if err == nil {
				rf.expectVersion, err = strconv.ParseUint(v, 10, 64)
				if err == nil {
					rf.expectVersionSet = true
				} else {
					err = fmt.Errorf("--expect-version needs a non-negative integer, got %q", v)
				}
			}
		case strings.HasPrefix(args[i], "--"):
			return nil, fmt.Errorf("unknown flag: %s (see nexus manage --help)", args[i])
		default:
			return nil, fmt.Errorf("unexpected argument: %s (see nexus manage --help)", args[i])
		}
		if err != nil {
			return nil, err
		}
	}
	if !submit && rf.expectVersionSet {
		return nil, fmt.Errorf("--expect-version is only meaningful for submit")
	}
	if rf.rule.Domain == "" && rf.rule.Cidr == "" {
		return nil, fmt.Errorf("a rule needs --domain or --cidr")
	}
	if rf.rule.Domain != "" && rf.rule.Cidr != "" {
		return nil, fmt.Errorf("a rule takes --domain or --cidr, not both")
	}
	switch strings.ToLower(action) {
	case "direct":
		rf.rule.Action = nexusv1.RuleAction_RULE_ACTION_DIRECT
	case "via":
		rf.rule.Action = nexusv1.RuleAction_RULE_ACTION_VIA
	case "block":
		rf.rule.Action = nexusv1.RuleAction_RULE_ACTION_BLOCK
	case "":
		return nil, fmt.Errorf("a rule needs --action direct|via|block")
	default:
		return nil, fmt.Errorf("unknown action %q (want direct|via|block)", action)
	}
	if rf.rule.Action == nexusv1.RuleAction_RULE_ACTION_VIA && rf.rule.ViaTarget == "" {
		return nil, fmt.Errorf("a via rule needs --via <socks5://host:port|exit:<device>>")
	}
	return rf, nil
}

// errHelp is returned when --help was printed: main must exit 0,
// not treat the help request as an error.
var errHelp = fmt.Errorf("help requested")

func cmdManageRuleApply(submit bool, args []string) error {
	rf, err := parseRuleFlags(args, submit)
	if err != nil {
		if err == errHelp {
			return nil
		}
		return err
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if !submit {
		sim, err := c.Routing.Simulate(ctx, connect.NewRequest(&nexusv1.SimulateRequest{Rule: rf.rule}))
		if err != nil {
			return err
		}
		list, err := c.Routing.ListRules(ctx, connect.NewRequest(&nexusv1.ListRulesRequest{}))
		if err != nil {
			return err
		}
		fmt.Println("preview: rule would apply cleanly")
		if sim.Msg.GetSummary() != "" {
			fmt.Printf("  impact: %s\n", sim.Msg.GetSummary())
		}
		for _, a := range sim.Msg.GetAffected() {
			fmt.Printf("  affected: %s\n", a)
		}
		fmt.Printf("  policy version: %d (submit with --expect-version %d to pin it)\n",
			list.Msg.GetPolicyVersion(), list.Msg.GetPolicyVersion())
		return nil
	}
	resp, err := c.Routing.SetRule(ctx, connect.NewRequest(&nexusv1.SetRuleRequest{
		Rule:            rf.rule,
		ExpectedVersion: rf.expectVersion,
	}))
	if err != nil {
		return err
	}
	fmt.Printf("rule applied; policy version is now %d\n", resp.Msg.GetVersion())
	return nil
}

func cmdManageRuleRollback(args []string) error {
	var version uint64
	var set bool
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--version":
			if i+1 >= len(args) {
				return fmt.Errorf("--version needs a value")
			}
			i++
			v, err := strconv.ParseUint(args[i], 10, 64)
			if err != nil {
				return fmt.Errorf("--version needs a non-negative integer, got %q", args[i])
			}
			version, set = v, true
		case "--help", "-h":
			fmt.Print(manageUsage)
			return nil
		default:
			return fmt.Errorf("unknown argument: %s (see nexus manage --help)", args[i])
		}
	}
	if !set {
		return fmt.Errorf("nexus manage rule rollback needs --version N")
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.Routing.RollbackPolicy(ctx, connect.NewRequest(&nexusv1.RollbackPolicyRequest{Version: version}))
	if err != nil {
		return err
	}
	fmt.Printf("policy rolled back to version %d\n", resp.Msg.GetVersion())
	return nil
}

func cmdManageRuleShow() error {
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	resp, err := c.Routing.ListRules(ctx, connect.NewRequest(&nexusv1.ListRulesRequest{}))
	if err != nil {
		return err
	}
	fmt.Printf("policy version: %d\n", resp.Msg.GetPolicyVersion())
	if len(resp.Msg.GetRules()) == 0 {
		fmt.Println("(no rules)")
		return nil
	}
	for i, r := range resp.Msg.GetRules() {
		pat := r.GetDomain()
		if pat == "" {
			pat = r.GetCidr()
		}
		line := fmt.Sprintf("%d. %s -> %s (priority %d)", i+1, pat, strings.ToLower(strings.TrimPrefix(r.GetAction().String(), "RULE_ACTION_")), r.GetPriority())
		if r.GetApp() != "" {
			line += fmt.Sprintf(" app=%s", r.GetApp())
		}
		if r.GetExact() {
			line += " exact"
		}
		if r.GetViaTarget() != "" {
			line += fmt.Sprintf(" via=%s", r.GetViaTarget())
		}
		if r.GetRegion() != "" {
			line += fmt.Sprintf(" region=%s", r.GetRegion())
		}
		if r.GetFixed() {
			line += " fixed"
		}
		fmt.Println(line)
	}
	return nil
}
