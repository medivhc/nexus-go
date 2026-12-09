package control

import (
	"context"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/routing"
)

// RoutingService is the RoutingService handler (M5). In I4 it
// implements ExplainRoute, ListRules, SetRule, Simulate and
// RollbackPolicy over the live rule engine (routing.Engine); nothing
// here pretends.
type RoutingService struct {
	engine *routing.Engine
}

// NewRoutingService builds a RoutingServiceHandler over e.
func NewRoutingService(e *routing.Engine) nexusv1connect.RoutingServiceHandler {
	return &RoutingService{engine: e}
}

// ruleToProto converts a routing.Rule to its proto form.
func ruleToProto(r routing.Rule) *nexusv1.Rule {
	var action nexusv1.RuleAction
	switch r.Action {
	case routing.ActionDirect:
		action = nexusv1.RuleAction_RULE_ACTION_DIRECT
	case routing.ActionVia:
		action = nexusv1.RuleAction_RULE_ACTION_VIA
	case routing.ActionBlock:
		action = nexusv1.RuleAction_RULE_ACTION_BLOCK
	}
	return &nexusv1.Rule{
		App:       r.App,
		Domain:    r.Domain,
		Cidr:      r.CIDR,
		Action:    action,
		Priority:  int32(r.Priority),
		Exact:     r.Exact,
		ViaTarget: r.ViaTarget,
		Region:    r.Region,
		Fixed:     r.Fixed,
	}
}

// ruleFromProto converts a proto Rule to its engine form.
func ruleFromProto(p *nexusv1.Rule) routing.Rule {
	if p == nil {
		return routing.Rule{}
	}
	var action routing.Action
	switch p.GetAction() {
	case nexusv1.RuleAction_RULE_ACTION_DIRECT:
		action = routing.ActionDirect
	case nexusv1.RuleAction_RULE_ACTION_VIA:
		action = routing.ActionVia
	case nexusv1.RuleAction_RULE_ACTION_BLOCK:
		action = routing.ActionBlock
	}
	return routing.Rule{
		App:       p.GetApp(),
		Domain:    p.GetDomain(),
		CIDR:      p.GetCidr(),
		Action:    action,
		Priority:  int(p.GetPriority()),
		Exact:     p.GetExact(),
		ViaTarget: p.GetViaTarget(),
		Region:    p.GetRegion(),
		Fixed:     p.GetFixed(),
	}
}

// ListRules returns the routing rules in R150 match order, with the
// built-in default rule (.internal -> direct) last.
func (s *RoutingService) ListRules(ctx context.Context, req *connect.Request[nexusv1.ListRulesRequest]) (*connect.Response[nexusv1.ListRulesResponse], error) {
	rules := s.engine.ListRules()
	out := make([]*nexusv1.Rule, 0, len(rules))
	for _, r := range rules {
		out = append(out, ruleToProto(r))
	}
	return connect.NewResponse(&nexusv1.ListRulesResponse{Rules: out}), nil
}

// SetRule adds or replaces one rule (R150) and activates it
// immediately: the engine persists it (versioned, rollbackable) and
// the daemon reloads the mihomo entry with the new rule set.
func (s *RoutingService) SetRule(ctx context.Context, req *connect.Request[nexusv1.SetRuleRequest]) (*connect.Response[nexusv1.SetRuleResponse], error) {
	version, err := s.engine.SetRule(ruleFromProto(req.Msg.GetRule()))
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	return connect.NewResponse(&nexusv1.SetRuleResponse{Version: version}), nil
}

// ExplainRoute says where a destination goes and why (R41). The RTT
// is measured: ExplainProbedWithApp dials the destination device and
// times it (I3 decision (a) — see I3-TASK.md §4 and
// Engine.ExplainProbed). Local, blocked and public destinations
// report RTT 0 (nothing to dial); a failed probe keeps Via/Reason
// and reports RTT 0 with the failure noted in the reason. A matching
// user rule is named in the reason, so the answer says which rule
// fired. The request's app scopes layer-1/2 matching (R150); empty
// means any app.
func (s *RoutingService) ExplainRoute(ctx context.Context, req *connect.Request[nexusv1.ExplainRouteRequest]) (*connect.Response[nexusv1.ExplainRouteResponse], error) {
	ex, err := s.engine.ExplainProbedWithApp(ctx, req.Msg.GetApp(), req.Msg.GetDst())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	return connect.NewResponse(&nexusv1.ExplainRouteResponse{
		Destination: ex.Destination,
		Reason:      ex.Reason,
		Via:         ex.Via,
		RttMs:       ex.RTT.Milliseconds(),
	}), nil
}

// Simulate computes the impact of a rule before it is applied
// (R110): which known destinations change decision, whether the
// rule would be shadowed, and which rules it would shadow. Nothing
// is stored.
func (s *RoutingService) Simulate(ctx context.Context, req *connect.Request[nexusv1.SimulateRequest]) (*connect.Response[nexusv1.SimulateResponse], error) {
	impact, err := s.engine.Simulate(ruleFromProto(req.Msg.GetRule()))
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	return connect.NewResponse(&nexusv1.SimulateResponse{
		Affected: impact.Affected,
		Summary:  impact.Summary,
	}), nil
}

// RollbackPolicy restores a previous policy version (R125): the
// engine reloads the snapshotted rule set and the daemon's mihomo
// entry follows. An unknown version is an invalid argument, not a
// silent no-op.
func (s *RoutingService) RollbackPolicy(ctx context.Context, req *connect.Request[nexusv1.RollbackPolicyRequest]) (*connect.Response[nexusv1.RollbackPolicyResponse], error) {
	version, err := s.engine.Rollback(req.Msg.GetVersion())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	return connect.NewResponse(&nexusv1.RollbackPolicyResponse{Version: version}), nil
}
