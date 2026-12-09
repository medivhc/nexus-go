package control

import (
	"context"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/routing"
)

// RoutingService is the RoutingService handler (M5). In I2 it
// implements ExplainRoute and ListRules; SetRule and Simulate are the
// I4 rule engine and honestly return Unimplemented — they must not
// pretend to take effect.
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
		App:      r.App,
		Domain:   r.Domain,
		Cidr:     r.CIDR,
		Action:   action,
		Priority: int32(r.Priority),
	}
}

// ListRules returns the routing rules in priority order. In I2 that
// is only the built-in default rule (.internal -> direct).
func (s *RoutingService) ListRules(ctx context.Context, req *connect.Request[nexusv1.ListRulesRequest]) (*connect.Response[nexusv1.ListRulesResponse], error) {
	rules := s.engine.ListRules()
	out := make([]*nexusv1.Rule, 0, len(rules))
	for _, r := range rules {
		out = append(out, ruleToProto(r))
	}
	return connect.NewResponse(&nexusv1.ListRulesResponse{Rules: out}), nil
}

// SetRule is the I4 rule engine (R150). It delegates to the engine:
// in V1 the engine has no rule store yet, so it refuses with
// Unimplemented instead of silently accepting a rule that would never
// take effect. When the m5 track implements the store, a successful
// SetRule records an M12 rule-change event from inside the engine
// (see Engine.SetRule) — the handler needs no further change.
func (s *RoutingService) SetRule(ctx context.Context, req *connect.Request[nexusv1.SetRuleRequest]) (*connect.Response[nexusv1.SetRuleResponse], error) {
	rule := routing.Rule{
		App:      req.Msg.GetRule().GetApp(),
		Domain:   req.Msg.GetRule().GetDomain(),
		CIDR:     req.Msg.GetRule().GetCidr(),
		Priority: int(req.Msg.GetRule().GetPriority()),
	}
	switch req.Msg.GetRule().GetAction() {
	case nexusv1.RuleAction_RULE_ACTION_DIRECT:
		rule.Action = routing.ActionDirect
	case nexusv1.RuleAction_RULE_ACTION_VIA:
		rule.Action = routing.ActionVia
	case nexusv1.RuleAction_RULE_ACTION_BLOCK:
		rule.Action = routing.ActionBlock
	}
	if err := s.engine.SetRule(rule); err != nil {
		return nil, connect.NewError(connect.CodeUnimplemented, err)
	}
	return connect.NewResponse(&nexusv1.SetRuleResponse{}), nil
}

// ExplainRoute says where a destination goes and why (R41). The RTT
// is measured: ExplainProbed dials the destination device and times
// it (I3 decision (a) — see I3-TASK.md §4 and Engine.ExplainProbed).
// Local, blocked and public destinations report RTT 0 (nothing to
// dial); a failed probe keeps Via/Reason and reports RTT 0 with the
// failure noted in the reason.
func (s *RoutingService) ExplainRoute(ctx context.Context, req *connect.Request[nexusv1.ExplainRouteRequest]) (*connect.Response[nexusv1.ExplainRouteResponse], error) {
	ex, err := s.engine.ExplainProbed(ctx, req.Msg.GetDst())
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

// Simulate is the I4 rule engine (R110). It is not implemented in I2.
func (s *RoutingService) Simulate(ctx context.Context, req *connect.Request[nexusv1.SimulateRequest]) (*connect.Response[nexusv1.SimulateResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errString("routing: Simulate is not implemented in I2; the rule engine (R150) lands in I4"))
}
