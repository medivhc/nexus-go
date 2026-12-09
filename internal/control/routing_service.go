package control

import (
	"context"
	"fmt"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/routing"
)

// RoutingService is the RoutingService handler (M5). In I4 it
// implements ExplainRoute, ListRules, SetRule, Simulate and
// RollbackPolicy over the live rule engine (routing.Engine); nothing
// here pretends.
type RoutingService struct {
	engine *routing.Engine

	// paths wiring (WithPaths; nil = not wired, ListPaths/ListRelays
	// answer Unimplemented rather than panicking). The daemon wires
	// the adapted relay transport, the relay pool and the identity
	// store; tests wire fakes the same way.
	tr    relay.Transport
	pool  *relay.PoolImpl
	store identity.Store
}

// NewRoutingService builds a RoutingService over e. It implements
// nexusv1connect.RoutingServiceHandler; WithPaths wires the P1/P2 path
// listing on top.
func NewRoutingService(e *routing.Engine) *RoutingService {
	return &RoutingService{engine: e}
}

// WithPaths wires the path listing (I4, P1/P2): the daemon's adapted
// relay transport, its relay pool (probe cache) and the identity store
// (roster reads). Without it ListPaths and ListRelays return
// Unimplemented.
func (s *RoutingService) WithPaths(tr relay.Transport, pool *relay.PoolImpl, store identity.Store) *RoutingService {
	s.tr = tr
	s.pool = pool
	s.store = store
	return s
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
// built-in default rule (.internal -> direct) last. The response
// carries the current policy version (R152): a `manage rule submit`
// pins that version, so a policy that changed between preview and
// submit is refused instead of applied blind.
func (s *RoutingService) ListRules(ctx context.Context, req *connect.Request[nexusv1.ListRulesRequest]) (*connect.Response[nexusv1.ListRulesResponse], error) {
	rules := s.engine.ListRules()
	out := make([]*nexusv1.Rule, 0, len(rules))
	for _, r := range rules {
		out = append(out, ruleToProto(r))
	}
	version, err := s.engine.RulesVersion()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("routing: ListRules: policy version: %w", err))
	}
	return connect.NewResponse(&nexusv1.ListRulesResponse{Rules: out, PolicyVersion: version}), nil
}

// SetRule adds or replaces one rule (R150) and activates it
// immediately: the engine persists it (versioned, rollbackable) and
// the daemon reloads the mihomo entry with the new rule set. A
// successful application records an M12 rule-change event from
// inside the engine (see Engine.SetRule in rules.go) — the handler
// needs no further change.
//
// R152: when the request carries a non-zero expected_version, the
// write is conditional — it applies only if the policy version is
// still the one the caller previewed against. A mismatch is
// FailedPrecondition and changes nothing: the caller re-previews
// against the new version and submits again. This is the only
// guard against two operators (or a CLI and the console) editing
// the policy concurrently; zero means "no expectation" (the old
// unconditional behaviour, kept for existing callers).
func (s *RoutingService) SetRule(ctx context.Context, req *connect.Request[nexusv1.SetRuleRequest]) (*connect.Response[nexusv1.SetRuleResponse], error) {
	if expected := req.Msg.GetExpectedVersion(); expected != 0 {
		current, err := s.engine.RulesVersion()
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("routing: SetRule: policy version: %w", err))
		}
		if current != expected {
			return nil, connect.NewError(connect.CodeFailedPrecondition,
				fmt.Errorf("routing: policy changed since preview: current version %d, expected %d — re-preview and submit again", current, expected))
		}
	}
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

// ListPaths returns this node's paths (I4, P1; proposal
// m6-multipath-proto-proposal.md). Empty peer_id lists paths to every
// roster device except self; a set peer_id lists only that device's
// paths. The response is local-view only: cross-pairs are never
// returned, and local_view_only says so. A peer outside the roster is
// InvalidArgument; a failed direct dial only omits the direct row
// (relay.ListPaths semantics).
func (s *RoutingService) ListPaths(ctx context.Context, req *connect.Request[nexusv1.ListPathsRequest]) (*connect.Response[nexusv1.ListPathsResponse], error) {
	if s.tr == nil || s.pool == nil || s.store == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errString("routing: ListPaths is not wired (no relay transport/pool/store)"))
	}
	var peers []core.PeerID
	if id := req.Msg.GetPeerId(); len(id) > 0 {
		if len(id) != len(core.PeerID{}) {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("routing: ListPaths: peer_id is %d bytes, want %d", len(id), len(core.PeerID{})))
		}
		var peer core.PeerID
		copy(peer[:], id)
		peers = []core.PeerID{peer}
	} else {
		roster, err := s.store.Roster()
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("routing: ListPaths: roster: %w", err))
		}
		for _, d := range roster {
			if d.PeerID == s.engine.Self {
				continue
			}
			peers = append(peers, d.PeerID)
		}
	}
	var out []*nexusv1.Path
	for _, peer := range peers {
		paths, err := relay.ListPaths(ctx, s.tr, s.pool, s.store, peer)
		if err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
		for _, p := range paths {
			out = append(out, pathToProto(p))
		}
	}
	return connect.NewResponse(&nexusv1.ListPathsResponse{Paths: out, LocalViewOnly: true}), nil
}

// ListRelays returns the relay pool with last probe results (I4, P2).
// The request is empty: the pool is the whole set of relay-capable
// roster devices (relay.ListRelays with a zero peer excludes only
// self). online is the roster's last known state, not a probe verdict;
// an unprobed relay reports last_rtt_ms and last_probe_unix as 0.
func (s *RoutingService) ListRelays(ctx context.Context, req *connect.Request[nexusv1.ListRelaysRequest]) (*connect.Response[nexusv1.ListRelaysResponse], error) {
	if s.tr == nil || s.pool == nil || s.store == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errString("routing: ListRelays is not wired (no relay transport/pool/store)"))
	}
	roster, err := s.store.Roster()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("routing: ListRelays: roster: %w", err))
	}
	online := make(map[core.PeerID]bool, len(roster))
	for _, d := range roster {
		online[d.PeerID] = d.Online
	}
	var out []*nexusv1.RelayStatus
	for _, c := range relay.ListRelays(s.pool, core.PeerID{}) {
		addrs := make([]string, 0, len(c.Addrs))
		for _, a := range c.Addrs {
			addrs = append(addrs, a.String())
		}
		rs := &nexusv1.RelayStatus{
			PeerId:    append([]byte(nil), c.Peer[:]...),
			Addrs:     addrs,
			LastRttMs: c.RTT.Milliseconds(),
			Online:    online[c.Peer],
		}
		if !c.LastProbe.IsZero() {
			rs.LastProbeUnix = c.LastProbe.Unix()
		}
		out = append(out, rs)
	}
	return connect.NewResponse(&nexusv1.ListRelaysResponse{Relays: out}), nil
}
