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

// RoutingService is the RoutingService handler (M5). In I2 it
// implements ExplainRoute and ListRules; SetRule and Simulate are the
// I4 rule engine and honestly return Unimplemented — they must not
// pretend to take effect.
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
