package main

import (
	"context"
	"fmt"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/control"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/routing"
)

// remoteServiceLister is the daemon's routing.RemoteServiceLister
// (I4, 遗留 13 / P3): it asks one roster member for its published
// services over the QUIC control plane (control.DialRemoteConn).
// Direct first, relay fallback — the same dial shape as service
// access. One QUIC connection serves the single ListServices call;
// the connection is closed afterwards (a relayed connection can
// only carry one stream anyway — see relayConn).
type remoteServiceLister struct {
	store  *identity.FileStore
	dialer routing.Dialer
}

func (l *remoteServiceLister) ListServices(ctx context.Context, peer core.PeerID) ([]core.Service, error) {
	roster, err := l.store.Roster()
	if err != nil {
		return nil, fmt.Errorf("remote services: read roster: %w", err)
	}
	var dev core.Device
	found := false
	for _, d := range roster {
		if d.PeerID == peer {
			dev, found = d, true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("remote services: peer %x is not in the roster", peer)
	}
	conn, err := l.dialer.Dial(ctx, peer, dev.Addrs)
	if err != nil {
		rconn, _, rerr := l.dialer.DialViaAny(ctx, peer)
		if rerr != nil {
			return nil, fmt.Errorf("remote services: dial %s: direct failed (%v) and relay fallback failed (%w)", dev.Name, err, rerr)
		}
		conn = rconn
	}
	defer conn.Close()
	client, err := control.DialRemoteConn(conn)
	if err != nil {
		return nil, err
	}
	resp, err := client.Directory.ListServices(ctx, connect.NewRequest(&nexusv1.ListServicesRequest{}))
	if err != nil {
		return nil, fmt.Errorf("remote services: %s ListServices: %w", dev.Name, err)
	}
	out := make([]core.Service, 0, len(resp.Msg.GetServices()))
	for _, s := range resp.Msg.GetServices() {
		out = append(out, serviceFromProto(s))
	}
	return out, nil
}

// serviceFromProto converts a proto Service to its core form. The
// DirectoryService handler owns the canonical conversion; this is
// the CLI-side mirror for the remote query (same field mapping).
func serviceFromProto(s *nexusv1.Service) core.Service {
	if s == nil {
		return core.Service{}
	}
	health := core.HealthUnknown
	switch s.GetHealth() {
	case nexusv1.Health_HEALTH_OK:
		health = core.HealthOK
	case nexusv1.Health_HEALTH_DEGRADED:
		health = core.HealthDegraded
	case nexusv1.Health_HEALTH_DOWN:
		health = core.HealthDown
	}
	return core.Service{
		Name:   s.GetName(),
		Device: core.NodeID(s.GetDevice()),
		Proto:  s.GetProto(),
		Port:   int(s.GetPort()),
		Health: health,
		Group:  s.GetGroup(),
	}
}
