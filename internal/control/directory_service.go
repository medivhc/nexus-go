// Package control holds the Connect service implementations (M3
// server skeleton aside). M5 owns exactly two files here:
// directory_service.go and routing_service.go. The server skeleton,
// loopback listener, QUIC bridge and NodeService belong to M3; the
// handlers are registered with the server through
// control.Server.RegisterDirectory / RegisterRouting (M3's interface,
// frozen for integration).
//
// All handlers in this package are thin adapters over
// internal/routing.Engine: they convert between proto messages and
// core types and translate Engine errors into Connect errors. No
// routing logic lives here.
package control

import (
	"context"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/routing"
)

// serviceToProto converts a core.Service to its proto form.
func serviceToProto(s core.Service) *nexusv1.Service {
	health := nexusv1.Health_HEALTH_UNKNOWN
	switch s.Health {
	case core.HealthOK:
		health = nexusv1.Health_HEALTH_OK
	case core.HealthDegraded:
		health = nexusv1.Health_HEALTH_DEGRADED
	case core.HealthDown:
		health = nexusv1.Health_HEALTH_DOWN
	}
	return &nexusv1.Service{
		Name:   s.Name,
		Device: string(s.Device),
		Proto:  s.Proto,
		Port:   int32(s.Port),
		Health: health,
		Group:  s.Group,
	}
}

// serviceFromProto converts a proto Service to its core form.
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

// pathToProto converts a core.Path to its proto form.
func pathToProto(p core.Path) *nexusv1.Path {
	var relay []byte
	if p.Via == core.PathRelay || p.Via == core.PathTransit {
		relay = append([]byte(nil), p.Relay[:]...)
	}
	return &nexusv1.Path{
		Id:      p.ID,
		Via:     string(p.Via),
		Relay:   relay,
		RttMs:   p.RTT.Milliseconds(),
		Loss:    p.Loss,
		Metered: p.Metered,
		Score:   p.Score,
	}
}

// DirectoryService is the DirectoryService handler (M5): publish and
// resolve services by name. It is built over the routing Engine; the
// M3 server registers it.
type DirectoryService struct {
	engine *routing.Engine
}

// NewDirectoryService builds a DirectoryServiceHandler over e.
func NewDirectoryService(e *routing.Engine) nexusv1connect.DirectoryServiceHandler {
	return &DirectoryService{engine: e}
}

// ListServices returns the locally published services (R39). The
// daemon only knows its own registry in I2: service gossip across
// devices (R123) is a later iteration, so a network-wide listing
// would be a lie.
func (s *DirectoryService) ListServices(ctx context.Context, req *connect.Request[nexusv1.ListServicesRequest]) (*connect.Response[nexusv1.ListServicesResponse], error) {
	svcs, err := s.engine.ListServices()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	out := make([]*nexusv1.Service, 0, len(svcs))
	for _, svc := range svcs {
		out = append(out, serviceToProto(svc))
	}
	return connect.NewResponse(&nexusv1.ListServicesResponse{Services: out}), nil
}

// ListAllServices returns every published service in the network
// (P3): the local registry plus a best-effort fan-out to roster
// members over the QUIC control plane. Members that cannot be
// reached are named in UnreachableDevices instead of failing the
// call, so a single offline device never hides the rest.
func (s *DirectoryService) ListAllServices(ctx context.Context, req *connect.Request[nexusv1.ListAllServicesRequest]) (*connect.Response[nexusv1.ListAllServicesResponse], error) {
	svcs, unreachable, err := s.engine.ListAllServices(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	out := make([]*nexusv1.Service, 0, len(svcs))
	for _, svc := range svcs {
		out = append(out, serviceToProto(svc))
	}
	return connect.NewResponse(&nexusv1.ListAllServicesResponse{
		Services:           out,
		UnreachableDevices: unreachable,
		QueriedAtUnix:      time.Now().Unix(),
	}), nil
}

// PublishService publishes a local service (R37). The Engine enforces
// that only this device's own services may be published here.
func (s *DirectoryService) PublishService(ctx context.Context, req *connect.Request[nexusv1.PublishServiceRequest]) (*connect.Response[nexusv1.PublishServiceResponse], error) {
	if req.Msg.GetService() == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errNoService)
	}
	if err := s.engine.Publish(serviceFromProto(req.Msg.GetService())); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	return connect.NewResponse(&nexusv1.PublishServiceResponse{}), nil
}

// RevokeService withdraws a published service (R37).
func (s *DirectoryService) RevokeService(ctx context.Context, req *connect.Request[nexusv1.RevokeServiceRequest]) (*connect.Response[nexusv1.RevokeServiceResponse], error) {
	if err := s.engine.RevokeService(req.Msg.GetName()); err != nil {
		return nil, connect.NewError(connect.CodeNotFound, err)
	}
	return connect.NewResponse(&nexusv1.RevokeServiceResponse{}), nil
}

// Resolve finds a service by name and returns usable paths to it
// (R38/R39). For a remote device the engine asks the target's
// registry over the QUIC control plane and returns its real port; the
// port-0 fallback (port resolved at the target when the service stream
// opens) applies only when the remote registry does not answer.
func (s *DirectoryService) Resolve(ctx context.Context, req *connect.Request[nexusv1.ResolveRequest]) (*connect.Response[nexusv1.ResolveResponse], error) {
	res, err := s.engine.Resolve(req.Msg.GetName())
	if err != nil {
		return nil, connect.NewError(connect.CodeNotFound, err)
	}
	paths := make([]*nexusv1.Path, 0, len(res.Paths))
	for _, p := range res.Paths {
		paths = append(paths, pathToProto(p))
	}
	return connect.NewResponse(&nexusv1.ResolveResponse{
		Service: serviceToProto(res.Service),
		Paths:   paths,
	}), nil
}

var errNoService = errString("directory: PublishService needs a service")

// errString is a tiny error type for constant errors.
type errString string

func (e errString) Error() string { return string(e) }
