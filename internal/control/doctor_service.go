// Package control — DoctorService (M3, I3). This file is M3-owned: the
// DoctorService handler. It only depends on the doctor Runner and the
// generated Connect code — never on transport, relay, or identity
// internals. The server skeleton (mux, loopback listener, QUIC bridge)
// and the Register wiring belong to M3's server.go; this handler is
// registered by control.Server.RegisterDoctor.
//
// RunChecks runs the same checks `nexus doctor` runs (internal/doctor)
// and streams one CheckEvent per check as it completes, so the console
// and the CLI see the same results in the same order. GetReport returns
// the latest completed report; when no run has completed yet it runs
// the checks once (a fresh report) instead of returning an empty one.
package control

import (
	"context"
	"sync"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/doctor"
)

// DoctorService implements nexusv1connect.DoctorServiceHandler over a
// doctor.Runner. The Runner is built by the daemon from the same store
// and transport the CLI doctor uses, so the service and the CLI report
// identical checks.
type DoctorService struct {
	runner *doctor.Runner

	mu     sync.Mutex
	report *doctor.Report // latest completed run, nil until the first
}

// NewDoctorService builds the handler M3 registers. The runner must be
// non-nil; a nil runner panics the same way a nil Manager would in the
// M4/M5 constructors.
func NewDoctorService(runner *doctor.Runner) nexusv1connect.DoctorServiceHandler {
	if runner == nil {
		panic("control: NewDoctorService with nil runner")
	}
	return &DoctorService{runner: runner}
}

// checkToProto converts one doctor check to its proto event. The status
// vocabulary is the same on both sides (pass | warn | fail).
func checkToProto(c doctor.Check) *nexusv1.CheckEvent {
	return &nexusv1.CheckEvent{
		Name:   c.Name,
		Status: string(c.Status),
		Detail: c.Detail,
		Hint:   c.Hint,
	}
}

// RunChecks streams check events as they complete, then caches the
// full report for GetReport. include_remote=false skips the peer-dial
// checks (the Runner's SkipRemote option); the default (zero value)
// runs the full set, matching `nexus doctor`.
//
// If the client disconnects mid-stream, Send fails: further events are
// dropped but the run continues to completion and is still cached, so
// a later GetReport sees the finished report. The Send error is
// returned so the stream ends with the disconnect, not a false
// success.
func (s *DoctorService) RunChecks(ctx context.Context, req *connect.Request[nexusv1.RunChecksRequest], stream *connect.ServerStream[nexusv1.RunChecksResponse]) error {
	runner := s.runner
	if !req.Msg.GetIncludeRemote() {
		runner = s.runner.WithSkipRemote()
	}
	var sendErr error
	report := runner.Run(ctx, func(c doctor.Check) {
		if sendErr != nil {
			return
		}
		if err := stream.Send(&nexusv1.RunChecksResponse{Check: checkToProto(c)}); err != nil {
			sendErr = err
		}
	})
	s.mu.Lock()
	s.report = &report
	s.mu.Unlock()
	return sendErr
}

// GetReport returns the latest completed report. When no run has
// completed yet (daemon just started, no RunChecks call), it runs the
// full check set once and caches that — an empty report would make the
// console's diagnosis card look broken for no reason.
func (s *DoctorService) GetReport(ctx context.Context, req *connect.Request[nexusv1.GetReportRequest]) (*connect.Response[nexusv1.GetReportResponse], error) {
	s.mu.Lock()
	report := s.report
	s.mu.Unlock()
	if report == nil {
		r := s.runner.Run(ctx, nil)
		s.mu.Lock()
		s.report = &r
		s.mu.Unlock()
		report = &r
	}
	checks := make([]*nexusv1.CheckEvent, 0, len(report.Checks))
	for _, c := range report.Checks {
		checks = append(checks, checkToProto(c))
	}
	return connect.NewResponse(&nexusv1.GetReportResponse{
		Checks:        checks,
		CheckedAtUnix: report.CheckedAt.Unix(),
		Summary:       report.Summary,
	}), nil
}
