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
	"fmt"
	"sync"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/doctor"
)

// doctorReportCacheTTL bounds how long a completed report is served
// without re-running the checks. The checks are cheap except the
// peer-dial sweep (up to 3s per online peer), so a minute of caching
// keeps the console's first visit to one run while staying fresh
// enough for a diagnosis card.
const doctorReportCacheTTL = 60 * time.Second

// DoctorService implements nexusv1connect.DoctorServiceHandler over a
// doctor.Runner. The Runner is built by the daemon from the same store
// and transport the CLI doctor uses, so the service and the CLI report
// identical checks.
//
// Remote diagnosis (P4, I4, M12): RunRemoteChecks dials a roster
// peer's DoctorService through the RemoteDoctor dialer the daemon
// wires (remote_doctor.go). The dialer is injected by functional
// option so the handler keeps its constructor shape.
type DoctorService struct {
	runner *doctor.Runner
	// remote dials a peer's DoctorService for RunRemoteChecks; nil
	// means remote diagnosis is not wired (the handler reports
	// Unimplemented rather than pretending it works).
	remote RemoteDoctor
	// remoteTimeout bounds one RunRemoteChecks run end to end; zero
	// means DefaultRemoteRunTimeout.
	remoteTimeout time.Duration

	mu sync.Mutex
	// report is the latest completed run, nil until the first.
	report *doctor.Report
	// inflight is non-nil while a GetReport-triggered run is in
	// progress; it is closed when that run completes and its report
	// is cached. Concurrent GetReport callers wait on it instead of
	// starting their own run (single-flight).
	inflight chan struct{}
}

// DoctorServiceOption configures a DoctorService.
type DoctorServiceOption func(*DoctorService)

// WithRemoteDoctor wires remote diagnosis (P4): the dialer the
// handler uses to reach a peer's DoctorService.
func WithRemoteDoctor(d RemoteDoctor) DoctorServiceOption {
	return func(s *DoctorService) { s.remote = d }
}

// DefaultRemoteRunTimeout bounds one RunRemoteChecks run end to end:
// the peer's own RunChecks can take up to its own budget, plus dial
// and streaming overhead.
const DefaultRemoteRunTimeout = 60 * time.Second

// NewDoctorService builds the handler M3 registers. The runner must be
// non-nil; a nil runner panics the same way a nil Manager would in the
// M4/M5 constructors.
func NewDoctorService(runner *doctor.Runner, opts ...DoctorServiceOption) nexusv1connect.DoctorServiceHandler {
	if runner == nil {
		panic("control: NewDoctorService with nil runner")
	}
	s := &DoctorService{runner: runner}
	for _, o := range opts {
		o(s)
	}
	return s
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

// remoteTimeoutOrDefault returns the configured remote run bound.
func (s *DoctorService) remoteTimeoutOrDefault() time.Duration {
	if s.remoteTimeout > 0 {
		return s.remoteTimeout
	}
	return DefaultRemoteRunTimeout
}

// RunRemoteChecks (P4) dials a roster peer's DoctorService and
// streams its RunChecks events back to the caller, in the peer's
// order. The peer's own RunChecks runs on the peer, so peer-dial
// checks inside it measure the peer's view of the network; the
// include_remote flag is passed through as-is.
//
// Errors are reported as events, not RPC errors: a dial failure or a
// mid-stream failure sends one fail CheckEvent (name "remote-dial")
// and returns nil, so the console and the CLI show the cause with
// the next step instead of a bare error code. An unwired dialer is
// the one exception — that is a server configuration error and is
// reported as Unimplemented. A client disconnect mid-stream returns
// the send error, like RunChecks.
func (s *DoctorService) RunRemoteChecks(ctx context.Context, req *connect.Request[nexusv1.RunRemoteChecksRequest], stream *connect.ServerStream[nexusv1.RunRemoteChecksResponse]) error {
	if s.remote == nil {
		return connect.NewError(connect.CodeUnimplemented, fmt.Errorf("control: remote diagnosis is not wired on this daemon"))
	}
	peer := req.Msg.GetPeer()
	if peer == "" {
		return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("control: RunRemoteChecks needs a device name or peer id"))
	}
	ctx, cancel := context.WithTimeout(ctx, s.remoteTimeoutOrDefault())
	defer cancel()

	sendFail := func(detail, hint string) error {
		if err := stream.Send(&nexusv1.RunRemoteChecksResponse{Check: &nexusv1.CheckEvent{
			Name:   "remote-dial",
			Status: string(doctor.StatusFail),
			Detail: detail,
			Hint:   hint,
		}}); err != nil {
			return err
		}
		return nil
	}

	client, closeClient, err := s.remote.DialDoctor(ctx, peer)
	if err != nil {
		return sendFail(fmt.Sprintf("could not reach %q: %v", peer, err), "check the device is online (nexus devices) and the local daemon can reach it, then retry")
	}
	defer closeClient()

	rstream, err := client.RunChecks(ctx, connect.NewRequest(&nexusv1.RunChecksRequest{IncludeRemote: req.Msg.GetIncludeRemote()}))
	if err != nil {
		return sendFail(fmt.Sprintf("could not start checks on %q: %v", peer, err), "the peer answered the dial but its doctor service refused the run; check the peer's daemon log")
	}
	for rstream.Receive() {
		if err := stream.Send(&nexusv1.RunRemoteChecksResponse{Check: rstream.Msg().GetCheck()}); err != nil {
			return err
		}
	}
	if err := rstream.Err(); err != nil {
		return sendFail(fmt.Sprintf("checks on %q stopped early: %v", peer, err), "the peer's doctor run was interrupted; the events already shown are valid, retry for the rest")
	}
	return nil
}

// GetReport returns the latest completed report. When no run has
// completed yet (daemon just started, no RunChecks call), it runs
// the full check set once and caches that — an empty report would make the
// console's diagnosis card look broken for no reason.
//
// The cache is time-bounded (doctorReportCacheTTL, keyed on the
// report's CheckedAt): a fresh report is returned as-is, so the
// console's three pages share one first-visit run. Concurrent
// GetReport calls while a run is in flight share that one run
// (single-flight): late callers wait for the leader to finish and
// read the same cached report; a waiter whose context is cancelled
// returns its context error instead of waiting forever.
func (s *DoctorService) GetReport(ctx context.Context, req *connect.Request[nexusv1.GetReportRequest]) (*connect.Response[nexusv1.GetReportResponse], error) {
	for {
		s.mu.Lock()
		if s.report != nil && time.Since(s.report.CheckedAt) < doctorReportCacheTTL {
			report := s.report
			s.mu.Unlock()
			return reportResponse(report), nil
		}
		if s.inflight != nil {
			done := s.inflight
			s.mu.Unlock()
			select {
			case <-done:
				// The leader cached its report; loop and read it.
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		// No fresh report and no run in flight: this caller is the
		// leader. The run itself happens without holding mu.
		done := make(chan struct{})
		s.inflight = done
		s.mu.Unlock()

		// The deferred close covers a panicking Run as well: without
		// it a panic would leave inflight set and the channel
		// unclosed, and every later GetReport would wait on a dead
		// channel until its own context ended.
		defer func() {
			s.mu.Lock()
			if s.inflight == done {
				s.inflight = nil
			}
			close(done)
			s.mu.Unlock()
		}()

		r := s.runner.Run(ctx, nil)
		s.mu.Lock()
		s.report = &r
		s.mu.Unlock()
		return reportResponse(&r), nil
	}
}

// reportResponse converts a completed report to its proto form.
func reportResponse(report *doctor.Report) *connect.Response[nexusv1.GetReportResponse] {
	checks := make([]*nexusv1.CheckEvent, 0, len(report.Checks))
	for _, c := range report.Checks {
		checks = append(checks, checkToProto(c))
	}
	return connect.NewResponse(&nexusv1.GetReportResponse{
		Checks:        checks,
		CheckedAtUnix: report.CheckedAt.Unix(),
		Summary:       report.Summary,
	})
}
