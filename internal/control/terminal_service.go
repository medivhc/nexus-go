// Package control holds the Connect service implementations (DESIGN
// M3). This file is M4-owned: the TerminalService handler. It only
// depends on the terminal Manager and the generated Connect code —
// never on transport, relay, or identity internals. The server
// skeleton (mux, loopback listener, QUIC bridge) and the Register
// wiring belong to M3; this handler is registered by M3's
// control.Server.RegisterTerminal.
package control

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/terminal"
)

// TerminalService implements nexusv1connect.TerminalServiceHandler over
// a terminal.Manager. Sessions live in the daemon (in the Manager), so
// a CLI that only holds a Connect client can open, attach to, and exec
// on any device the daemon can reach.
//
// Error mapping: unknown session/device -> NotFound, bad input ->
// InvalidArgument, unreachable device -> Unavailable, exec timeout ->
// DeadlineExceeded (the result JSON still carries timeout:true when
// the command itself timed out — that is a result, not an error).
type TerminalService struct {
	m *terminal.Manager

	// attaches is the live AttachStream registry (I5-E, route B):
	// attach_id -> entry. SendInput keys on it, so input and output
	// are two RPCs on one attach instead of one bidi stream. The
	// registry lives on the handler (one instance serves both the
	// loopback listener and the QUIC 0x01 bridge), so an attach
	// opened on either path takes input from either.
	attachMu sync.Mutex
	attaches map[string]*attachEntry
}

// attachEntry is one live AttachStream: the Manager subscription plus
// the cancel that ends its output stream. brokenErr, when set, is the
// input-delivery failure that broke the attach: AttachStream returns
// it as Unavailable so the client re-attaches instead of typing
// into a void.
type attachEntry struct {
	sub       *terminal.Subscription
	sessionID string
	readOnly  bool
	cancel    context.CancelFunc

	brokenMu  sync.Mutex
	brokenErr error
}

// NewTerminalService builds the handler M3 registers. The signature is
// frozen by the I2 task brief: NewTerminalService(m *terminal.Manager)
// nexusv1connect.TerminalServiceHandler.
func NewTerminalService(m *terminal.Manager) nexusv1connect.TerminalServiceHandler {
	return &TerminalService{m: m, attaches: make(map[string]*attachEntry)}
}

func (s *TerminalService) OpenSession(ctx context.Context, req *connect.Request[nexusv1.OpenSessionRequest]) (*connect.Response[nexusv1.OpenSessionResponse], error) {
	id, err := s.m.Open(ctx, core.NodeID(req.Msg.Device), req.Msg.Command)
	if err != nil {
		return nil, mapTerminalError(err)
	}
	return connect.NewResponse(&nexusv1.OpenSessionResponse{SessionId: id}), nil
}

// AttachStream opens a server-streaming attach: one request names the
// session (plus device, read-only, attach_id, size), and the server
// streams the scrollback replay first (from the start), then live
// output — so a client that attaches late still sees the screen
// (R06). The stream ends when the client disconnects, the session's
// process exits, or input delivery breaks the attach (SendInput
// failure: the client sees Unavailable and re-attaches). A client
// that only ever calls SendInput without an AttachStream gets
// NotFound; the session keeps running on a detach (detach, not
// kill). Each attached client is isolated (R08): its own Manager
// subscription, its own backpressure queue, its own attach_id.
//
// Note the call returns promptly even for a session that prints
// nothing yet: the handler sends one empty frame when the replay
// is empty (connect-go flushes response headers only on the first
// Send). Without it the client's AttachStream call would block
// until the session's first output byte — and a quiet session
// would stall the attach and all input, since the CLI's stdin
// pump and the console's push-queue both start only after the
// call returns. Input typed meanwhile is not lost: it is queued
// behind the call and delivered once the stream is open.
func (s *TerminalService) AttachStream(ctx context.Context, req *connect.Request[nexusv1.AttachStreamRequest], stream *connect.ServerStream[nexusv1.AttachStreamResponse]) error {
	if req.Msg.SessionId == "" {
		return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("terminal: attach-stream needs a session_id"))
	}
	if req.Msg.AttachId == "" {
		return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("terminal: attach-stream needs an attach_id"))
	}
	// Device (I5 C1, R73 terminal shares): empty means this device;
	// a remote device attaches through the Manager's remote ref
	// (re-dial on drop, same as `nexus run <device>`).
	var sub *terminal.Subscription
	var err error
	if req.Msg.Device == "" || core.NodeID(req.Msg.Device) == s.m.SelfName {
		sub, err = s.m.Attach(ctx, req.Msg.SessionId, 0)
	} else {
		sub, err = s.m.AttachRemote(ctx, core.NodeID(req.Msg.Device), req.Msg.SessionId, 0)
	}
	if err != nil {
		return mapTerminalError(err)
	}
	// Read-only (I5 C1, R73): a guest watches but never types. The
	// SendInput handler drops read-only input at the door, and the
	// subscription itself refuses input too, so no path can deliver
	// a keystroke into the session.
	if req.Msg.ReadOnly {
		sub.SendInput = func([]byte) error {
			return fmt.Errorf("terminal: read-only attach (share guest): input is dropped")
		}
		sub.Resize = func(int, int) error {
			return fmt.Errorf("terminal: read-only attach (share guest): resize is dropped")
		}
	}
	// The attach's own cancel: SendInput breaks the attach through
	// it (delivery failure), and the RPC ctx cancels it on client
	// disconnect. The output loop below distinguishes the two via
	// entry.brokenErr.
	sctx, cancel := context.WithCancel(ctx)
	entry := &attachEntry{
		sub:       sub,
		sessionID: req.Msg.SessionId,
		readOnly:  req.Msg.ReadOnly,
		cancel:    cancel,
	}
	s.attachMu.Lock()
	if _, dup := s.attaches[req.Msg.AttachId]; dup {
		s.attachMu.Unlock()
		cancel()
		sub.Close()
		return connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("terminal: attach_id %q is already in use", req.Msg.AttachId))
	}
	s.attaches[req.Msg.AttachId] = entry
	s.attachMu.Unlock()
	defer func() {
		s.attachMu.Lock()
		delete(s.attaches, req.Msg.AttachId)
		s.attachMu.Unlock()
		sub.Close()
	}()
	// The old bidi Attach ignored the first message's size (it only
	// applied cols/rows from later frames). The split carries the
	// size in the one request, so apply it here: the console's
	// 120x30 actually takes effect instead of the session starting
	// at the Manager's 80x24 until the first resize. A resize error
	// stays swallowed: a lost resize is cosmetic.
	if req.Msg.Cols > 0 && req.Msg.Rows > 0 {
		_ = sub.Resize(int(req.Msg.Cols), int(req.Msg.Rows))
	}

	// Output pump: replay first, then live, in order. A send error
	// means the client went away; the handler returns and detaches.
	send := func(streamName string, data []byte) error {
		return stream.Send(&nexusv1.AttachStreamResponse{Data: data, Stream: streamName})
	}
	// Open the stream at once when the replay is empty: connect-go
	// flushes response headers only on the first Send, so without
	// a first message the client's AttachStream call blocks until
	// the session's first output byte — and a session that prints
	// nothing yet (a bare `sleep`, a waiting `read`, a fresh shell
	// whose prompt never arrived) would stall the attach and all
	// input: the CLI's stdin pump and the console's push-queue
	// both start only after the call returns, so keystrokes would
	// never reach the session at all (the old bidi Attach
	// returned immediately — the split must not regress quiet
	// sessions; caught live on xc: a piped `echo` into a fresh
	// `bash` session sat 30s with no output). The frame carries
	// no data on the stdout lane; both clients ignore it. It goes
	// after registration on purpose: the client's SendInput must
	// find the attach already live.
	if len(sub.Replay) == 0 {
		if err := send("stdout", nil); err != nil {
			return err
		}
	}
	for _, c := range sub.Replay {
		if err := send(c.Stream, c.Data); err != nil {
			return err
		}
	}
	for {
		select {
		case <-sctx.Done():
			// Client disconnect (brokenErr unset) ends the attach
			// quietly; a broken attach reports Unavailable so the
			// client re-attaches instead of believing its
			// keystrokes arrived.
			entry.brokenMu.Lock()
			berr := entry.brokenErr
			entry.brokenMu.Unlock()
			if berr != nil {
				return connect.NewError(connect.CodeUnavailable, fmt.Errorf("terminal: attach input was not delivered: %w", berr))
			}
			return nil
		case c, ok := <-sub.C:
			if !ok {
				return nil
			}
			if err := send(c.Stream, c.Data); err != nil {
				return err
			}
		}
	}
}

// SendInput delivers stdin bytes and/or a resize to a live attach,
// keyed by attach_id. Unknown attach -> NotFound (the client
// re-attaches; the output stream is already gone or going). A
// session_id mismatch is InvalidArgument: the caller mixed up two
// attaches. Read-only attaches drop input at the door (the call
// succeeds — a guest typing is not an error, the bytes just never
// reach the session), mirroring the old bidi pump's `continue`.
func (s *TerminalService) SendInput(ctx context.Context, req *connect.Request[nexusv1.SendInputRequest]) (*connect.Response[nexusv1.SendInputResponse], error) {
	if req.Msg.AttachId == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("terminal: send-input needs an attach_id"))
	}
	s.attachMu.Lock()
	entry, ok := s.attaches[req.Msg.AttachId]
	s.attachMu.Unlock()
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("terminal: unknown attach %q (re-attach)", req.Msg.AttachId))
	}
	if req.Msg.SessionId != "" && req.Msg.SessionId != entry.sessionID {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("terminal: attach %q is for session %q, not %q", req.Msg.AttachId, entry.sessionID, req.Msg.SessionId))
	}
	if entry.readOnly {
		return connect.NewResponse(&nexusv1.SendInputResponse{}), nil
	}
	if len(req.Msg.Stdin) > 0 {
		// A SendInput error is NOT swallowed: a full input queue
		// (or a pump that has already ended) means the bytes are
		// lost, and the client must learn that — break the attach
		// so the output stream ends with Unavailable and the
		// client re-attaches, instead of typing into a void.
		// (Resize errors stay swallowed: a lost resize is
		// cosmetic, and closing the stream over it would be worse.)
		if err := entry.sub.SendInput(req.Msg.Stdin); err != nil {
			s.breakAttach(entry, err)
			return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("terminal: attach input was not delivered: %w", err))
		}
	}
	if req.Msg.Cols > 0 && req.Msg.Rows > 0 {
		_ = entry.sub.Resize(int(req.Msg.Cols), int(req.Msg.Rows))
	}
	return connect.NewResponse(&nexusv1.SendInputResponse{}), nil
}

// breakAttach marks an attach broken and ends its output stream:
// the AttachStream loop reports the error as Unavailable.
func (s *TerminalService) breakAttach(entry *attachEntry, err error) {
	entry.brokenMu.Lock()
	if entry.brokenErr == nil {
		entry.brokenErr = err
	}
	entry.brokenMu.Unlock()
	entry.cancel()
}

// Exec runs one command and returns the structured result (R09/R19):
// stdout, stderr, and the exit code as three lanes, plus a JSON
// document describing the run (argv, exit code, timeout, truncation).
// A remote command whose connection dies mid-exec reports Unavailable
// with "outcome unknown" — the error never pretends to know whether
// the command ran.
func (s *TerminalService) Exec(ctx context.Context, req *connect.Request[nexusv1.ExecRequest]) (*connect.Response[nexusv1.ExecResponse], error) {
	timeoutMs := req.Msg.TimeoutMs
	timeout := terminal.DefaultExecTimeout
	if timeoutMs > 0 {
		timeout = time.Duration(timeoutMs) * time.Millisecond
	}
	// The proto carries an untrusted timeout: clamp it (Mn3) so a
	// remote caller cannot ask for an unbounded exec.
	timeout = terminal.ClampExecTimeout(timeout)
	res, err := s.m.Exec(ctx, terminal.ExecRequest{
		Device:  core.NodeID(req.Msg.Device),
		Argv:    req.Msg.Argv,
		Env:     req.Msg.Env,
		Timeout: timeout,
	})
	if err != nil {
		return nil, mapTerminalError(err)
	}
	doc, _ := json.Marshal(execJSON{
		Argv:      req.Msg.Argv,
		ExitCode:  res.ExitCode,
		Timeout:   res.Timeout,
		Truncated: res.Truncated,
	})
	return connect.NewResponse(&nexusv1.ExecResponse{
		Stdout:   res.Stdout,
		Stderr:   res.Stderr,
		ExitCode: int32(res.ExitCode),
		Json:     string(doc),
	}), nil
}

// execJSON is the structured document in ExecResponse.json (R19). The
// field names are the stable contract a script parses; the proto
// carries it as an opaque string so the shape can grow without a
// proto change.
type execJSON struct {
	Argv      []string `json:"argv"`
	ExitCode  int      `json:"exit_code"`
	Timeout   bool     `json:"timeout"`
	Truncated bool     `json:"truncated"`
}

// ExecStream is Exec with live output (I4 M4 polish): one message
// per output chunk as it arrives, and a final message with
// done=true carrying the final exit_code/timeout/truncated/json.
// The client closing the stream cancels the execution: the handler
// ctx cancels, the executor's watchdog kills the process group.
// A remote command whose connection dies mid-exec reports
// Unavailable with "outcome unknown", like Exec.
func (s *TerminalService) ExecStream(ctx context.Context, req *connect.Request[nexusv1.ExecStreamRequest], stream *connect.ServerStream[nexusv1.ExecStreamResponse]) error {
	timeoutMs := req.Msg.TimeoutMs
	timeout := terminal.DefaultExecTimeout
	if timeoutMs > 0 {
		timeout = time.Duration(timeoutMs) * time.Millisecond
	}
	// The proto carries an untrusted timeout: clamp it (Mn3) so a
	// remote caller cannot ask for an unbounded exec.
	timeout = terminal.ClampExecTimeout(timeout)
	// Send errors inside the callback are swallowed: the stream is
	// already dead when they happen, and the handler ctx is
	// cancelled on disconnect, which kills the command through the
	// executor's watchdog. The callback runs on the executor's copy
	// goroutines — one per pipe (stdout, stderr) — so two chunks
	// can arrive at once: connect-go's ServerStream.Send is not
	// safe for concurrent use, and the sends are serialised here
	// (an unsynchronised pair raced the http2 writer and corrupted
	// the stream — caught by -race in TestRunJSON). The final send
	// below happens only after ExecStream returns, when the copy
	// goroutines have finished, but it takes the same lock so the
	// ordering is obvious.
	var sendMu sync.Mutex
	send := func(msg *nexusv1.ExecStreamResponse) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return stream.Send(msg)
	}
	res, err := s.m.ExecStream(ctx, terminal.ExecRequest{
		Device:  core.NodeID(req.Msg.Device),
		Argv:    req.Msg.Argv,
		Env:     req.Msg.Env,
		Timeout: timeout,
	}, func(streamName string, data []byte) {
		msg := &nexusv1.ExecStreamResponse{}
		switch streamName {
		case "stderr":
			msg.Stderr = data
		default:
			msg.Stdout = data
		}
		_ = send(msg)
	})
	if err != nil {
		return mapTerminalError(err)
	}
	doc, _ := json.Marshal(execJSON{
		Argv:      req.Msg.Argv,
		ExitCode:  res.ExitCode,
		Timeout:   res.Timeout,
		Truncated: res.Truncated,
	})
	return send(&nexusv1.ExecStreamResponse{
		ExitCode:  int32(res.ExitCode),
		Json:      string(doc),
		Done:      true,
		Timeout:   res.Timeout,
		Truncated: res.Truncated,
	})
}

// CloseSession ends a session (I4 M4 polish). kill=true kills the
// process group at once; kill=false hangs up gracefully (SIGHUP),
// and a process that ignores it keeps running until retried with
// kill=true. The session keeps its scrollback either way.
func (s *TerminalService) CloseSession(ctx context.Context, req *connect.Request[nexusv1.CloseSessionRequest]) (*connect.Response[nexusv1.CloseSessionResponse], error) {
	if req.Msg.SessionId == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("terminal: close-session needs a session_id"))
	}
	if err := s.m.CloseSession(ctx, req.Msg.SessionId, req.Msg.Kill); err != nil {
		return nil, mapTerminalError(err)
	}
	return connect.NewResponse(&nexusv1.CloseSessionResponse{}), nil
}

func (s *TerminalService) Resize(ctx context.Context, req *connect.Request[nexusv1.ResizeRequest]) (*connect.Response[nexusv1.ResizeResponse], error) {
	if err := s.m.Resize(ctx, req.Msg.SessionId, int(req.Msg.Cols), int(req.Msg.Rows)); err != nil {
		return nil, mapTerminalError(err)
	}
	return connect.NewResponse(&nexusv1.ResizeResponse{}), nil
}

// ListSessions lists every session the daemon knows (I5-C2b, R156):
// a thin wrapper over Manager.List. It carries no scrollback —
// Attach replays that on demand — so the list stays cheap even
// with long-lived sessions.
func (s *TerminalService) ListSessions(ctx context.Context, req *connect.Request[nexusv1.ListSessionsRequest]) (*connect.Response[nexusv1.ListSessionsResponse], error) {
	recs := s.m.List()
	out := make([]*nexusv1.TerminalSession, 0, len(recs))
	for _, r := range recs {
		out = append(out, &nexusv1.TerminalSession{
			SessionId:     r.ID,
			Device:        string(r.Device),
			Command:       r.Command,
			State:         string(r.State),
			Cols:          int32(r.Cols),
			Rows:          int32(r.Rows),
			CreatedAtUnix: r.CreatedAt.Unix(),
			Remote:        r.Remote,
			OwnerPeer:     r.Owner,
		})
	}
	return connect.NewResponse(&nexusv1.ListSessionsResponse{Sessions: out}), nil
}

// mapTerminalError turns Manager errors into Connect codes. The
// Manager's messages already name the device/session and the reason,
// so they are passed through — they contain no secrets (session
// output never appears in an error).
func mapTerminalError(err error) error {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "unknown session"):
		return connect.NewError(connect.CodeNotFound, err)
	case strings.Contains(msg, "unknown device"):
		return connect.NewError(connect.CodeNotFound, err)
	case strings.Contains(msg, "no dial path"),
		strings.Contains(msg, "dial peer"),
		strings.Contains(msg, "cannot reach"),
		strings.Contains(msg, "outcome unknown"),
		strings.Contains(msg, "not currently connected"):
		return connect.NewError(connect.CodeUnavailable, err)
	case strings.Contains(msg, "needs a command"),
		strings.Contains(msg, "needs positive"),
		strings.Contains(msg, "too many sessions"):
		return connect.NewError(connect.CodeInvalidArgument, err)
	default:
		return connect.NewError(connect.CodeInternal, err)
	}
}
