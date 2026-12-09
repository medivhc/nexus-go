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
}

// NewTerminalService builds the handler M3 registers. The signature is
// frozen by the I2 task brief: NewTerminalService(m *terminal.Manager)
// nexusv1connect.TerminalServiceHandler.
func NewTerminalService(m *terminal.Manager) nexusv1connect.TerminalServiceHandler {
	return &TerminalService{m: m}
}

func (s *TerminalService) OpenSession(ctx context.Context, req *connect.Request[nexusv1.OpenSessionRequest]) (*connect.Response[nexusv1.OpenSessionResponse], error) {
	id, err := s.m.Open(ctx, core.NodeID(req.Msg.Device), req.Msg.Command)
	if err != nil {
		return nil, mapTerminalError(err)
	}
	return connect.NewResponse(&nexusv1.OpenSessionResponse{SessionId: id}), nil
}

// Attach streams a session both ways. The first request must carry the
// session ID; later requests carry stdin bytes and/or a resize. Output
// is the session's scrollback replay first (from the start), then live
// output — so a client that attaches late still sees the screen
// (R06). The stream ends when the client disconnects or the session's
// process exits; the session keeps running on a detach (detach, not
// kill). A client half-closing its request stream (stdin EOF) only
// stops input: output keeps flowing until the session ends.
func (s *TerminalService) Attach(ctx context.Context, stream *connect.BidiStream[nexusv1.AttachRequest, nexusv1.AttachResponse]) error {
	// The first message names the session. A client that sends stdin
	// before naming a session gets InvalidArgument instead of a
	// stream attached to nothing.
	first, err := stream.Receive()
	if err != nil {
		return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("terminal: attach needs a first message with session_id: %w", err))
	}
	if first.SessionId == "" {
		return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("terminal: attach needs a session_id"))
	}
	// Device (I5 C1, R73 terminal shares): empty means this device;
	// a remote device attaches through the Manager's remote ref
	// (re-dial on drop, same as `nexus run <device>`).
	var sub *terminal.Subscription
	if first.Device == "" || core.NodeID(first.Device) == s.m.SelfName {
		sub, err = s.m.Attach(ctx, first.SessionId, 0)
	} else {
		sub, err = s.m.AttachRemote(ctx, core.NodeID(first.Device), first.SessionId, 0)
	}
	if err != nil {
		return mapTerminalError(err)
	}
	defer sub.Close()
	// Read-only (I5 C1, R73): a guest watches but never types. The
	// input pump below skips stdin/resize entirely, and the
	// subscription itself refuses input too, so no path can deliver
	// a keystroke into the session.
	if first.ReadOnly {
		sub.SendInput = func([]byte) error {
			return fmt.Errorf("terminal: read-only attach (share guest): input is dropped")
		}
		sub.Resize = func(int, int) error {
			return fmt.Errorf("terminal: read-only attach (share guest): resize is dropped")
		}
	}

	// Input pump: stdin/resize frames from the client to the session.
	// It ends when the client closes the stream; the handler does
	// NOT return then — stdin EOF only stops input (like ssh: the
	// remote side keeps running and its output still arrives). The
	// handler returns when the session ends (sub.C closes) or the
	// stream itself ends (ctx done). Returning on input EOF would
	// lose a fast command's output: a client with piped stdin
	// half-closes at once, before the command has printed.
	//
	// A SendInput error is NOT swallowed: a full input queue (or a
	// pump that has already ended) means the bytes are lost, and the
	// client must learn that — the pump reports it on inputErr and
	// the handler returns, closing the attach stream, so the client
	// sees the disconnect and can re-attach instead of typing into
	// a void. (Resize errors stay swallowed: a lost resize is
	// cosmetic, and closing the stream over it would be worse.)
	inputErr := make(chan error, 1)
	go func() {
		for {
			msg, err := stream.Receive()
			if err != nil {
				return
			}
			// Read-only attaches drop input at the door: stdin
			// and resize frames are read and discarded, never
			// delivered (the subscription refuses them too).
			if first.ReadOnly {
				continue
			}
			if len(msg.Stdin) > 0 {
				if err := sub.SendInput(msg.Stdin); err != nil {
					select {
					case inputErr <- err:
					default:
					}
					return
				}
			}
			if msg.Cols > 0 && msg.Rows > 0 {
				_ = sub.Resize(int(msg.Cols), int(msg.Rows))
			}
		}
	}()

	// Output pump: replay first, then live, in order. A send error
	// means the client went away; the handler returns and detaches.
	send := func(streamName string, data []byte) error {
		return stream.Send(&nexusv1.AttachResponse{Data: data, Stream: streamName})
	}
	for _, c := range sub.Replay {
		if err := send(c.Stream, c.Data); err != nil {
			return err
		}
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-inputErr:
			// Input could not be delivered (queue full, or the
			// pump ended): end the attach so the client sees the
			// disconnect and re-attaches, instead of believing
			// its keystrokes arrived.
			return connect.NewError(connect.CodeUnavailable, fmt.Errorf("terminal: attach input was not delivered: %w", err))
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
