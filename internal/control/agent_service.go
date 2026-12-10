// Package control holds the Connect service implementations (DESIGN
// M3). This file is M9-owned: the AgentService handler. It only
// depends on the agent Runner and the generated Connect code — never
// on transport, relay, or identity internals. The server skeleton
// (mux, loopback listener, QUIC bridge) and the Register wiring
// belong to M3; this handler is registered by M3's
// control.Server.RegisterAgent.
package control

import (
	"context"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/agent"
)

// AgentService implements nexusv1connect.AgentServiceHandler over an
// agent.Runtime. Tasks live in the daemon (in the Runner), so a CLI
// that only holds a Connect client can submit, follow, and cancel
// tasks, and ask the owner questions.
//
// Wire mapping: the proto's TaskEvent.type is the five types the
// proto documents (started | progress | done | failed |
// cancelled). The runtime's refinements (tool_call, tool_result,
// tool_denied, question, answer, budget_exceeded) travel as
// progress with the refinement in brackets at the front of the
// detail ("[tool_call] step 1: ..."), so a wire reader can still
// tell them apart; the stored events.jsonl keeps the full type, so
// replay is faithful. A budget timeout surfaces as failed on the
// wire — the proto has no budget_exceeded type, and the detail says
// "budget exceeded: timeout" — rather than inventing a sixth type
// the proto does not document.
//
// Error mapping: bad task / unknown tool / undeclared tool ->
// InvalidArgument, unknown task -> NotFound, cancelling a finished
// task -> FailedPrecondition. AnswerQuestion maps unknown question
// -> NotFound, invalid answer -> InvalidArgument, answering twice ->
// FailedPrecondition (see mapAnswerError).
type AgentService struct {
	rt agent.Runtime
	qs *agent.QuestionStore
	// RemoteAnswer answers a question on another device (I5 C1,
	// m8 push): the daemon wires it to a control-plane dial
	// (roster lookup + DialPeer + the origin's AnswerQuestion).
	// Nil means this daemon cannot answer remotely — a request
	// naming another device is refused, never silently answered
	// locally.
	RemoteAnswer func(ctx context.Context, device, questionID, answer string) (string, error)
}

// NewAgentService builds the handler M3 registers. It returns the
// concrete service (not the handler interface) so the daemon can
// wire the optional remote-answer dialer; the value still
// satisfies nexusv1connect.AgentServiceHandler.
func NewAgentService(rt agent.Runtime, qs *agent.QuestionStore) *AgentService {
	return &AgentService{rt: rt, qs: qs}
}

func (s *AgentService) SubmitTask(ctx context.Context, req *connect.Request[nexusv1.SubmitTaskRequest]) (*connect.Response[nexusv1.SubmitTaskResponse], error) {
	task := agent.Task{
		Goal: req.Msg.Task.Goal,
		Budget: agent.Budget{
			MaxSteps:     int(req.Msg.Task.MaxSteps),
			Timeout:      time.Duration(req.Msg.Task.TimeoutMs) * time.Millisecond,
			MaxCostCents: req.Msg.Task.MaxCostCents,
		},
	}
	for _, t := range req.Msg.Task.Tools {
		task.Tools = append(task.Tools, agent.ToolRef(t))
	}
	id, err := s.rt.Submit(ctx, task)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	return connect.NewResponse(&nexusv1.SubmitTaskResponse{TaskId: string(id)}), nil
}

// TaskEvents replays the stored log first, then streams live events
// until the terminal one. A client that attaches late still sees the
// whole task (the log is the replay source), and a client that
// attaches to a finished task gets the full log and then the stream
// ends.
func (s *AgentService) TaskEvents(ctx context.Context, req *connect.Request[nexusv1.TaskEventsRequest], stream *connect.ServerStream[nexusv1.TaskEventsResponse]) error {
	ch, err := s.rt.Events(agent.TaskID(req.Msg.TaskId))
	if err != nil {
		return mapAgentError(err)
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case e, ok := <-ch:
			if !ok {
				return nil
			}
			if err := stream.Send(&nexusv1.TaskEventsResponse{Event: mapTaskEvent(e)}); err != nil {
				return err
			}
			if e.IsTerminal() {
				return nil
			}
		}
	}
}

func (s *AgentService) CancelTask(ctx context.Context, req *connect.Request[nexusv1.CancelTaskRequest]) (*connect.Response[nexusv1.CancelTaskResponse], error) {
	if err := s.rt.Cancel(agent.TaskID(req.Msg.TaskId)); err != nil {
		return nil, mapAgentError(err)
	}
	return connect.NewResponse(&nexusv1.CancelTaskResponse{}), nil
}

// AskHuman asks the owner a structured question (R139) and blocks
// until the answer arrives or the caller's context ends. The
// question stays pending in its file when the caller goes away —
// the owner may still answer it later via `nexus agent answer`.
func (s *AgentService) AskHuman(ctx context.Context, req *connect.Request[nexusv1.AskHumanRequest]) (*connect.Response[nexusv1.AskHumanResponse], error) {
	msg := req.Msg
	if err := agent.ValidateQuestion(msg.Kind, msg.Options); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	answer, err := s.qs.Ask(ctx, msg.TaskId, msg.Question, msg.Kind, msg.Options)
	if err != nil {
		// A cancelled wait is the caller's doing, not a server
		// error: surface it as Canceled so the client can tell
		// "you hung up" from "the question failed".
		if ctx.Err() != nil {
			return nil, connect.NewError(connect.CodeCanceled, err)
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&nexusv1.AskHumanResponse{Answer: answer}), nil
}

// AnswerQuestion answers a pending question (R139, I5 A3, proto
// proposal P2): the RPC form of `nexus agent answer`. It validates
// with the same ValidateAnswer the file path uses, so the two can
// never disagree; it wakes the AskHuman waiter through the store.
// Error mapping: unknown question -> NotFound, invalid answer ->
// InvalidArgument, already answered -> FailedPrecondition.
func (s *AgentService) AnswerQuestion(ctx context.Context, req *connect.Request[nexusv1.AnswerQuestionRequest]) (*connect.Response[nexusv1.AnswerQuestionResponse], error) {
	// A device other than this one (I5 C1, m8 push): the question
	// lives there, and the waiter is listening there — forward the
	// answer over the control plane instead of answering a file
	// that does not exist here.
	if dev := req.Msg.GetDevice(); dev != "" && dev != s.qs.Device {
		if s.RemoteAnswer == nil {
			return nil, connect.NewError(connect.CodeUnavailable, fmt.Errorf("agent: cannot answer a question on %q from here (remote answering is not wired on this daemon)", dev))
		}
		norm, err := s.RemoteAnswer(ctx, dev, req.Msg.GetQuestionId(), req.Msg.GetAnswer())
		if err != nil {
			return nil, err
		}
		// The answer landed on the origin; record it on the
		// local notice too, so this daemon's watchers see the
		// [answered] event and its questions list stops showing
		// the notice as pending (M2).
		s.qs.NoteAnswered(req.Msg.GetQuestionId(), norm)
		return connect.NewResponse(&nexusv1.AnswerQuestionResponse{NormalizedAnswer: norm}), nil
	}
	norm, err := s.qs.Answer(req.Msg.QuestionId, req.Msg.Answer)
	if err != nil {
		return nil, mapAnswerError(err)
	}
	return connect.NewResponse(&nexusv1.AnswerQuestionResponse{NormalizedAnswer: norm}), nil
}

// ListQuestions lists pending questions on this daemon (R139, I5
// C1): the owner's own questions plus remote notices this daemon
// has received. A remote notice is answered on its origin device,
// never here — the QuestionInfo says so (remote + origin_device).
func (s *AgentService) ListQuestions(ctx context.Context, req *connect.Request[nexusv1.ListQuestionsRequest]) (*connect.Response[nexusv1.ListQuestionsResponse], error) {
	qs, err := s.qs.ListAll()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	out := make([]*nexusv1.QuestionInfo, 0, len(qs))
	for _, q := range qs {
		out = append(out, questionToProto(q))
	}
	return connect.NewResponse(&nexusv1.ListQuestionsResponse{Questions: out}), nil
}

// WatchQuestions streams question events as they happen (R139, I5
// C1, m8 push): the store replays every currently pending question
// first, then pushes each new question, notice, and answer
// immediately. The stream ends when the caller goes away; there is
// no terminal event — questions keep coming for the life of the
// daemon.
//
// Caveat: the call blocks until the first event is sent —
// connect-go only flushes the stream head on the first Send, so a
// subscriber must do its setup (channels, watchers) before
// calling, not after the call returns.
func (s *AgentService) WatchQuestions(ctx context.Context, req *connect.Request[nexusv1.WatchQuestionsRequest], stream *connect.ServerStream[nexusv1.WatchQuestionsResponse]) error {
	ch, cancel := s.qs.Subscribe()
	defer cancel()
	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-ch:
			if !ok {
				return nil
			}
			if err := stream.Send(&nexusv1.WatchQuestionsResponse{
				Question: questionToProto(ev.Question),
				Event:    ev.Event,
			}); err != nil {
				return err
			}
		}
	}
}

// NotifyQuestion records a question asked on another device (R139,
// I5 C1, m8 push): the daemon-to-daemon form of the roster-notice
// dial-out. The notice is validated like a local question, stored
// in memory only, and fanned out to this daemon's WatchQuestions
// subscribers. It confers no authority: the question still lives on
// the asking daemon, and answering it dials AnswerQuestion there.
func (s *AgentService) NotifyQuestion(ctx context.Context, req *connect.Request[nexusv1.NotifyQuestionRequest]) (*connect.Response[nexusv1.NotifyQuestionResponse], error) {
	info := req.Msg.GetQuestion()
	if info == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("agent: NotifyQuestion needs a question"))
	}
	q := agent.Question{
		ID: info.GetId(), TaskID: info.GetTaskId(), Question: info.GetQuestion(),
		Kind: info.GetKind(), Options: info.GetOptions(), Status: info.GetStatus(),
		Answer: info.GetAnswer(), CreatedAt: info.GetCreatedAtUnix(),
	}
	if err := s.qs.NoteRemote(q, info.GetOriginDevice()); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	return connect.NewResponse(&nexusv1.NotifyQuestionResponse{}), nil
}

func questionToProto(q agent.Question) *nexusv1.QuestionInfo {
	return &nexusv1.QuestionInfo{
		Id: q.ID, TaskId: q.TaskID, Question: q.Question, Kind: q.Kind,
		Options: q.Options, Status: q.Status, Answer: q.Answer,
		CreatedAtUnix: q.CreatedAt, OriginDevice: q.OriginDevice, Remote: q.Remote,
	}
}

func mapAnswerError(err error) error {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "unknown question"):
		return connect.NewError(connect.CodeNotFound, err)
	case strings.Contains(msg, "already answered"):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case strings.Contains(msg, "must be"),
		strings.Contains(msg, "must name"),
		strings.Contains(msg, "is not one of"),
		strings.Contains(msg, "unknown question kind"):
		return connect.NewError(connect.CodeInvalidArgument, err)
	default:
		return connect.NewError(connect.CodeInternal, err)
	}
}

// mapTaskEvent maps a runtime event onto the proto event. See the
// type comment for why refinements become progress-with-a-prefix.
func mapTaskEvent(e agent.TaskEvent) *nexusv1.TaskEvent {
	typ := e.Type
	detail := e.Detail
	switch typ {
	case agent.EventStarted, agent.EventProgress, agent.EventDone, agent.EventFailed, agent.EventCancelled:
		// The five the proto documents, unchanged.
	case agent.EventBudgetExceeded:
		// No budget_exceeded on the wire: failed, with the reason
		// in the detail (which already says "budget exceeded").
		typ = agent.EventFailed
	default:
		typ = agent.EventProgress
		detail = "[" + e.Type + "] " + e.Detail
	}
	return &nexusv1.TaskEvent{
		TaskId: string(e.TaskID),
		Type:   typ,
		Detail: detail,
		AtUnix: e.At.Unix(),
	}
}

func mapAgentError(err error) error {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "unknown task"):
		return connect.NewError(connect.CodeNotFound, err)
	case strings.Contains(msg, "already finished"),
		strings.Contains(msg, "already done"),
		strings.Contains(msg, "already failed"),
		strings.Contains(msg, "already cancelled"):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	default:
		return connect.NewError(connect.CodeInternal, fmt.Errorf("agent: %w", err))
	}
}
