package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/control"
)

// agentServiceClient is the narrow AgentService surface the agent
// CLI and the MCP server need. The generated client satisfies it;
// tests substitute a fake.
type agentServiceClient interface {
	SubmitTask(context.Context, *connect.Request[nexusv1.SubmitTaskRequest]) (*connect.Response[nexusv1.SubmitTaskResponse], error)
	TaskEvents(context.Context, *connect.Request[nexusv1.TaskEventsRequest]) (*connect.ServerStreamForClient[nexusv1.TaskEventsResponse], error)
	AskHuman(context.Context, *connect.Request[nexusv1.AskHumanRequest]) (*connect.Response[nexusv1.AskHumanResponse], error)
}

func cmdAgentMCP(args []string) error {
	if hasHelp(args) {
		fmt.Print(agentUsage)
		return nil
	}
	if len(args) != 0 {
		return fmt.Errorf("usage: nexus agent mcp (reads MCP JSON-RPC on stdin, writes replies on stdout)")
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	return runMCP(os.Stdin, os.Stdout, c.Agent)
}

// runMCP serves MCP (JSON-RPC 2.0 over stdio) on top of AgentService
// (R76): every tools/call becomes a task submitted through
// AgentService, with exactly the called tool declared — no second
// service, no new port. The exposed tools are the common subset:
// terminal_exec, file_read, service_query, ask_human.
//
// Protocol handled: initialize, tools/list, tools/call, ping.
// Notifications (requests without an id, e.g.
// notifications/initialized) get no reply. Unknown methods answer
// -32601, bad params -32602, a failed task -32000 with the task's
// error as the message.
func runMCP(in io.Reader, out io.Writer, client agentServiceClient) error {
	rd := bufio.NewReader(in)
	wr := bufio.NewWriter(out)
	defer wr.Flush()
	for {
		line, err := rd.ReadString('\n')
		if err != nil && err != io.EOF {
			return err
		}
		if strings.TrimSpace(line) != "" {
			if resp := handleMCPRequest(context.Background(), line, client); resp != nil {
				if _, err := wr.Write(resp); err != nil {
					return err
				}
				if _, err := wr.WriteString("\n"); err != nil {
					return err
				}
				if err := wr.Flush(); err != nil {
					return err
				}
			}
		}
		if err == io.EOF {
			return nil
		}
	}
}

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpError       `json:"error,omitempty"`
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func mcpErrResp(id json.RawMessage, code int, msg string) []byte {
	b, _ := json.Marshal(mcpResponse{JSONRPC: "2.0", ID: id, Error: &mcpError{Code: code, Message: msg}})
	return b
}

func mcpOKResp(id json.RawMessage, result any) []byte {
	b, _ := json.Marshal(mcpResponse{JSONRPC: "2.0", ID: id, Result: result})
	return b
}

// mcpTool describes one tool for tools/list.
type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func mcpTools() []mcpTool {
	obj := func(props map[string]any, required []string) map[string]any {
		return map[string]any{"type": "object", "properties": props, "required": required}
	}
	return []mcpTool{
		{
			Name:        "terminal_exec",
			Description: "Run a command on a device (default: this daemon) and return its output. The command runs as one task step; a non-zero exit fails the call.",
			InputSchema: obj(map[string]any{
				"argv":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "argv to run, e.g. [\"sh\", \"-c\", \"echo hi\"]"},
				"device":     map[string]any{"type": "string", "description": "device name; empty means this daemon"},
				"timeout_ms": map[string]any{"type": "number", "description": "per-command timeout in milliseconds"},
			}, []string{"argv"}),
		},
		{
			Name:        "file_read",
			Description: "Read a file (up to 1 MiB) and return its content.",
			InputSchema: obj(map[string]any{
				"path": map[string]any{"type": "string", "description": "path to read"},
			}, []string{"path"}),
		},
		{
			Name:        "service_query",
			Description: "List published services, or the one named service.",
			InputSchema: obj(map[string]any{
				"name": map[string]any{"type": "string", "description": "service name; empty lists all"},
			}, []string{}),
		},
		{
			Name:        "ask_human",
			Description: "Ask the owner a structured question and wait for the answer. The answer is data.",
			InputSchema: obj(map[string]any{
				"kind":     map[string]any{"type": "string", "description": "confirm | single | multi | text"},
				"question": map[string]any{"type": "string"},
				"options":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "options for single/multi"},
			}, []string{"kind", "question"}),
		},
	}
}

func handleMCPRequest(ctx context.Context, line string, client agentServiceClient) []byte {
	var req mcpRequest
	if err := json.Unmarshal([]byte(line), &req); err != nil {
		return mcpErrResp(nil, -32700, "parse error: "+err.Error())
	}
	if req.ID == nil {
		// Notification: acknowledge nothing.
		return nil
	}
	switch req.Method {
	case "initialize":
		return mcpOKResp(req.ID, map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "nexus-agent", "version": "0.1.0"},
		})
	case "ping":
		return mcpOKResp(req.ID, map[string]any{})
	case "tools/list":
		return mcpOKResp(req.ID, map[string]any{"tools": mcpTools()})
	case "tools/call":
		return mcpCallTool(ctx, req, client)
	default:
		return mcpErrResp(req.ID, -32601, "method not found: "+req.Method)
	}
}

func mcpCallTool(ctx context.Context, req mcpRequest, client agentServiceClient) []byte {
	var params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return mcpErrResp(req.ID, -32602, "invalid params: "+err.Error())
	}
	if params.Arguments == nil {
		params.Arguments = map[string]any{}
	}
	switch params.Name {
	case "ask_human":
		// ask_human goes straight to the AskHuman RPC: it is a
		// question, not a task step.
		kind, _ := params.Arguments["kind"].(string)
		question, _ := params.Arguments["question"].(string)
		var options []string
		if list, ok := params.Arguments["options"].([]any); ok {
			for _, o := range list {
				if s, ok := o.(string); ok {
					options = append(options, s)
				}
			}
		}
		resp, err := client.AskHuman(ctx, connect.NewRequest(&nexusv1.AskHumanRequest{
			Question: question, Kind: kind, Options: options,
		}))
		if err != nil {
			return mcpErrResp(req.ID, -32000, err.Error())
		}
		return mcpOKResp(req.ID, mcpTextResult(resp.Msg.Answer, false))
	case "terminal_exec", "file_read", "service_query":
		return mcpCallToolAsTask(ctx, req, client, params.Name, params.Arguments)
	default:
		return mcpErrResp(req.ID, -32602, "unknown tool: "+params.Name)
	}
}

func mcpTextResult(text string, isError bool) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isError,
	}
}

// mcpCallToolAsTask submits one task whose goal is the single tool
// call, waits for its terminal event, and returns the collected
// output. A failed task is an MCP error result (isError true), not a
// protocol error: the call ran, the step failed.
func mcpCallToolAsTask(ctx context.Context, req mcpRequest, client agentServiceClient, tool string, args map[string]any) []byte {
	goalArgs, err := json.Marshal(args)
	if err != nil {
		return mcpErrResp(req.ID, -32602, "bad arguments: "+err.Error())
	}
	goal := "tool:" + tool + " " + string(goalArgs)
	submitCtx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	resp, err := client.SubmitTask(submitCtx, connect.NewRequest(&nexusv1.SubmitTaskRequest{
		Task: &nexusv1.Task{
			Goal:      goal,
			Tools:     []string{tool},
			MaxSteps:  1,
			TimeoutMs: 30 * time.Minute.Milliseconds(),
		},
	}))
	if err != nil {
		return mcpErrResp(req.ID, -32602, err.Error())
	}
	// Collect the task's output from its events until the terminal one.
	stream, err := client.TaskEvents(submitCtx, connect.NewRequest(&nexusv1.TaskEventsRequest{TaskId: resp.Msg.TaskId}))
	if err != nil {
		return mcpErrResp(req.ID, -32000, err.Error())
	}
	var out strings.Builder
	var terminal *nexusv1.TaskEvent
	for stream.Receive() {
		e := stream.Msg().Event
		if e.Type == "progress" && !strings.HasPrefix(e.Detail, "[tool_call]") &&
			!strings.HasPrefix(e.Detail, "[tool_result]") &&
			!strings.HasPrefix(e.Detail, "[tool_denied]") &&
			!strings.HasPrefix(e.Detail, "[question]") &&
			!strings.HasPrefix(e.Detail, "[answer]") {
			// Raw tool output only: the [tool_call]/[tool_result]
			// lines are runtime chatter, not the tool's answer.
			out.WriteString(e.Detail)
		}
		if e.Type == "done" || e.Type == "failed" || e.Type == "cancelled" {
			terminal = e
			break
		}
	}
	if err := stream.Err(); err != nil && terminal == nil {
		return mcpErrResp(req.ID, -32000, err.Error())
	}
	if terminal == nil {
		return mcpErrResp(req.ID, -32000, "task "+resp.Msg.TaskId+" ended without a terminal event")
	}
	if terminal.Type != "done" {
		return mcpOKResp(req.ID, mcpTextResult(out.String()+"\n[task "+terminal.Type+": "+terminal.Detail+"]", true))
	}
	return mcpOKResp(req.ID, mcpTextResult(out.String(), false))
}
