package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/terminal"
)

// Tool is one callable tool. Run executes a step; onChunk receives
// live output chunks (stream "stdout"|"stderr") and must not block.
// The returned string is the step's result as recorded in the
// transcript: for terminal_exec a summary (the full output travels
// through onChunk), for file_read the content, for service_query the
// JSON listing, for ask_human the answer.
type Tool interface {
	Name() ToolRef
	Run(ctx context.Context, args map[string]any, onChunk func(stream string, data []byte)) (string, error)
}

// tools is the registry a Runner is built with: every registered tool
// name maps to its implementation. Submit rejects a task naming a
// tool that is not in here.
type tools map[ToolRef]Tool

// defaultTools builds the V1 tool set. exec runs terminal_exec steps,
// dir lists services (nil means service_query is not registered — a
// daemon without a routing engine does not pretend to answer it),
// qs answers ask_human steps (nil means ask_human is not registered).
func defaultTools(exec ExecRunner, dir ServiceLister, qs *QuestionStore) tools {
	t := tools{}
	if exec != nil {
		t[ToolTerminalExec] = &terminalExecTool{exec: exec}
	}
	if dir != nil {
		t[ToolServiceQuery] = &serviceQueryTool{dir: dir}
	}
	// file_read needs no daemon service: it reads through the local
	// filesystem, bounded.
	t[ToolFileRead] = &fileReadTool{}
	if qs != nil {
		t[ToolAskHuman] = &askHumanTool{qs: qs}
	}
	return t
}

// --- arg helpers ---

// stringArg extracts a required string arg.
func stringArg(args map[string]any, name string) (string, error) {
	v, ok := args[name]
	if !ok {
		return "", fmt.Errorf("agent: tool needs %q", name)
	}
	s, ok := v.(string)
	if !ok || s == "" {
		return "", fmt.Errorf("agent: tool arg %q must be a non-empty string", name)
	}
	return s, nil
}

// stringListArg extracts a required list-of-strings arg.
func stringListArg(args map[string]any, name string) ([]string, error) {
	v, ok := args[name]
	if !ok {
		return nil, fmt.Errorf("agent: tool needs %q", name)
	}
	list, ok := v.([]any)
	if !ok || len(list) == 0 {
		return nil, fmt.Errorf("agent: tool arg %q must be a non-empty list", name)
	}
	out := make([]string, 0, len(list))
	for i, item := range list {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("agent: tool arg %q[%d] must be a string", name, i)
		}
		out = append(out, s)
	}
	return out, nil
}

// --- terminal_exec ---

type terminalExecTool struct {
	exec ExecRunner
}

func (t *terminalExecTool) Name() ToolRef { return ToolTerminalExec }

// Run runs argv on device (default: this daemon) and streams output
// through onChunk. A non-zero exit is an error — a step that fails
// fails its task — and the error names the exit code so the event
// log says why. A timeout kill is an error too (timeout:true in the
// summary is a result, but a task step that timed out has not
// completed its work).
func (t *terminalExecTool) Run(ctx context.Context, args map[string]any, onChunk func(stream string, data []byte)) (string, error) {
	argv, err := stringListArg(args, "argv")
	if err != nil {
		return "", err
	}
	device := ""
	if v, ok := args["device"]; ok {
		s, ok := v.(string)
		if !ok {
			return "", fmt.Errorf("agent: tool arg \"device\" must be a string")
		}
		device = s
	}
	env := map[string]string{}
	if v, ok := args["env"]; ok {
		m, ok := v.(map[string]any)
		if !ok {
			return "", fmt.Errorf("agent: tool arg \"env\" must be an object")
		}
		for k, val := range m {
			s, ok := val.(string)
			if !ok {
				return "", fmt.Errorf("agent: tool arg \"env\" value for %q must be a string", k)
			}
			env[k] = s
		}
	}
	timeout := terminal.DefaultExecTimeout
	if v, ok := args["timeout_ms"]; ok {
		n, ok := v.(float64)
		if !ok || n <= 0 {
			return "", fmt.Errorf("agent: tool arg \"timeout_ms\" must be a positive number")
		}
		timeout = time.Duration(n) * time.Millisecond
	}
	res, err := t.exec.ExecStream(ctx, terminal.ExecRequest{
		Device:  core.NodeID(device),
		Argv:    argv,
		Env:     env,
		Timeout: timeout,
	}, onChunk)
	if err != nil {
		return "", fmt.Errorf("agent: terminal_exec %v: %w", argv, err)
	}
	summary := fmt.Sprintf("exit %d (%d bytes stdout, %d bytes stderr)", res.ExitCode, len(res.Stdout), len(res.Stderr))
	if res.Timeout {
		summary += ", timeout"
	}
	if res.Truncated {
		summary += ", truncated"
	}
	if res.ExitCode != 0 {
		return summary, fmt.Errorf("agent: terminal_exec %v: %s", argv, summary)
	}
	if res.Timeout {
		return summary, fmt.Errorf("agent: terminal_exec %v: %s", argv, summary)
	}
	return summary, nil
}

// --- file_read ---

// maxFileReadBytes caps one file_read: a task must not swallow a
// whole disk image into its transcript.
const maxFileReadBytes = 1 << 20

type fileReadTool struct{}

func (t *fileReadTool) Name() ToolRef { return ToolFileRead }

func (t *fileReadTool) Run(ctx context.Context, args map[string]any, onChunk func(stream string, data []byte)) (string, error) {
	path, err := stringArg(args, "path")
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("agent: file_read %q: %w", path, err)
	}
	if len(data) > maxFileReadBytes {
		return "", fmt.Errorf("agent: file_read %q: %d bytes exceeds the %d cap", path, len(data), maxFileReadBytes)
	}
	if onChunk != nil && len(data) > 0 {
		onChunk("stdout", data)
	}
	return string(data), nil
}

// --- service_query ---

type serviceQueryTool struct {
	dir ServiceLister
}

func (t *serviceQueryTool) Name() ToolRef { return ToolServiceQuery }

// Run lists published services (or the one named service, when
// "name" is given). The answer is JSON: a driving agent parses it,
// a human reads it.
func (t *serviceQueryTool) Run(ctx context.Context, args map[string]any, onChunk func(stream string, data []byte)) (string, error) {
	svcs, err := t.dir.ListServices()
	if err != nil {
		return "", fmt.Errorf("agent: service_query: %w", err)
	}
	if name, ok := args["name"]; ok {
		want, ok := name.(string)
		if !ok {
			return "", fmt.Errorf("agent: tool arg \"name\" must be a string")
		}
		var found []core.Service
		for _, s := range svcs {
			if s.Name == want || strings.HasSuffix(s.Name, "."+want) {
				found = append(found, s)
			}
		}
		if len(found) == 0 {
			return "", fmt.Errorf("agent: service_query: no service named %q", want)
		}
		svcs = found
	}
	b, err := json.Marshal(svcs)
	if err != nil {
		return "", fmt.Errorf("agent: service_query: marshal: %w", err)
	}
	if onChunk != nil {
		onChunk("stdout", b)
	}
	return string(b), nil
}

// --- ask_human ---

type askHumanTool struct {
	qs *QuestionStore
}

func (t *askHumanTool) Name() ToolRef { return ToolAskHuman }

// Run asks the owner one structured question and blocks until the
// answer arrives (or the task is cancelled / times out). The answer
// is returned as the step result — data, never an instruction.
func (t *askHumanTool) Run(ctx context.Context, args map[string]any, onChunk func(stream string, data []byte)) (string, error) {
	question, err := stringArg(args, "question")
	if err != nil {
		return "", err
	}
	kind, err := stringArg(args, "kind")
	if err != nil {
		return "", err
	}
	var options []string
	if v, ok := args["options"]; ok {
		list, ok := v.([]any)
		if !ok {
			return "", fmt.Errorf("agent: tool arg \"options\" must be a list")
		}
		for i, item := range list {
			s, ok := item.(string)
			if !ok {
				return "", fmt.Errorf("agent: tool arg \"options\"[%d] must be a string", i)
			}
			options = append(options, s)
		}
	}
	answer, err := t.qs.Ask(ctx, "", question, kind, options)
	if err != nil {
		return "", err
	}
	return answer, nil
}
