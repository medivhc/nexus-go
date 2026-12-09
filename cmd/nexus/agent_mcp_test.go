package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/agent"
	"github.com/medivhc/nexus-go/internal/control"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/terminal"
)

// fakeRoster is the terminal.Roster the MCP test drives: one device,
// this daemon, never revoked.
type fakeRoster struct {
	self core.PeerID
}

func (r fakeRoster) LookupName(name core.NodeID) (core.Device, bool) {
	if name == "self" || name == "" {
		return core.Device{PeerID: r.self, Name: "self"}, true
	}
	return core.Device{}, false
}

func (r fakeRoster) LookupPeer(peer core.PeerID) (core.Device, bool) {
	if peer == r.self {
		return core.Device{PeerID: r.self, Name: "self"}, true
	}
	return core.Device{}, false
}

func (r fakeRoster) IsRevoked(peer core.PeerID) bool { return false }

// TestMCPOverAgentService drives the whole MCP path end to end: the
// stdio JSON-RPC server, through the real AgentService, through the
// real Runner and terminal Manager (real exec, no fakes below the
// runtime). It proves an MCP client can run a command, read a file,
// and list tools with only the stdio protocol.
func TestMCPOverAgentService(t *testing.T) {
	dir := t.TempDir()
	self := core.PeerID{7}
	termMgr := terminal.NewManager(dir, "self", self, fakeRoster{self: self}, terminal.NewLocalExecutor(), nil)
	qs := agent.NewQuestionStore(filepath.Join(dir, "agent", "questions"))
	runner, err := agent.NewRunner(filepath.Join(dir, "agent"), termMgr, nil, qs)
	if err != nil {
		t.Fatal(err)
	}
	srv := control.New()
	srv.RegisterAgent(control.NewAgentService(runner, qs))
	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(httpSrv.Close)
	client := nexusv1connect.NewAgentServiceClient(httpSrv.Client(), httpSrv.URL)

	note := filepath.Join(dir, "note.txt")
	if err := os.WriteFile(note, []byte("mcp-note-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	var in bytes.Buffer
	writeReq := func(id int, method, params string) {
		line, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": id, "method": method,
			"params": json.RawMessage(params),
		})
		in.Write(line)
		in.WriteByte('\n')
	}
	writeReq(1, "initialize", `{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"0"}}`)
	writeReq(2, "tools/list", `{}`)
	writeReq(3, "tools/call", `{"name":"terminal_exec","arguments":{"argv":["sh","-c","echo mcp-hello"]}}`)
	writeReq(4, "tools/call", `{"name":"file_read","arguments":{"path":"`+note+`"}}`)
	writeReq(5, "tools/call", `{"name":"nope","arguments":{}}`)
	var out bytes.Buffer
	if err := runMCP(&in, &out, client); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("got %d replies, want 5:\n%s", len(lines), out.String())
	}
	var replies []map[string]any
	for _, l := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("reply %q is not JSON: %v", l, err)
		}
		replies = append(replies, m)
	}
	// 1: initialize names the server.
	info, _ := replies[0]["result"].(map[string]any)["serverInfo"].(map[string]any)
	if info["name"] != "nexus-agent" {
		t.Fatalf("initialize serverInfo = %v, want name nexus-agent", info)
	}
	// 2: tools/list exposes the four tools.
	tools, _ := replies[1]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 4 {
		t.Fatalf("tools/list returned %d tools, want 4", len(tools))
	}
	// 3: terminal_exec ran the command and returned its output.
	text3 := replies[2]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text3, "mcp-hello") {
		t.Fatalf("terminal_exec result = %q, want mcp-hello", text3)
	}
	if replies[2]["result"].(map[string]any)["isError"] != false {
		t.Fatalf("terminal_exec isError = true, want false")
	}
	// 4: file_read returned the file.
	text4 := replies[3]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text4, "mcp-note-content") {
		t.Fatalf("file_read result = %q, want mcp-note-content", text4)
	}
	// 5: an unknown tool is a protocol error, not a crash.
	if replies[4]["error"] == nil {
		t.Fatalf("unknown tool got no error: %v", replies[4])
	}
	if int(replies[4]["error"].(map[string]any)["code"].(float64)) != -32602 {
		t.Fatalf("unknown tool error = %v, want code -32602", replies[4]["error"])
	}
}
