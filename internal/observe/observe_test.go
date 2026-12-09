package observe

import (
	"bytes"
	"encoding/json"
	"log"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	fakeSecret   = "s3cr3t-value-12345"
	fakeToken    = "tok_abcdef0123456789"
	fakeJoinCode = "YMTFJW-84Z2AH"
	fakeLoopback = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	fakePeerHex  = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func TestRedact(t *testing.T) {
	cases := []struct {
		in   string
		keep []string // must survive
		drop []string // must not survive
	}{
		{
			"vault put secret=" + fakeSecret,
			[]string{"vault put secret="},
			[]string{fakeSecret},
		},
		{
			"token: " + fakeToken + " peer " + fakePeerHex,
			[]string{fakePeerHex, "token:"},
			[]string{fakeToken},
		},
		{
			`{"api_key": "` + fakeSecret + `", "device": "xc"}`,
			[]string{`"device": "xc"`, "api_key"},
			[]string{fakeSecret},
		},
		{
			"Authorization: Bearer " + fakeToken,
			[]string{"Authorization: Bearer"},
			[]string{fakeToken},
		},
		{
			"X-Nexus-Loopback-Token: " + fakeLoopback,
			[]string{"X-Nexus-Loopback-Token:"},
			[]string{fakeLoopback},
		},
		{
			"join " + fakeJoinCode + " accepted",
			[]string{"join", "accepted"},
			[]string{fakeJoinCode},
		},
		{
			"password=hunter2 user=x",
			[]string{"user=x"},
			[]string{"hunter2"},
		},
		{
			"dial peer " + fakePeerHex + " ok",
			[]string{fakePeerHex, "dial peer"},
			nil,
		},
	}
	for _, c := range cases {
		got := Redact(c.in)
		for _, k := range c.keep {
			if !strings.Contains(got, k) {
				t.Errorf("Redact(%q) = %q, want it to keep %q", c.in, got, k)
			}
		}
		for _, d := range c.drop {
			if strings.Contains(got, d) {
				t.Errorf("Redact(%q) = %q, want it to drop %q", c.in, got, d)
			}
		}
		if ContainsSecret(got) {
			t.Errorf("Redact(%q) = %q still contains a secret-shaped value", c.in, got)
		}
	}
	// Idempotent and clean-text preserving.
	if got := Redact("plain log line"); got != "plain log line" {
		t.Errorf("Redact(clean) = %q", got)
	}
	if got := Redact(Redact("token=" + fakeToken)); !strings.Contains(got, "[redacted]") {
		t.Errorf("Redact not idempotent: %q", got)
	}
}

func TestNewLoggerRedacts(t *testing.T) {
	var buf bytes.Buffer
	base := log.New(&buf, "nexus: ", 0)
	logger := NewLogger(base)
	logger.Printf("token=%s peer=%s", fakeToken, fakePeerHex)
	logger.Printf("join code %s", fakeJoinCode)
	logger.Printf("Authorization: Bearer %s", fakeToken)
	out := buf.String()
	for _, secret := range []string{fakeToken, fakeJoinCode} {
		if strings.Contains(out, secret) {
			t.Errorf("logger output contains secret %q:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, fakePeerHex) {
		t.Errorf("logger output lost the peer id:\n%s", out)
	}
	if !strings.Contains(out, "[redacted]") || !strings.Contains(out, "[join-code]") {
		t.Errorf("logger output has no redaction markers:\n%s", out)
	}
}

func TestRecorderRedactsSecrets(t *testing.T) {
	var buf bytes.Buffer
	rec := NewRecorder(&buf, 0)
	now := time.Now()
	rec.Connection(ConnectionEvent{At: now, ID: NewID(), Kind: "quic-peer", Direction: "out",
		Peer: fakePeerHex, Status: "failed", Error: "dial: token=" + fakeToken})
	rec.RouteDecision(RouteDecision{At: now, Destination: "demo.internal",
		Action: "direct", Reason: "join " + fakeJoinCode})
	rec.TaskStart(TaskEvent{At: now, ID: NewID(), Kind: "terminal-session",
		Name: "curl -H 'Authorization: Bearer " + fakeToken + "'", Status: "started"})
	rec.DNS(DNSEvent{At: now, Name: "demo.internal", Source: "internal",
		Status: "failed", Error: "password=" + fakeSecret})
	rec.RuleChange(RuleChange{At: now, RuleID: "r1", Action: "add",
		Summary: "secret=" + fakeSecret})

	// In-memory ring: no secret plaintext anywhere.
	for _, env := range rec.Events() {
		raw, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{fakeSecret, fakeToken, fakeJoinCode} {
			if strings.Contains(string(raw), secret) {
				t.Errorf("ring %s event contains secret %q: %s", env.Type, secret, raw)
			}
		}
	}
	// JSONL sink: same guarantee, line by line.
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		for _, secret := range []string{fakeSecret, fakeToken, fakeJoinCode} {
			if strings.Contains(line, secret) {
				t.Errorf("sink line contains secret %q: %s", secret, line)
			}
		}
	}
	if got := len(rec.Events()); got != 5 {
		t.Fatalf("ring has %d events, want 5", got)
	}
	// Peer IDs and names survive: traceability is preserved.
	raw := buf.String()
	if !strings.Contains(raw, fakePeerHex) || !strings.Contains(raw, "demo.internal") {
		t.Errorf("sink lost routing metadata:\n%s", raw)
	}
}

func TestRecorderRingCap(t *testing.T) {
	rec := NewRecorder(nil, 3)
	now := time.Now()
	for i := 0; i < 5; i++ {
		rec.DNS(DNSEvent{At: now, Name: "n.internal", Source: "internal", Status: "ok"})
	}
	if got := len(rec.Events()); got != 3 {
		t.Fatalf("ring has %d events, want 3 (cap)", got)
	}
	if got := len(rec.EventsOf("dns")); got != 3 {
		t.Fatalf("EventsOf(dns) = %d, want 3", got)
	}
	if got := len(rec.EventsOf("connection")); got != 0 {
		t.Fatalf("EventsOf(connection) = %d, want 0", got)
	}
}

func TestRecorderOrNop(t *testing.T) {
	var o Observe
	// A nil Observe must be safe to call: call sites use OrNop.
	OrNop(o).Connection(ConnectionEvent{})
	OrNop(o).RouteDecision(RouteDecision{})
	OrNop(o).RuleChange(RuleChange{})
	OrNop(o).TaskStart(TaskEvent{})
	OrNop(o).TaskEnd(TaskEvent{})
	OrNop(o).ServiceHealth(ServiceHealthEvent{})
	OrNop(o).DNS(DNSEvent{})
}

func TestFileSinkRotation(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/connections.jsonl"
	sink, err := NewFileSink(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	line := bytes.Repeat([]byte("x"), 60)
	for i := 0; i < 4; i++ {
		if _, err := sink.Write(append(line, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	// 4 x 61 bytes with a 100-byte cap: at least one rotation must
	// have happened, and the current file must hold the tail.
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("rotated file missing: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 || len(raw) > 100+61 {
		t.Fatalf("current file is %d bytes, want a rotated tail", len(raw))
	}
}

func TestNewIDUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		id := NewID()
		if len(id) != 16 {
			t.Fatalf("NewID() = %q, want 16 hex chars", id)
		}
		if seen[id] {
			t.Fatalf("duplicate id %q", id)
		}
		seen[id] = true
	}
}
