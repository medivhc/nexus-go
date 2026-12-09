package main

// M12 observability wiring for the daemon (DESIGN M12, SCOPE R106):
// the daemon owns one observe.Recorder, fed by every module's call
// sites and persisted as JSON lines under
// ~/.nexus/observe/connections.jsonl (rotated at 8 MiB). The same
// file is what `nexus observe` reads back — no new RPC, no IPC.
//
// A sink failure (unwritable directory, disk full) never fails daemon
// start: the recorder falls back to memory-only and the daemon logs
// the failure once.

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/observe"
)

func init() { Register("observe", cmdObserve) }

const observeUsage = `usage: nexus observe [--json] [-n N]

Print the structured connection records (R106) the daemon wrote to
~/.nexus/observe/connections.jsonl: one JSON envelope per line —
connection, route-decision, rule-change, task-start/end,
service-health and dns events. The daemon records them as they
happen; this command only reads the file back.

  --json    print the raw JSON envelopes (one per line) instead of
            the compact human summary
  -n N      show the last N records (default 20)

The file holds routing metadata only — peer IDs, names, addresses,
ports, timings — never payloads, secrets or tokens (M12 redaction).
`

// newObserver builds the daemon's M12 recorder: a JSON-lines file
// sink under dir/observe, or a memory-only recorder when the sink
// cannot be opened. The returned close function flushes/closes the
// sink; it is safe to call even for a memory-only recorder.
func newObserver(dir string) (*observe.Recorder, func()) {
	obsDir := filepath.Join(dir, "observe")
	sinkPath := filepath.Join(obsDir, "connections.jsonl")
	if err := os.MkdirAll(obsDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "nexus: observe: cannot create %s (%v); recording to memory only\n", obsDir, err)
		return observe.NewRecorder(nil, 0), func() {}
	}
	sink, err := observe.NewFileSink(sinkPath, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "nexus: observe: cannot open %s (%v); recording to memory only\n", sinkPath, err)
		return observe.NewRecorder(nil, 0), func() {}
	}
	return observe.NewRecorder(sink, 0), func() { _ = sink.Close() }
}

// observeFilePath returns the daemon's connections.jsonl path.
func observeFilePath() (string, error) {
	dir, err := identity.DefaultDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "observe", "connections.jsonl"), nil
}

func cmdObserve(args []string) error {
	if hasHelp(args) {
		fmt.Print(observeUsage)
		return nil
	}
	fs := flag.NewFlagSet("observe", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	jsonOut := fs.Bool("json", false, "print raw JSON envelopes")
	n := fs.Int("n", 20, "show the last N records")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("usage: nexus observe [--json] [-n N]")
	}
	if *n < 0 {
		return fmt.Errorf("nexus observe: -n must be >= 0")
	}
	path, err := observeFilePath()
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Println("no connection records yet (the daemon has not written any)")
			return nil
		}
		return fmt.Errorf("nexus observe: cannot read %s: %w", path, err)
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("nexus observe: read %s: %w", path, err)
	}
	if *n < len(lines) {
		lines = lines[len(lines)-*n:]
	}
	for _, line := range lines {
		if *jsonOut {
			fmt.Println(line)
			continue
		}
		fmt.Println(summarizeEnvelope(line))
	}
	return nil
}

// summarizeEnvelope renders one JSON envelope as a compact human
// line: "<at> <type> <key=value ...>" for the fields that identify
// the record. Unparseable lines are printed verbatim rather than
// hidden.
func summarizeEnvelope(line string) string {
	var env struct {
		Type  string          `json:"type"`
		At    string          `json:"at"`
		Event json.RawMessage `json:"event"`
	}
	if err := json.Unmarshal([]byte(line), &env); err != nil {
		return line
	}
	var ev map[string]any
	_ = json.Unmarshal(env.Event, &ev)
	keys := []string{"kind", "direction", "peer", "service", "destination", "name", "action", "via", "exit", "status", "health", "rtt_ms", "latency_ms", "error"}
	var parts []string
	for _, k := range keys {
		if v, ok := ev[k]; ok {
			parts = append(parts, fmt.Sprintf("%s=%v", k, v))
		}
	}
	return strings.TrimSpace(env.At + " " + env.Type + " " + strings.Join(parts, " "))
}
