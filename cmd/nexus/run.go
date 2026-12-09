package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/control"
	"github.com/medivhc/nexus-go/internal/terminal"
)

func init() { Register("run", cmdRun) }

const runUsage = `usage: nexus run [--json] [--timeout <dur>] [--env K=V ...] <device> <command...>
   or: nexus run <device> <command...> [--json] [--timeout <dur>] [--env K=V ...]

Run one command on a device and print its structured result: stdout
to stdout, stderr to stderr, and the exit code as the command's
result (R09/R45). The command runs directly, with no shell: use
sh -c '...' when you need shell features. This is the SSH-shaped
call form (R24): nexus run <device> <cmd> behaves like
ssh <device> <cmd>, without passwords or keys (R04, R20) — the daemon
dialed the device, not you.

Output streams live as the command runs (ExecStream): stdout and
stderr arrive on their own lanes while the command is still
running, and the exit code arrives with the final message — no
session is opened, and no exit marker is involved. --live was the
old flag for this behaviour; it is retired (output streams by
default now) and passing it is an error.

  <device>        device name from nexus devices (empty means this device)
  <command...>    argv to run; anything after -- is literal, so
                  nexus run <device> -- ls -la works, while a dash-led
                  argument before -- would be read as a nexus flag
  --json          print one JSON object instead of the raw streams:
                  {"argv","exit_code","timeout","truncated","stdout","stderr"}
  --timeout <dur> bound the command (Go duration, e.g. 30s, 2m; a bare
                  number means seconds; default 30s)
  --env K=V       add an environment variable (repeatable)

The command runs through the local daemon's TerminalService (the
daemon must be running; see nexus daemon). A remote command whose
connection dies mid-run fails with "outcome unknown": the command may
or may not have run, and nexus will not guess. The remote exit code
is propagated as this command's exit code (a command that exits 3
makes nexus run exit 3). A command killed for exceeding its timeout
exits 124, like timeout(1): the exec result carries exit code -1
("never produced one") for a timeout kill, and -1 would otherwise
reach the shell as 255, colliding with a real exit 255.
`

type runOptions struct {
	device  string
	argv    []string
	jsonOut bool
	timeout time.Duration
	env     map[string]string
}

// parseRunArgs parses `nexus run` arguments. Flags (--json,
// --timeout, --env) are recognised until the first argv token; after
// the device, the first non-flag token starts the command, and
// everything from there — including dash-led tokens — is argv
// verbatim. `--` ends flag parsing early: everything after it is
// argv, so `nexus run <device> -- ls -la` works.
func parseRunArgs(args []string) (runOptions, error) {
	o := runOptions{env: map[string]string{}}
	seenDevice := false
	seenArgv := false
	i := 0
	for i < len(args) {
		a := args[i]
		if seenArgv {
			o.argv = append(o.argv, a)
			i++
			continue
		}
		switch {
		case a == "--":
			seenArgv = true
			i++
		case a == "--json":
			o.jsonOut = true
			i++
		case a == "--timeout" || strings.HasPrefix(a, "--timeout="):
			v, n, err := flagValue(args, i, "timeout")
			if err != nil {
				return o, err
			}
			i = n
			d, err := parseTimeout(v)
			if err != nil {
				return o, fmt.Errorf("--timeout %q: %w", v, err)
			}
			o.timeout = d
		case a == "--env" || strings.HasPrefix(a, "--env="):
			v, n, err := flagValue(args, i, "env")
			if err != nil {
				return o, err
			}
			i = n
			k, v2, ok := strings.Cut(v, "=")
			if !ok || k == "" {
				return o, fmt.Errorf("--env needs K=V, got %q", v)
			}
			o.env[k] = v2
		case strings.HasPrefix(a, "--"):
			return o, fmt.Errorf("unknown flag %q (flags: --json, --timeout, --env; --live is retired, output streams by default; use -- to pass dash-led args to the command)", a)
		case !seenDevice:
			o.device = a
			seenDevice = true
			i++
		default:
			// First argv token: everything from here is the command.
			seenArgv = true
			o.argv = append(o.argv, a)
			i++
		}
	}
	return o, nil
}

// flagValue returns the value of a --flag or --flag=value at index i
// and the index to continue from.
func flagValue(args []string, i int, name string) (string, int, error) {
	a := args[i]
	if v, ok := strings.CutPrefix(a, "--"+name+"="); ok {
		return v, i + 1, nil
	}
	if i+1 >= len(args) {
		return "", 0, fmt.Errorf("--%s needs a value", name)
	}
	return args[i+1], i + 2, nil
}

// parseTimeout accepts a Go duration ("30s", "2m") or a bare number
// of seconds ("90").
func parseTimeout(v string) (time.Duration, error) {
	if d, err := time.ParseDuration(v); err == nil {
		return d, nil
	}
	if n, err := strconv.Atoi(v); err == nil {
		return time.Duration(n) * time.Second, nil
	}
	return 0, fmt.Errorf("not a duration (try 30s, 2m, or 90)")
}

func cmdRun(args []string) error {
	if hasHelp(args) {
		fmt.Print(runUsage)
		return nil
	}
	o, err := parseRunArgs(args)
	if err != nil {
		return err
	}
	if o.device == "" {
		return fmt.Errorf("usage: nexus run <device> <command...>")
	}
	if len(o.argv) == 0 {
		return fmt.Errorf("nexus run needs a command: nexus run <device> <command...>")
	}
	if o.timeout <= 0 {
		o.timeout = terminal.DefaultExecTimeout
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	// Output streams live (ExecStream): each chunk is printed on
	// its own lane as it arrives, and the final message (done)
	// carries the exit code and the JSON document. The context
	// outlives the exec timeout by 30s so a slow dial does not eat
	// the command's own budget.
	ctx, cancel := context.WithTimeout(context.Background(), o.timeout+30*time.Second)
	defer cancel()
	stream, err := c.Terminal.ExecStream(ctx, connect.NewRequest(&nexusv1.ExecStreamRequest{
		Device:    o.device,
		Argv:      o.argv,
		Env:       o.env,
		TimeoutMs: o.timeout.Milliseconds(),
	}))
	if err != nil {
		return err
	}
	var stdout, stderr []byte
	var final *nexusv1.ExecStreamResponse
	for stream.Receive() {
		msg := stream.Msg()
		if len(msg.Stdout) > 0 {
			stdout = append(stdout, msg.Stdout...)
			if !o.jsonOut {
				if _, err := os.Stdout.Write(msg.Stdout); err != nil {
					return err
				}
			}
		}
		if len(msg.Stderr) > 0 {
			stderr = append(stderr, msg.Stderr...)
			if !o.jsonOut {
				if _, err := os.Stderr.Write(msg.Stderr); err != nil {
					return err
				}
			}
		}
		if msg.Done {
			final = msg
		}
	}
	if err := stream.Err(); err != nil {
		return err
	}
	if final == nil {
		// The server always ends with a done message; a stream
		// that ends without one ended for a reason the error above
		// should have carried — but if it did not, say so plainly
		// instead of guessing an exit code.
		return fmt.Errorf("run ended without a final result (outcome unknown)")
	}
	if o.jsonOut {
		// The final message's JSON carries timeout/truncated; the
		// lanes are added here so one --json object holds the whole
		// result (R19: a script should not have to reassemble it).
		var doc struct {
			Timeout   bool `json:"timeout"`
			Truncated bool `json:"truncated"`
		}
		_ = json.Unmarshal([]byte(final.Json), &doc)
		out := map[string]any{
			"argv":      o.argv,
			"exit_code": final.ExitCode,
			"timeout":   doc.Timeout,
			"truncated": doc.Truncated,
			"stdout":    string(stdout),
			"stderr":    string(stderr),
		}
		b, err := json.Marshal(out)
		if err != nil {
			return err
		}
		fmt.Println(string(b))
	}
	if final.ExitCode != 0 {
		return &exitCodeError{code: mapRunExitCode(final)}
	}
	return nil
}

// kill carries exit code -1 ("the process never produced one"); it
// maps to 124, like timeout(1), so a script can tell "killed for
// time" from "exited 255" (os.Exit(-1) would surface as 255). A -1
// without the timeout flag — a result that never should have
// happened — is clamped to 1 rather than leaking -1 to the shell.
func mapRunExitCode(resp *nexusv1.ExecStreamResponse) int {
	code := int(resp.ExitCode)
	if code >= 0 {
		return code
	}
	var doc struct {
		Timeout bool `json:"timeout"`
	}
	_ = json.Unmarshal([]byte(resp.Json), &doc)
	if doc.Timeout {
		return 124
	}
	return 1
}

// exitCodeError carries a remote command's exit code out to main, which
// exits with it instead of collapsing every failure to 1 (R09/R45:
// the exit code is the command's result). main.go maps it via the
// ExitCode method; the message stays the same plain-language form
// tests and users already see.
type exitCodeError struct{ code int }

func (e *exitCodeError) Error() string {
	return fmt.Sprintf("remote command exited with code %d", e.code)
}
func (e *exitCodeError) ExitCode() int { return e.code }
