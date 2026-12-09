package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/gen/nexus/v1/nexusv1connect"
	"github.com/medivhc/nexus-go/internal/control"
	"github.com/medivhc/nexus-go/internal/terminal"
)

func init() { Register("run", cmdRun) }

const runUsage = `usage: nexus run [--json] [--timeout <dur>] [--env K=V ...] [--live] <device> <command...>
   or: nexus run <device> <command...> [--json] [--timeout <dur>] [--env K=V ...] [--live]

Run one command on a device and print its structured result: stdout
to stdout, stderr to stderr, and the exit code as the command's
result (R09/R45). The command runs directly, with no shell: use
sh -c '...' when you need shell features. This is the SSH-shaped
call form (R24): nexus run <device> <cmd> behaves like
ssh <device> <cmd>, without passwords or keys (R04, R20) — the daemon
dialed the device, not you.

  <device>        device name from nexus devices (empty means this device)
  <command...>    argv to run; anything after -- is literal, so
                  nexus run <device> -- ls -la works, while a dash-led
                  argument before -- would be read as a nexus flag
  --json          print one JSON object instead of the raw streams:
                  {"argv","exit_code","timeout","truncated","stdout","stderr"}
  --timeout <dur> bound the command (Go duration, e.g. 30s, 2m; a bare
                  number means seconds; default 30s)
  --env K=V       add an environment variable (repeatable)
  --live          stream output as it arrives instead of waiting for
                  the command to finish. The command runs in a
                  session (see nexus terminal) and its output is
                  printed live, stdout and stderr on their own lanes.
                  --live does not forward stdin: a command that reads
                  stdin will wait until --timeout. On timeout the
                  session keeps running — re-attach with
                  nexus attach <id> (there is no close-session yet;
                  see the M9 proto proposal). Without --live the
                  command's output arrives in one block when it ends.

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
	live    bool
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
		case a == "--live":
			o.live = true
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
			return o, fmt.Errorf("unknown flag %q (flags: --json, --timeout, --env, --live; use -- to pass dash-led args to the command)", a)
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
	if o.live {
		return cmdRunLive(c.Terminal, o)
	}
	client := c.Terminal
	// The context outlives the exec timeout by 30s so a slow dial
	// does not eat the command's own budget.
	ctx, cancel := context.WithTimeout(context.Background(), o.timeout+30*time.Second)
	defer cancel()
	resp, err := client.Exec(ctx, connect.NewRequest(&nexusv1.ExecRequest{
		Device:    o.device,
		Argv:      o.argv,
		Env:       o.env,
		TimeoutMs: o.timeout.Milliseconds(),
	}))
	if err != nil {
		return err
	}
	if o.jsonOut {
		// The service's JSON carries timeout/truncated; the lanes
		// are added here so one --json object holds the whole
		// result (R19: a script should not have to reassemble it).
		var doc struct {
			Timeout   bool `json:"timeout"`
			Truncated bool `json:"truncated"`
		}
		_ = json.Unmarshal([]byte(resp.Msg.Json), &doc)
		out := map[string]any{
			"argv":      o.argv,
			"exit_code": resp.Msg.ExitCode,
			"timeout":   doc.Timeout,
			"truncated": doc.Truncated,
			"stdout":    string(resp.Msg.Stdout),
			"stderr":    string(resp.Msg.Stderr),
		}
		b, err := json.Marshal(out)
		if err != nil {
			return err
		}
		fmt.Println(string(b))
	} else {
		if _, err := os.Stdout.Write(resp.Msg.Stdout); err != nil {
			return err
		}
		if _, err := os.Stderr.Write(resp.Msg.Stderr); err != nil {
			return err
		}
	}
	if resp.Msg.ExitCode != 0 {
		return &exitCodeError{code: mapRunExitCode(resp.Msg)}
	}
	return nil
}

// shellQuote quotes one argv element for a POSIX shell: wrap in
// single quotes, escaping embedded single quotes as '\”. The result
// is passed to the remote shell verbatim — no interpolation, no glob.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

var liveExitMarker = regexp.MustCompile(`\[nexus: exit:(\d+)\]`)

// cmdRunLive runs the command in a session and streams its output
// live (the --live path). The session command is the shell-quoted
// argv plus an exit marker on stderr; the marker line is recognised
// and suppressed, and its code becomes this command's exit code.
//
// The marker is the honest compromise for a missing piece: the
// session has no exit code in its record (see the M9 proto proposal
// for a CloseSession/streaming-Exec method). A command that calls
// `exit` itself skips the marker — the run then ends with "exit
// code unknown" instead of a guessed code.
func cmdRunLive(client nexusv1connect.TerminalServiceClient, o runOptions) error {
	quoted := make([]string, 0, len(o.argv))
	for _, a := range o.argv {
		quoted = append(quoted, shellQuote(a))
	}
	command := strings.Join(quoted, " ") + `; printf '\n[nexus: exit:%d]\n' "$?" >&2`
	resp, err := client.OpenSession(context.Background(), connect.NewRequest(&nexusv1.OpenSessionRequest{
		Device:  o.device,
		Command: command,
	}))
	if err != nil {
		return err
	}
	code, err := liveRunLoop(client, resp.Msg.SessionId, o.timeout)
	if err != nil {
		if err == errLiveTimeout {
			fmt.Fprintf(os.Stderr, "live run timed out after %v; session %s keeps running (re-attach with `nexus attach %s`)\n", o.timeout, resp.Msg.SessionId, resp.Msg.SessionId)
			return &exitCodeError{code: 124}
		}
		return err
	}
	if code != 0 {
		return &exitCodeError{code: code}
	}
	return nil
}

var errLiveTimeout = fmt.Errorf("live run timed out")

// liveRunLoop attaches to a session and prints its output live:
// stdout chunks to stdout, stderr chunks to stderr, line by line,
// with the [nexus: exit:N] marker line recognised and suppressed.
// It returns the marker's exit code, or an error when the stream
// ends without one.
func liveRunLoop(client nexusv1connect.TerminalServiceClient, id string, timeout time.Duration) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	stream := client.Attach(ctx)
	if err := stream.Send(&nexusv1.AttachRequest{SessionId: id, Cols: 80, Rows: 24}); err != nil {
		return 0, err
	}
	// Half-close the request stream: --live sends no stdin.
	_ = stream.CloseRequest()
	var errBuf []byte // stderr bytes not yet printed (line-buffered)
	code := -1
	flushErrLine := func(final bool) {
		// Print complete stderr lines, suppressing the marker line.
		for {
			i := strings.IndexByte(string(errBuf), '\n')
			if i < 0 {
				if final && len(errBuf) > 0 {
					line := string(errBuf)
					errBuf = nil
					if m := liveExitMarker.FindStringSubmatch(line); m != nil {
						fmt.Sscanf(m[1], "%d", &code)
					} else {
						fmt.Fprint(os.Stderr, line)
					}
				}
				return
			}
			line := string(errBuf[:i+1])
			errBuf = errBuf[i+1:]
			if m := liveExitMarker.FindStringSubmatch(line); m != nil {
				fmt.Sscanf(m[1], "%d", &code)
				continue
			}
			fmt.Fprint(os.Stderr, line)
		}
	}
	for {
		msg, err := stream.Receive()
		if err != nil {
			if ctx.Err() == context.DeadlineExceeded {
				return 0, errLiveTimeout
			}
			// Stream ended (session exited, or daemon gone): flush
			// the last stderr line, then judge by the marker.
			flushErrLine(true)
			if code >= 0 {
				return code, nil
			}
			if !errors.Is(err, io.EOF) {
				return 0, err
			}
			return 0, fmt.Errorf("live run ended without an exit marker (the command may have called exit itself; re-attach with `nexus attach %s` to see the scrollback)", id)
		}
		switch msg.Stream {
		case "stderr":
			errBuf = append(errBuf, msg.Data...)
			flushErrLine(false)
		default:
			if _, err := os.Stdout.Write(msg.Data); err != nil {
				return 0, err
			}
		}
	}
}

// kill carries exit code -1 ("the process never produced one"); it
// maps to 124, like timeout(1), so a script can tell "killed for
// time" from "exited 255" (os.Exit(-1) would surface as 255). A -1
// without the timeout flag — a result that never should have
// happened — is clamped to 1 rather than leaking -1 to the shell.
func mapRunExitCode(resp *nexusv1.ExecResponse) int {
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
