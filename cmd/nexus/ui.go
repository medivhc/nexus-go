// Command ui: the local web console entry point (DESIGN M11, SCOPE R158).
//
//	nexus ui [--no-browser]
//
// If the daemon is not running, ui starts it (detached, same binary,
// logs to <state-dir>/daemon.log) and waits until its control plane
// answers. It then reads the R158 loopback token the daemon wrote on
// start and opens the browser at the loopback console URL carrying
// that token, so the console logs in without the user copying
// anything:
//
//	http://127.0.0.1:<control-port>/?token=<hex>&api=http://127.0.0.1:<control-port>
//
// The ?api= parameter tells the served console to talk live to this
// same daemon instead of its mock demo; without it the console would
// default to mock. Scheme (decided on this track, for the M3 server
// the console entry point accepts the token as the ?token= query
// parameter, the same value as the control-token file and the
// X-Nexus-Loopback-Token header. A query parameter is used instead
// of a one-time redirect because the redirect would need a server
// endpoint M3 owns; the token rotates on every daemon restart, is
// only ever sent to 127.0.0.1, and never leaves this machine.
//
// The token is user-facing output, not a log: the full URL is printed
// to stdout so the user can click or copy it, but the token never
// appears in daemon.log, in any error message, or in any log line —
// there is no redaction step because the URL is never written
// anywhere except the user's terminal.
//
// Browser opening is best-effort: on a headless machine (no
// xdg-open/open, or the opener fails) ui still succeeds and prints
// the URL. --no-browser skips the opener entirely.
//
// The console page itself is M10's delivery (web/ + daemon serving):
// the daemon serves it at the console URL, and ui probes that URL
// before printing it. If the probe does not return 200 — a stale
// daemon from before M10, or a transient failure — ui says so plainly
// instead of pretending the page exists.
package main

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/medivhc/nexus-go/internal/control"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/platform"
)

func init() { Register("ui", runUI) }

const uiHelp = `nexus ui — local web console entry point (R158)

Usage:
  nexus ui [--no-browser] [--listen <addr>]

Starts the daemon if it is not running, then opens the browser at
the loopback console, logged in with the R158 loopback token — no
copying of tokens:

  http://127.0.0.1:<port>/?token=<hex>&api=http://127.0.0.1:<port>

The token is generated fresh by the daemon on every start and lives
in <state-dir>/control-token (0600). It is only ever sent to
127.0.0.1 and rotates on daemon restart.

Flags:
  --no-browser   print the console URL without opening a browser
                 (use on headless machines)
  --listen <addr> listen address for the daemon when nexus ui has
                 to start one. Without it the daemon is started
                 with no --listen flag, so it inherits the
                 configured address — the one init/join recorded
                 (listen.json, then the roster's own entry), or
                 :4433 when nothing is recorded — exactly as a
                 bare nexus daemon does. An explicit --listen
                 wins over the configured address.

On a machine without a browser the command still succeeds and prints
the URL. The console page itself is served by the daemon (M10): if
this daemon does not serve it yet, nexus ui says so instead of
pretending the page exists.

Exit code: 0 when the console URL is printed; 1 when the daemon
could not be started or no loopback token was found.
`

// uiPollInterval / uiPollTimeout bound waiting for a (just started)
// daemon's control plane to answer. Vars, not consts, so tests can
// shrink the timeout.
var uiPollInterval = 200 * time.Millisecond
var uiPollTimeout = 10 * time.Second

// uiStartDaemon starts the daemon detached and returns the new
// process's pid, so ensureDaemonRunning can tell a daemon it started
// from one somebody else started. Overridable in tests.
var uiStartDaemon = startDaemonDetached

// uiOpenBrowser opens the URL in the user's browser (best-effort).
// Overridable in tests.
var uiOpenBrowser = openBrowser

func runUI(args []string) error {
	noBrowser := false
	// listen is empty when the user gave no --listen: ui then
	// starts the daemon with no --listen flag either, so the
	// daemon inherits the configured address (C4b, listen.json /
	// roster / :4433) instead of ui forcing the :4433 default
	// past it. An explicit --listen is passed through verbatim
	// and wins, as before.
	listen := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--help" || a == "-h":
			fmt.Print(uiHelp)
			return nil
		case a == "--no-browser":
			noBrowser = true
		case a == "--listen":
			if i+1 >= len(args) {
				fmt.Fprint(os.Stderr, uiHelp)
				return fmt.Errorf("--listen needs a value")
			}
			i++
			listen = args[i]
		case strings.HasPrefix(a, "--listen="):
			listen = strings.TrimPrefix(a, "--listen=")
		default:
			fmt.Fprint(os.Stderr, uiHelp)
			return fmt.Errorf("unknown flag %q for nexus ui", a)
		}
	}

	// 1. Make sure the daemon is up (start it if it is not).
	started, addr, err := ensureDaemonRunning(listen)
	if err != nil {
		return err
	}

	// 2. Read the loopback token the daemon wrote on start. A
	// running daemon without a token file is an honest error, not
	// a silent fall-through: without the token the browser cannot
	// log in.
	dir, err := identity.DefaultDir()
	if err != nil {
		return err
	}
	token, err := control.ReadLoopbackToken(dir)
	if err != nil {
		return fmt.Errorf("daemon is running but the loopback token is missing or malformed: %v; restart the daemon with `nexus daemon` so it writes a fresh token, then re-run `nexus ui`", err)
	}

	// 3. Build the console URL and check what it serves (best
	// effort — the page is M10's; a 404 here is a note, not a
	// failure).
	consoleURL := consoleURL(addr, token)
	served := probeConsole(consoleURL)

	if started {
		fmt.Printf("daemon: started (control plane %s)\n", addr)
	} else {
		fmt.Printf("daemon: already running (control plane %s)\n", addr)
	}
	fmt.Printf("console: %s\n", consoleURL)
	if !served {
		fmt.Println("note: this daemon does not serve the console page yet — restart it with a newer nexus build")
	}

	// 4. Open the browser, best-effort. Failure is a note, not an
	// error: the printed URL is the usable entry point.
	if !noBrowser {
		if err := uiOpenBrowser(consoleURL); err != nil {
			fmt.Printf("browser: could not open a browser (%v); open the console URL above yourself\n", err)
		}
	}
	return nil
}

// consoleURL builds the browser URL for the loopback console: the
// control-plane address plus the loopback token as ?token= and the
// API base as ?api= (same origin), so the served console defaults to
// live mode instead of its mock demo. The token is the R158 value
// from the token file; the api value is just this same address.
func consoleURL(addr, token string) string {
	u := url.URL{Scheme: "http", Host: addr, Path: "/"}
	q := u.Query()
	q.Set(control.LoopbackTokenQueryParam, token)
	q.Set("api", "http://"+addr)
	u.RawQuery = q.Encode()
	return u.String()
}

// probeConsole reports whether the console URL serves a page (HTTP
// 200). Any error or non-200 is "not served yet" — never fatal, and
// the probe never logs the URL (it carries the token).
func probeConsole(consoleURL string) bool {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(consoleURL)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// ensureDaemonRunning returns (started, controlAddr, err): it
// reuses the running daemon when its control plane answers, and
// starts one (then waits for it) otherwise. listen is the address
// to start it on, or "" to start a bare daemon that inherits the
// configured address. started is true only when the daemon now
// running is the process this call spawned (pid match against
// daemon.json): when two `nexus ui` race, the loser spawns a
// process that fails to bind and then reuses the winner's daemon
// — that is "already running", not "started".
func ensureDaemonRunning(listen string) (bool, string, error) {
	if addr, err := control.ReadControlAddr(); err == nil {
		if probeControlAddr(addr) == nil {
			return false, addr, nil
		}
		// daemon.json exists but nothing answers: stale file from
		// a crashed daemon. Fall through and start a fresh one;
		// it rewrites daemon.json.
	}
	pid, err := uiStartDaemon(listen)
	if err != nil {
		return false, "", fmt.Errorf("could not start the daemon: %w (start it by hand with `nexus daemon` and re-run `nexus ui`)", err)
	}
	deadline := time.Now().Add(uiPollTimeout)
	for time.Now().Before(deadline) {
		if addr, err := control.ReadControlAddr(); err == nil {
			if probeControlAddr(addr) == nil {
				if runningPid, err := control.ReadDaemonPid(); err == nil && runningPid == pid {
					return true, addr, nil
				}
				// The control plane answers but the pid is
				// somebody else's (or unreadable): we did not
				// start this daemon, we are reusing it.
				return false, addr, nil
			}
		}
		time.Sleep(uiPollInterval)
	}
	dir, _ := identity.DefaultDir()
	return false, "", fmt.Errorf("the daemon did not become ready within %s (it may have exited at startup; check %s for why, or run `nexus daemon` in a terminal to see the error). If this device has never joined a network, run `nexus init <name>` or `nexus join <code>` first",
		uiPollTimeout, daemonLogPath(dir))
}

// probeControlAddr TCP-dials the control plane: a connect proves the
// daemon's loopback listener is alive.
func probeControlAddr(addr string) error {
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return err
	}
	return conn.Close()
}

// uiDaemonArgs returns the argv for the daemon ui starts: a bare
// "daemon" when ui got no --listen (""), so the daemon inherits
// the configured listen address via resolveDaemonListen exactly
// as a bare `nexus daemon` does, or "daemon --listen <addr>"
// when the user gave one explicitly (explicit flag wins).
func uiDaemonArgs(listen string) []string {
	if listen == "" {
		return []string{"daemon"}
	}
	return []string{"daemon", "--listen", listen}
}

// startDaemonDetached starts this binary's daemon subcommand as a
// detached background process (new session, so it survives nexus ui
// exiting), with stdin from /dev/null and stdout/stderr appended to
// <state-dir>/daemon.log. It returns the new process's pid once the
// process is spawned; readiness is the caller's poll, not this
// function.
func startDaemonDetached(listen string) (int, error) {
	exe, err := os.Executable()
	if err != nil {
		return 0, fmt.Errorf("locate nexus binary: %w", err)
	}
	dir, err := identity.DefaultDir()
	if err != nil {
		return 0, err
	}
	logFile, err := os.OpenFile(daemonLogPath(dir), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return 0, fmt.Errorf("open daemon log: %w", err)
	}
	defer logFile.Close()
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		return 0, fmt.Errorf("open /dev/null: %w", err)
	}
	defer devNull.Close()
	cmd := exec.Command(exe, uiDaemonArgs(listen)...)
	cmd.Stdin = devNull
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	platform.DetachForDaemon(cmd)
	// The child keeps its own copies of the log fds; the parent
	// closes its copies after Start returns.
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("start daemon process: %w", err)
	}
	return cmd.Process.Pid, nil
}

// daemonLogPath is the file a ui-started daemon logs to.
func daemonLogPath(dir string) string {
	return filepath.Join(dir, "daemon.log")
}

// openBrowser opens the URL in the platform browser, best-effort.
// It starts the opener and does not wait for it: the browser is a
// long-lived GUI process, not a child to reap.
func openBrowser(rawurl string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", rawurl)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", rawurl)
	default: // linux and the rest: xdg-open
		cmd = exec.Command("xdg-open", rawurl)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("no browser opener available (%v)", err)
	}
	// Detach: do not Wait — the opener exits on its own once the
	// browser is launched, and a zombie here would only be reaped
	// when this short-lived process exits anyway.
	return nil
}
