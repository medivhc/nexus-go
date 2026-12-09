package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/control"
)

// startFakeUIHome points a temp NEXUS_HOME at a live loopback HTTP
// server (the stand-in for a running daemon's control plane) and
// writes daemon.json + a fresh loopback token into it. status is the
// HTTP status the stand-in answers the console URL with: 404 is a
// pre-M10 daemon (no console served yet), 200 is a served console.
// It returns the home dir, the control address, and the token.
func startFakeUIHome(t *testing.T, status int) (home, addr, token string) {
	t.Helper()
	home = t.TempDir()
	t.Setenv("NEXUS_HOME", home)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	addr = strings.TrimPrefix(srv.URL, "http://")
	raw, err := json.Marshal(map[string]string{"control_addr": addr})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "daemon.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	token, err = control.GenerateLoopbackToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := control.WriteLoopbackToken(home, token); err != nil {
		t.Fatal(err)
	}
	return home, addr, token
}

// stubUI replaces the browser opener and daemon starter with test
// doubles, restoring the real ones on cleanup. The starter double
// returns the pid of the daemon it (pretends to have) started.
func stubUI(t *testing.T, open func(string) error, start func(string) (int, error)) {
	t.Helper()
	oldOpen, oldStart := uiOpenBrowser, uiStartDaemon
	if open != nil {
		uiOpenBrowser = open
	}
	if start != nil {
		uiStartDaemon = start
	}
	t.Cleanup(func() {
		uiOpenBrowser = oldOpen
		uiStartDaemon = oldStart
	})
}

func TestUIHelp(t *testing.T) {
	out := captureStdout(t, func() {
		if err := runUI([]string{"--help"}); err != nil {
			t.Fatalf("runUI --help returned error: %v", err)
		}
	})
	if !strings.Contains(out, "nexus ui") || !strings.Contains(out, "--no-browser") || !strings.Contains(out, "?token=") {
		t.Fatalf("help output missing expected text:\n%s", out)
	}
}

func TestConsoleURL(t *testing.T) {
	token := strings.Repeat("a1", 32)
	got := consoleURL("127.0.0.1:4321", token)
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "http" || u.Host != "127.0.0.1:4321" || u.Path != "/" {
		t.Fatalf("consoleURL = %q, want http://127.0.0.1:4321/ with token+api params", got)
	}
	if u.Query().Get("token") != token {
		t.Fatalf("consoleURL token = %q, want %q", u.Query().Get("token"), token)
	}
	// The served console defaults to live mode against this same daemon.
	if u.Query().Get("api") != "http://127.0.0.1:4321" {
		t.Fatalf("consoleURL api = %q, want http://127.0.0.1:4321", u.Query().Get("api"))
	}
}

func TestUINoBrowserWithRunningDaemon(t *testing.T) {
	_, addr, token := startFakeUIHome(t, http.StatusNotFound)
	stubUI(t, func(string) error {
		t.Fatal("browser opener must not run with --no-browser")
		return nil
	}, nil)
	var runErr error
	out := captureStdout(t, func() { runErr = runUI([]string{"--no-browser"}) })
	if runErr != nil {
		t.Fatalf("runUI --no-browser: %v\n%s", runErr, out)
	}
	for _, want := range []string{
		"daemon: already running (control plane " + addr + ")",
		"console: http://127.0.0.1:",
		"token=" + token,
		"does not serve the console page yet",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
}

func TestUIOpensBrowser(t *testing.T) {
	_, addr, token := startFakeUIHome(t, http.StatusOK)
	var opened string
	stubUI(t, func(u string) error { opened = u; return nil }, nil)
	var runErr error
	out := captureStdout(t, func() { runErr = runUI(nil) })
	if runErr != nil {
		t.Fatalf("runUI: %v\n%s", runErr, out)
	}
	want := consoleURL(addr, token)
	if opened != want {
		t.Fatalf("opener got %q, want %q", opened, want)
	}
	if !strings.Contains(out, "console: "+want) {
		t.Fatalf("output missing console URL:\n%s", out)
	}
	if strings.Contains(out, "does not serve the console page yet") {
		t.Fatalf("served console wrongly reported as unserved:\n%s", out)
	}
}

func TestUIBrowserFailureFallsBack(t *testing.T) {
	startFakeUIHome(t, http.StatusOK)
	stubUI(t, func(string) error { return errors.New("xdg-open: not found") }, nil)
	var runErr error
	out := captureStdout(t, func() { runErr = runUI(nil) })
	if runErr != nil {
		t.Fatalf("browser failure must not fail nexus ui: %v\n%s", runErr, out)
	}
	if !strings.Contains(out, "could not open a browser") || !strings.Contains(out, "console: http://127.0.0.1:") {
		t.Fatalf("output missing fallback note or console URL:\n%s", out)
	}
}

func TestUIDaemonArgs(t *testing.T) {
	if got := uiDaemonArgs(""); len(got) != 1 || got[0] != "daemon" {
		t.Fatalf("uiDaemonArgs(\"\") = %q, want [daemon] (bare daemon inherits the configured address)", got)
	}
	if got := uiDaemonArgs(":14433"); len(got) != 3 || got[0] != "daemon" || got[1] != "--listen" || got[2] != ":14433" {
		t.Fatalf("uiDaemonArgs(\":14433\") = %q, want [daemon --listen :14433]", got)
	}
}

// fakeDaemonStarter returns a uiStartDaemon double that records the
// listen value it was given and stands in a fake daemon: a live
// loopback listener + daemon.json + loopback token, exactly what a
// real start would produce. The pid in daemon.json is the pid the
// starter returns, so ui can tell this daemon is the one it
// started.
func fakeDaemonStarter(t *testing.T, home string, gotListen *string) func(string) (int, error) {
	t.Helper()
	return func(listen string) (int, error) {
		*gotListen = listen
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		// Keep the server alive for the rest of the test.
		t.Cleanup(srv.Close)
		addr := strings.TrimPrefix(srv.URL, "http://")
		raw, err := json.Marshal(map[string]any{"control_addr": addr, "pid": 424242})
		if err != nil {
			return 0, err
		}
		if err := os.WriteFile(filepath.Join(home, "daemon.json"), raw, 0o644); err != nil {
			return 0, err
		}
		token, err := control.GenerateLoopbackToken()
		if err != nil {
			return 0, err
		}
		if err := control.WriteLoopbackToken(home, token); err != nil {
			return 0, err
		}
		return 424242, nil
	}
}

// TestUIStartsDaemonWithoutListenFlag: with no --listen, ui must
// hand the starter an empty listen — the starter then launches a
// bare `nexus daemon`, which inherits the configured address
// (listen.json / roster / :4433, C4b) instead of ui forcing the
// :4433 default past it. (The end-to-end leg — a real ui-started
// daemon landing on the init-recorded port — is verified by hand
// with a built binary; see the C4c report.)
func TestUIStartsDaemonWithoutListenFlag(t *testing.T) {
	home := t.TempDir()
	t.Setenv("NEXUS_HOME", home)
	var gotListen string
	started := 0
	stubUI(t, func(string) error { return nil }, func(listen string) (int, error) {
		started++
		return fakeDaemonStarter(t, home, &gotListen)(listen)
	})
	var runErr error
	out := captureStdout(t, func() { runErr = runUI([]string{"--no-browser"}) })
	if runErr != nil {
		t.Fatalf("runUI with daemon start: %v\n%s", runErr, out)
	}
	if started != 1 {
		t.Fatalf("daemon starter called %d times, want 1", started)
	}
	if gotListen != "" {
		t.Fatalf("daemon starter got listen %q, want \"\" (no --listen flag, so the daemon inherits the configured address)", gotListen)
	}
	if !strings.Contains(out, "daemon: started (control plane ") {
		t.Fatalf("output missing 'daemon: started':\n%s", out)
	}
}

func TestUIStartsDaemonWhenDown(t *testing.T) {
	home := t.TempDir()
	t.Setenv("NEXUS_HOME", home)
	started := 0
	var addr, token, gotListen string
	stubUI(t, func(string) error { return nil }, func(listen string) (int, error) {
		gotListen = listen
		started++
		// The stand-in daemon: a live listener + daemon.json +
		// token, exactly what a real start would produce. The pid
		// in daemon.json is the pid the starter returns, so ui
		// can tell this daemon is the one it started.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		// Keep the server alive for the rest of the test.
		t.Cleanup(srv.Close)
		addr = strings.TrimPrefix(srv.URL, "http://")
		raw, err := json.Marshal(map[string]any{"control_addr": addr, "pid": 424242})
		if err != nil {
			return 0, err
		}
		if err := os.WriteFile(filepath.Join(home, "daemon.json"), raw, 0o644); err != nil {
			return 0, err
		}
		token, err = control.GenerateLoopbackToken()
		if err != nil {
			return 0, err
		}
		if err := control.WriteLoopbackToken(home, token); err != nil {
			return 0, err
		}
		return 424242, nil
	})
	var runErr error
	out := captureStdout(t, func() { runErr = runUI([]string{"--no-browser", "--listen", ":14433"}) })
	if runErr != nil {
		t.Fatalf("runUI with daemon start: %v\n%s", runErr, out)
	}
	if started != 1 {
		t.Fatalf("daemon starter called %d times, want 1", started)
	}
	if gotListen != ":14433" {
		t.Fatalf("daemon starter got listen %q, want :14433", gotListen)
	}
	if !strings.Contains(out, "daemon: started (control plane "+addr+")") {
		t.Fatalf("output missing 'daemon: started':\n%s", out)
	}
	if !strings.Contains(out, "token="+token) {
		t.Fatalf("output missing console URL with the token:\n%s", out)
	}
}

// TestUIReusesOthersDaemon: the starter spawns a process, but the
// daemon answering on the control plane is somebody else's (its
// daemon.json carries a different pid — the two-`nexus ui` race, where
// the loser fails to bind and reuses the winner's daemon). ui must
// report "already running", not "started".
func TestUIReusesOthersDaemon(t *testing.T) {
	home := t.TempDir()
	t.Setenv("NEXUS_HOME", home)
	stubUI(t, func(string) error { return nil }, func(listen string) (int, error) {
		// The stand-in daemon, already running before this ui call:
		// its daemon.json names a pid that is NOT the pid the
		// starter returns.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		t.Cleanup(srv.Close)
		addr := strings.TrimPrefix(srv.URL, "http://")
		raw, err := json.Marshal(map[string]any{"control_addr": addr, "pid": 999999})
		if err != nil {
			return 0, err
		}
		if err := os.WriteFile(filepath.Join(home, "daemon.json"), raw, 0o644); err != nil {
			return 0, err
		}
		token, err := control.GenerateLoopbackToken()
		if err != nil {
			return 0, err
		}
		if err := control.WriteLoopbackToken(home, token); err != nil {
			return 0, err
		}
		return 424242, nil
	})
	var runErr error
	out := captureStdout(t, func() { runErr = runUI([]string{"--no-browser"}) })
	if runErr != nil {
		t.Fatalf("runUI: %v\n%s", runErr, out)
	}
	if !strings.Contains(out, "daemon: already running") {
		t.Fatalf("output missing 'daemon: already running':\n%s", out)
	}
	if strings.Contains(out, "daemon: started") {
		t.Fatalf("output wrongly claims 'daemon: started' for somebody else's daemon:\n%s", out)
	}
}

func TestUIMissingToken(t *testing.T) {
	home := t.TempDir()
	t.Setenv("NEXUS_HOME", home)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	addr := strings.TrimPrefix(srv.URL, "http://")
	raw, err := json.Marshal(map[string]string{"control_addr": addr})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "daemon.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	// No control-token file: the daemon is up but predates the
	// token (or the file was deleted).
	stubUI(t, func(string) error {
		t.Fatal("browser opener must not run when the token is missing")
		return nil
	}, nil)
	if err := runUI([]string{"--no-browser"}); err == nil {
		t.Fatal("expected error for missing loopback token, got nil")
	} else if !strings.Contains(err.Error(), "loopback token") || !strings.Contains(err.Error(), "restart") {
		t.Fatalf("error = %v, want it to name the loopback token and restarting the daemon", err)
	}
}

func TestUIStartTimeout(t *testing.T) {
	t.Setenv("NEXUS_HOME", t.TempDir())
	oldTimeout, oldInterval := uiPollTimeout, uiPollInterval
	uiPollTimeout, uiPollInterval = 300*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { uiPollTimeout, uiPollInterval = oldTimeout, oldInterval })
	stubUI(t, nil, func(string) (int, error) { return 0, nil }) // starter "succeeds" but nothing ever listens
	err := runUI([]string{"--no-browser"})
	if err == nil {
		t.Fatal("expected error when the daemon never becomes ready, got nil")
	}
	for _, want := range []string{"did not become ready", "daemon.log", "never joined"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %v, want it to mention %q", err, want)
		}
	}
}

func TestUIUnknownFlag(t *testing.T) {
	if err := runUI([]string{"--bogus"}); err == nil {
		t.Fatal("expected error for unknown flag")
	} else if !strings.Contains(err.Error(), "--bogus") {
		t.Fatalf("error = %v, want it to name the flag", err)
	}
}
