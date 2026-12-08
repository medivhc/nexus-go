package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/medivhc/nexus-go/internal/identity"
)

// captureStdout runs f with os.Stdout redirected to a pipe and returns
// what f printed.
func captureStdout(t *testing.T, f func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	f()
	w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func writeDoctorHome(t *testing.T, withIdentity bool) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("NEXUS_HOME", home)
	if withIdentity {
		// Build the fixture through identity's own API so the files
		// are in the real M2 format (seed identity.key, root.json,
		// roster.json with the self entry). Hand-writing the old
		// M11 provisional format (64-byte identity.key, root.pub)
		// fails M2's loader.
		store, err := identity.Open(home)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.InitAsManager(); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

func TestDoctorHelp(t *testing.T) {
	out := captureStdout(t, func() {
		if err := runDoctor([]string{"--help"}); err != nil {
			t.Fatalf("runDoctor --help returned error: %v", err)
		}
	})
	if !strings.Contains(out, "nexus doctor") || !strings.Contains(out, "--json") {
		t.Fatalf("help output missing expected text:\n%s", out)
	}
}

func TestDoctorHumanOutputAndExitCode(t *testing.T) {
	// Uninitialised home: identity + root-key fail => runDoctor errors
	// (main maps that to exit 1).
	writeDoctorHome(t, false)
	var runErr error
	out := captureStdout(t, func() { runErr = runDoctor(nil) })
	if runErr == nil {
		t.Fatal("expected error for failing checks, got nil")
	}
	for _, want := range []string{"✗ identity", "✗ root-key", "→ run `nexus join"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "doctor: ") {
		t.Fatalf("output missing summary line:\n%s", out)
	}

	// Initialised home (InitAsManager: identity + root + self in roster,
	// daemon not running): warns only => nil error (exit 0).
	writeDoctorHome(t, true)
	out = captureStdout(t, func() { runErr = runDoctor(nil) })
	if runErr != nil {
		t.Fatalf("expected nil error for warn-only run, got %v\n%s", runErr, out)
	}
	if !strings.Contains(out, "✓ roster") || !strings.Contains(out, "✓ root-key") ||
		!strings.Contains(out, "! listener") || !strings.Contains(out, "0 failed") {
		t.Fatalf("warn-only output unexpected:\n%s", out)
	}
}

func TestDoctorJSONOutput(t *testing.T) {
	writeDoctorHome(t, true)
	var runErr error
	out := captureStdout(t, func() { runErr = runDoctor([]string{"--json"}) })
	if runErr != nil {
		t.Fatalf("runDoctor --json returned error: %v\n%s", runErr, out)
	}
	var report struct {
		Checks []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
			Detail string `json:"detail"`
			Hint   string `json:"hint"`
		} `json:"checks"`
		Summary string `json:"summary"`
		Passed  int    `json:"passed"`
		Warned  int    `json:"warned"`
		Failed  int    `json:"failed"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("JSON output unparseable: %v\n%s", err, out)
	}
	if len(report.Checks) == 0 || report.Summary == "" {
		t.Fatalf("empty report: %+v", report)
	}
	if report.Failed != 0 {
		t.Fatalf("failed = %d, want 0", report.Failed)
	}
	for _, c := range report.Checks {
		if c.Status == "fail" && c.Hint == "" {
			t.Fatalf("failing check %q has no hint", c.Name)
		}
		if c.Status != "pass" && c.Status != "warn" && c.Status != "fail" {
			t.Fatalf("check %q has unknown status %q", c.Name, c.Status)
		}
	}
}

func TestDoctorUnexpectedArg(t *testing.T) {
	writeDoctorHome(t, true)
	if err := runDoctor([]string{"bogus"}); err == nil {
		t.Fatal("expected error for unexpected argument")
	}
}
