package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestServiceCommandHelpAndUnsupported: --help prints the usage
// without touching the service manager, and an unknown subcommand
// is rejected. On Linux the service commands run end to end against
// a fake systemctl and a temp unit dir (R146 Unix side): install
// writes the unit, a second install is refused, status/restart work
// through the fake, and uninstall removes the unit — none of it
// touches the host's /etc/systemd/system. On Windows the installer
// talks to the real SCM, so the live paths are verified on SH-YF
// instead of here; on macOS the launchd paths are covered by the
// platform plist tests (a launchctl load would touch the real host).
func TestServiceCommandHelpAndUnsupported(t *testing.T) {
	out := captureStdout(t, func() {
		if err := cmdService([]string{"--help"}); err != nil {
			t.Fatalf("cmdService --help: %v", err)
		}
	})
	if !strings.Contains(out, "install") || !strings.Contains(out, "status") {
		t.Fatalf("service usage missing subcommands: %q", out)
	}
	if err := cmdService([]string{"bogus"}); err == nil || !strings.Contains(err.Error(), "unknown service subcommand") {
		t.Fatalf("cmdService bogus = %v, want unknown-subcommand error", err)
	}
	if runtime.GOOS != "linux" {
		t.Skip("service install/uninstall flow runs against a fake systemctl on Linux only")
	}
	unitDir := setupFakeSystemctlCmd(t)

	if err := cmdService([]string{"install"}); err != nil {
		t.Fatalf("cmdService install: %v", err)
	}
	if _, err := os.Stat(filepath.Join(unitDir, "nexus.service")); err != nil {
		t.Fatalf("unit file not written to the temp unit dir: %v", err)
	}
	if err := cmdService([]string{"install"}); err == nil || !strings.Contains(err.Error(), "already installed") {
		t.Fatalf("second cmdService install = %v, want already-installed refusal", err)
	}
	out = captureStdout(t, func() {
		if err := cmdService([]string{"status"}); err != nil {
			t.Fatalf("cmdService status: %v", err)
		}
	})
	if !strings.Contains(out, "nexus service:") {
		t.Fatalf("cmdService status output = %q, want a service state line", out)
	}
	if err := cmdService([]string{"restart"}); err != nil {
		t.Fatalf("cmdService restart: %v", err)
	}
	if err := cmdService([]string{"uninstall"}); err != nil {
		t.Fatalf("cmdService uninstall: %v", err)
	}
	if _, err := os.Stat(filepath.Join(unitDir, "nexus.service")); !os.IsNotExist(err) {
		t.Fatalf("unit file still present after uninstall (err=%v)", err)
	}
}

// setupFakeSystemctlCmd installs a stub systemctl on PATH and points
// the systemd installer at a temp unit dir, so the service commands
// run end to end without touching the host. Same stub as the
// platform package's service_unix_test.go (test helpers are not
// importable across packages, so the small script is duplicated).
func setupFakeSystemctlCmd(t *testing.T) (unitDir string) {
	t.Helper()
	const fakeSystemctl = `#!/bin/sh
echo "$@" >> "$FAKE_SYSTEMCTL_LOG"
case "$1" in
  is-active)
    state=$(cat "$FAKE_SYSTEMCTL_STATE" 2>/dev/null || echo inactive)
    echo "$state"
    if [ "$state" = "active" ]; then exit 0; else exit 3; fi
    ;;
  start) echo active > "$FAKE_SYSTEMCTL_STATE" ;;
  stop) echo inactive > "$FAKE_SYSTEMCTL_STATE" ;;
  restart) echo active > "$FAKE_SYSTEMCTL_STATE" ;;
esac
exit 0
`
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte(fakeSystemctl), 0o755); err != nil {
		t.Fatalf("write fake systemctl: %v", err)
	}
	logPath := filepath.Join(t.TempDir(), "systemctl.log")
	statePath := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(statePath, []byte("inactive"), 0o644); err != nil {
		t.Fatalf("write fake state: %v", err)
	}
	t.Setenv("FAKE_SYSTEMCTL_LOG", logPath)
	t.Setenv("FAKE_SYSTEMCTL_STATE", statePath)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	unitDir = t.TempDir()
	t.Setenv("NEXUS_SYSTEMD_UNIT_DIR", unitDir)
	return unitDir
}
