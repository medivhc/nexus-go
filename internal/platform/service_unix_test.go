//go:build !windows

package platform

import (
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeSystemctl is a stub systemctl for tests: it records its
// invocations and answers is-active from a state file. It stands in
// for the real manager so Install/Start/Stop/Status run end to end
// without touching the host's systemd.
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

func setupFakeSystemctl(t *testing.T) (unitDir, logPath string) {
	t.Helper()
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte(fakeSystemctl), 0o755); err != nil {
		t.Fatalf("write fake systemctl: %v", err)
	}
	logPath = filepath.Join(t.TempDir(), "systemctl.log")
	statePath := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(statePath, []byte("inactive"), 0o644); err != nil {
		t.Fatalf("write fake state: %v", err)
	}
	t.Setenv("FAKE_SYSTEMCTL_LOG", logPath)
	t.Setenv("FAKE_SYSTEMCTL_STATE", statePath)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	unitDir = t.TempDir()
	t.Setenv("NEXUS_SYSTEMD_UNIT_DIR", unitDir)
	return unitDir, logPath
}

func systemctlLog(t *testing.T, logPath string) string {
	t.Helper()
	raw, err := os.ReadFile(logPath)
	if err != nil {
		return ""
	}
	return string(raw)
}

func TestSystemdUnitContent(t *testing.T) {
	got := systemdUnitContent("/usr/local/bin/nexus", "/home/x/.nexus")
	for _, want := range []string{
		"Description=Nexus Daemon",
		"ExecStart=/usr/local/bin/nexus daemon",
		"NEXUS_HOME=/home/x/.nexus",
		"Restart=on-failure",
		"StartLimitBurst=3",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("systemd unit is missing %q:\n%s", want, got)
		}
	}
}

func TestLaunchdPlistContent(t *testing.T) {
	got := launchdPlistContent("/usr/local/bin/nexus", "/Users/x/.nexus")
	for _, want := range []string{
		"<string>com.nexus.daemon</string>",
		"<string>/usr/local/bin/nexus</string>",
		"<string>daemon</string>",
		"<key>NEXUS_HOME</key>",
		"<string>/Users/x/.nexus</string>",
		"<key>RunAtLoad</key>",
		"<key>KeepAlive</key>",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("launchd plist is missing %q:\n%s", want, got)
		}
	}
	// The plist must be well-formed XML (launchctl rejects a broken
	// plist at load time; catch it here instead of on a Mac).
	var v struct {
		XMLName xml.Name
	}
	if err := xml.Unmarshal([]byte(got), &v); err != nil {
		t.Fatalf("launchd plist is not well-formed XML: %v", err)
	}
	if v.XMLName.Local != "plist" {
		t.Fatalf("launchd plist root = %q, want plist", v.XMLName.Local)
	}
	// KeepAlive must restart on crash but NOT on a clean exit: a
	// deliberate `nexus service stop` stays stopped.
	if !strings.Contains(got, "<key>SuccessfulExit</key>\n\t\t<false/>") {
		t.Fatalf("launchd plist must set KeepAlive SuccessfulExit=false:\n%s", got)
	}
}

func TestSystemdInstallerRoundTrip(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("systemd installer test runs on Linux")
	}
	unitDir, logPath := setupFakeSystemctl(t)
	inst, err := NewServiceInstaller()
	if err != nil {
		t.Fatalf("NewServiceInstaller: %v", err)
	}
	if _, err := inst.Status(); err != nil {
		t.Fatalf("Status before install: %v", err)
	}
	if st, _ := inst.Status(); st != ServiceNotInstalled {
		t.Fatalf("Status before install = %v, want not-installed", st)
	}
	if err := inst.Start(); err == nil {
		t.Fatalf("Start before install must fail")
	}
	if err := inst.Install(); err != nil {
		t.Fatalf("Install: %v", err)
	}
	unit, err := os.ReadFile(filepath.Join(unitDir, "nexus.service"))
	if err != nil {
		t.Fatalf("unit file not written: %v", err)
	}
	if !strings.Contains(string(unit), "ExecStart=") || !strings.Contains(string(unit), "NEXUS_HOME=") {
		t.Fatalf("unit file content is wrong:\n%s", unit)
	}
	if err := inst.Install(); err == nil {
		t.Fatalf("second Install must fail (already installed)")
	}
	if st, _ := inst.Status(); st != ServiceStopped {
		t.Fatalf("Status after install = %v, want stopped", st)
	}
	if err := inst.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if st, _ := inst.Status(); st != ServiceRunning {
		t.Fatalf("Status after start = %v, want running", st)
	}
	if err := inst.Restart(); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	if st, _ := inst.Status(); st != ServiceRunning {
		t.Fatalf("Status after restart = %v, want running", st)
	}
	if err := inst.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if st, _ := inst.Status(); st != ServiceStopped {
		t.Fatalf("Status after stop = %v, want stopped", st)
	}
	log := systemctlLog(t, logPath)
	for _, want := range []string{"daemon-reload", "enable nexus", "start nexus", "restart nexus", "stop nexus"} {
		if !strings.Contains(log, want) {
			t.Fatalf("systemctl log is missing %q:\n%s", want, log)
		}
	}
	if err := inst.Uninstall(); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	log = systemctlLog(t, logPath)
	for _, want := range []string{"disable nexus", "daemon-reload"} {
		if !strings.Contains(log, want) {
			t.Fatalf("systemctl log is missing %q:\n%s", want, log)
		}
	}
	if _, err := os.Stat(filepath.Join(unitDir, "nexus.service")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unit file still present after uninstall")
	}
	if st, _ := inst.Status(); st != ServiceNotInstalled {
		t.Fatalf("Status after uninstall = %v, want not-installed", st)
	}
	if err := inst.Uninstall(); err == nil {
		t.Fatalf("second Uninstall must fail (not installed)")
	}
}

func TestNewServiceInstallerUnix(t *testing.T) {
	inst, err := NewServiceInstaller()
	switch runtime.GOOS {
	case "linux", "darwin":
		if err != nil {
			t.Fatalf("NewServiceInstaller on %s: %v", runtime.GOOS, err)
		}
		if inst == nil {
			t.Fatalf("NewServiceInstaller on %s returned nil", runtime.GOOS)
		}
	default:
		if !errors.Is(err, ErrServiceNotSupported) {
			t.Fatalf("NewServiceInstaller on %s = %v, want ErrServiceNotSupported", runtime.GOOS, err)
		}
	}
}
