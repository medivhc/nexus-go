//go:build !windows

package platform

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// NewServiceInstaller returns the ServiceInstaller for this
// platform (R146, I5 wave C3): systemd on Linux, launchd on macOS.
// Both install the same "nexus" service the Windows installer
// manages (same name, same `nexus service` command surface), so a
// daemon installed as a service starts at boot and restarts on
// crash on every platform. Other platforms still return
// ErrServiceNotSupported.
//
// Installing needs elevated rights (root for the system unit /
// LaunchDaemon); without them the writes and the manager calls
// fail and Install returns the underlying error.
func NewServiceInstaller() (ServiceInstaller, error) {
	switch runtime.GOOS {
	case "linux":
		return &systemdInstaller{}, nil
	case "darwin":
		return &launchdInstaller{}, nil
	default:
		return nil, ErrServiceNotSupported
	}
}

// IsServiceProcess reports whether this process was started by a
// service manager. Always false on non-Windows builds: systemd and
// launchd both run the daemon as an ordinary foreground process
// (`nexus daemon`), so there is no service main loop to enter.
func IsServiceProcess() bool {
	return false
}

// runManager runs a service-manager command (systemctl / launchctl)
// and returns its combined output on failure, so the operator sees
// the manager's own reason instead of a bare exit code.
func runManager(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Run(); err != nil {
		out := strings.TrimSpace(buf.String())
		if out != "" {
			return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, out)
		}
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

func runManagerOutput(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Run(); err != nil {
		out := strings.TrimSpace(buf.String())
		if out != "" {
			return out, fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, out)
		}
		return out, fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return strings.TrimSpace(buf.String()), nil
}

// --- systemd (Linux) ---

// systemdUnitDir is the directory holding the unit file. The
// NEXUS_SYSTEMD_UNIT_DIR override exists for tests (and for
// operators who manage units in a non-standard location); it is
// not a second supported install location.
func systemdUnitDir() string {
	if dir := os.Getenv("NEXUS_SYSTEMD_UNIT_DIR"); dir != "" {
		return dir
	}
	return "/etc/systemd/system"
}

func systemdUnitPath() string {
	return filepath.Join(systemdUnitDir(), ServiceName+".service")
}

// systemdUnitContent renders the unit file: the daemon runs in the
// foreground (`nexus daemon`, default flags) as root, restarts on
// failure (up to 3 rapid restarts, then systemd stops trying — a
// crashing binary must not spin forever), and carries NEXUS_HOME so
// it uses the installing user's state directory, roster and
// daemon.json instead of root's.
func systemdUnitContent(exe, home string) string {
	return `[Unit]
Description=` + ServiceDisplayName + `
Documentation=https://github.com/medivhc/nexus-go
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=` + exe + ` daemon
Environment=` + serviceEnvEntry(home) + `
Restart=on-failure
RestartSec=5s
StartLimitBurst=3
StartLimitIntervalSec=60s

[Install]
WantedBy=multi-user.target
`
}

type systemdInstaller struct{}

func (s *systemdInstaller) Install() error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("platform: locate nexus binary: %w", err)
	}
	home, err := serviceHomeDir()
	if err != nil {
		return err
	}
	if _, err := os.Stat(systemdUnitPath()); err == nil {
		return fmt.Errorf("platform: service %q is already installed (run `nexus service uninstall` first)", ServiceName)
	}
	if err := os.MkdirAll(systemdUnitDir(), 0o755); err != nil {
		return fmt.Errorf("platform: create unit directory: %w", err)
	}
	if err := os.WriteFile(systemdUnitPath(), []byte(systemdUnitContent(exe, home)), 0o644); err != nil {
		return fmt.Errorf("platform: write unit file %s: %w (installing a system service needs root)", systemdUnitPath(), err)
	}
	if err := runManager("systemctl", "daemon-reload"); err != nil {
		_ = os.Remove(systemdUnitPath())
		return fmt.Errorf("platform: systemctl daemon-reload: %w", err)
	}
	if err := runManager("systemctl", "enable", ServiceName); err != nil {
		_ = os.Remove(systemdUnitPath())
		_ = runManager("systemctl", "daemon-reload")
		return fmt.Errorf("platform: systemctl enable: %w", err)
	}
	return nil
}

func (s *systemdInstaller) Uninstall() error {
	if _, err := os.Stat(systemdUnitPath()); err != nil {
		return fmt.Errorf("platform: service %q is not installed", ServiceName)
	}
	// Stop first when running; a unit that is already stopped
	// reports success, so no state check is needed here.
	_ = runManager("systemctl", "stop", ServiceName)
	_ = runManager("systemctl", "disable", ServiceName)
	if err := os.Remove(systemdUnitPath()); err != nil {
		return fmt.Errorf("platform: remove unit file %s: %w", systemdUnitPath(), err)
	}
	if err := runManager("systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("platform: systemctl daemon-reload: %w", err)
	}
	return nil
}

func (s *systemdInstaller) Start() error {
	if _, err := os.Stat(systemdUnitPath()); err != nil {
		return fmt.Errorf("platform: service %q is not installed (run `nexus service install` first)", ServiceName)
	}
	return runManager("systemctl", "start", ServiceName)
}

func (s *systemdInstaller) Stop() error {
	if _, err := os.Stat(systemdUnitPath()); err != nil {
		return fmt.Errorf("platform: service %q is not installed", ServiceName)
	}
	return runManager("systemctl", "stop", ServiceName)
}

// Restart restarts the service: the upgrade flow (R67) uses it
// after swapping in a new binary.
func (s *systemdInstaller) Restart() error {
	if _, err := os.Stat(systemdUnitPath()); err != nil {
		return fmt.Errorf("platform: service %q is not installed", ServiceName)
	}
	return runManager("systemctl", "restart", ServiceName)
}

func (s *systemdInstaller) Status() (ServiceState, error) {
	if _, err := os.Stat(systemdUnitPath()); err != nil {
		return ServiceNotInstalled, nil
	}
	out, err := runManagerOutput("systemctl", "is-active", ServiceName)
	if err != nil {
		// is-active exits non-zero for every non-active state
		// and still prints the state on stdout.
		switch out {
		case "inactive", "failed":
			return ServiceStopped, nil
		case "activating", "deactivating":
			return ServiceUnknown, nil
		default:
			return ServiceUnknown, fmt.Errorf("platform: systemctl is-active: %w", err)
		}
	}
	switch out {
	case "active":
		return ServiceRunning, nil
	case "inactive", "failed":
		return ServiceStopped, nil
	default:
		return ServiceUnknown, nil
	}
}

// --- launchd (macOS) ---

// launchdPlistPath is the LaunchDaemon plist path. The
// NEXUS_LAUNCHD_PLIST_PATH override exists for tests.
func launchdPlistPath() string {
	if path := os.Getenv("NEXUS_LAUNCHD_PLIST_PATH"); path != "" {
		return path
	}
	return "/Library/LaunchDaemons/com.nexus.daemon.plist"
}

// launchdLabel is the launchd job label (reverse-DNS, as launchd
// requires).
const launchdLabel = "com.nexus.daemon"

// launchdPlistContent renders the LaunchDaemon plist: the daemon
// runs in the foreground at load (RunAtLoad), restarts when it
// exits abnormally but not on a clean exit (KeepAlive with
// SuccessfulExit false — a deliberate stop stays stopped), and
// carries NEXUS_HOME so it uses the installing user's state.
func launchdPlistContent(exe, home string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + launchdLabel + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + exe + `</string>
		<string>daemon</string>
	</array>
	<key>EnvironmentVariables</key>
	<dict>
		<key>NEXUS_HOME</key>
		<string>` + home + `</string>
	</dict>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
</dict>
</plist>
`
}

type launchdInstaller struct{}

func (l *launchdInstaller) Install() error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("platform: locate nexus binary: %w", err)
	}
	home, err := serviceHomeDir()
	if err != nil {
		return err
	}
	if _, err := os.Stat(launchdPlistPath()); err == nil {
		return fmt.Errorf("platform: service %q is already installed (run `nexus service uninstall` first)", ServiceName)
	}
	if err := os.MkdirAll(filepath.Dir(launchdPlistPath()), 0o755); err != nil {
		return fmt.Errorf("platform: create plist directory: %w", err)
	}
	if err := os.WriteFile(launchdPlistPath(), []byte(launchdPlistContent(exe, home)), 0o644); err != nil {
		return fmt.Errorf("platform: write plist %s: %w (installing a LaunchDaemon needs root)", launchdPlistPath(), err)
	}
	if err := runManager("launchctl", "load", launchdPlistPath()); err != nil {
		_ = os.Remove(launchdPlistPath())
		return fmt.Errorf("platform: launchctl load: %w", err)
	}
	return nil
}

func (l *launchdInstaller) Uninstall() error {
	if _, err := os.Stat(launchdPlistPath()); err != nil {
		return fmt.Errorf("platform: service %q is not installed", ServiceName)
	}
	_ = runManager("launchctl", "unload", launchdPlistPath())
	if err := os.Remove(launchdPlistPath()); err != nil {
		return fmt.Errorf("platform: remove plist %s: %w", launchdPlistPath(), err)
	}
	return nil
}

func (l *launchdInstaller) Start() error {
	if _, err := os.Stat(launchdPlistPath()); err != nil {
		return fmt.Errorf("platform: service %q is not installed (run `nexus service install` first)", ServiceName)
	}
	return runManager("launchctl", "start", launchdLabel)
}

func (l *launchdInstaller) Stop() error {
	if _, err := os.Stat(launchdPlistPath()); err != nil {
		return fmt.Errorf("platform: service %q is not installed", ServiceName)
	}
	return runManager("launchctl", "stop", launchdLabel)
}

// Restart restarts the service: the upgrade flow (R67) uses it
// after swapping in a new binary.
func (l *launchdInstaller) Restart() error {
	if _, err := os.Stat(launchdPlistPath()); err != nil {
		return fmt.Errorf("platform: service %q is not installed", ServiceName)
	}
	// kickstart -k kills the running job (if any) and starts it
	// again; it is the launchctl restart.
	return runManager("launchctl", "kickstart", "-k", "system/"+launchdLabel)
}

var launchdPIDRe = regexp.MustCompile(`"PID"\s*=\s*(\d+)`)

func (l *launchdInstaller) Status() (ServiceState, error) {
	if _, err := os.Stat(launchdPlistPath()); err != nil {
		return ServiceNotInstalled, nil
	}
	out, err := runManagerOutput("launchctl", "list", launchdLabel)
	if err != nil {
		// launchctl list exits non-zero when the job is not
		// loaded; a present plist with an unloaded job is
		// installed-but-stopped.
		if strings.Contains(out, "Could not find service") || strings.Contains(out, "No such process") {
			return ServiceStopped, nil
		}
		return ServiceUnknown, fmt.Errorf("platform: launchctl list: %w", err)
	}
	if m := launchdPIDRe.FindStringSubmatch(out); m != nil && m[1] != "0" {
		return ServiceRunning, nil
	}
	return ServiceStopped, nil
}
