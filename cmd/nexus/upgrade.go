package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/control"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/platform"
	"github.com/medivhc/nexus-go/internal/upgrade"
)

func init() { Register("upgrade", cmdUpgrade) }

const upgradeUsage = `usage: nexus upgrade status
       nexus upgrade check --version <v> --url <url> --sha256 <hex>
       nexus upgrade start --version <v> --url <url> --sha256 <hex> [--no-restart]
       nexus upgrade rollback
       nexus upgrade fleet --all|--device <name>[,<name>...] --version <v> --url <url> --sha256 <hex>

Verified upgrade with automatic rollback (R67) and fleet upgrade
from this device (R68).

  status    current version, target version, progress and result
  check     download the target and verify its SHA-256 and its
            reported version, without staging anything
  start     stage the target, then restart the daemon on it: a
            detached watcher swaps the binary in, restarts the
            daemon, and verifies the new version comes up healthy —
            on failure it restores the previous binary and restarts
            again, so the network keeps running on the old version.
            --no-restart stages only; restart the daemon by hand.
  rollback  restore the previous binary (.prev) and restart on it
  fleet     upgrade other roster devices from here: the local daemon
            calls each device's UpgradeService and reports one result
            per device. This device itself is upgraded with
            "nexus upgrade start", not by the fleet.

Verification is SHA-256 of the downloaded binary: the hash you pass
is the pin — a download whose hash does not match is refused before
anything is swapped. The staged binary must also report exactly the
target version when run ("nexus <v>"). There is no signature check
yet: no signing keys exist in the tree, so none is claimed.

The daemon keeps its roster and Vault state across the upgrade
(they live in the state directory, not in the binary); a rollback
restores the service, not the data.
`

// upgradeTimeout bounds one supervised upgrade (stage + restart +
// verify + a rollback when needed) from the CLI.
const upgradeTimeout = 4 * time.Minute

func cmdUpgrade(args []string) error {
	if hasHelp(args) || len(args) == 0 {
		fmt.Print(upgradeUsage)
		return nil
	}
	switch args[0] {
	case "status":
		return cmdUpgradeStatus()
	case "check":
		src, err := parseUpgradeSource(args[1:])
		if err != nil {
			return err
		}
		return cmdUpgradeCheck(src)
	case "start":
		src, noRestart, err := parseUpgradeStart(args[1:])
		if err != nil {
			return err
		}
		return cmdUpgradeStart(src, !noRestart)
	case "rollback":
		if len(args) != 1 {
			return fmt.Errorf("usage: nexus upgrade rollback")
		}
		return cmdUpgradeRollback()
	case "fleet":
		return cmdUpgradeFleet(args[1:])
	case "apply":
		// Hidden: the detached watcher (see spawnUpgradeWatcher).
		// Not a user command — `nexus upgrade --help` does not list
		// it, and it refuses to run without its flags.
		return cmdUpgradeApply(args[1:])
	default:
		return fmt.Errorf("unknown upgrade subcommand %q (see nexus upgrade --help)", args[0])
	}
}

func parseUpgradeSource(args []string) (upgrade.Source, error) {
	var src upgrade.Source
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--version" && i+1 < len(args):
			i++
			src.Version = args[i]
		case strings.HasPrefix(args[i], "--version="):
			src.Version = strings.TrimPrefix(args[i], "--version=")
		case args[i] == "--url" && i+1 < len(args):
			i++
			src.URL = args[i]
		case strings.HasPrefix(args[i], "--url="):
			src.URL = strings.TrimPrefix(args[i], "--url=")
		case args[i] == "--sha256" && i+1 < len(args):
			i++
			src.SHA256 = args[i]
		case strings.HasPrefix(args[i], "--sha256="):
			src.SHA256 = strings.TrimPrefix(args[i], "--sha256=")
		default:
			return src, fmt.Errorf("unknown flag %q (want --version/--url/--sha256)", args[i])
		}
	}
	if src.Version == "" || src.URL == "" || src.SHA256 == "" {
		return src, fmt.Errorf("need --version, --url and --sha256 (see nexus upgrade --help)")
	}
	return src, nil
}

func parseUpgradeStart(args []string) (upgrade.Source, bool, error) {
	var src upgrade.Source
	noRestart := false
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--no-restart":
			noRestart = true
		case args[i] == "--version" && i+1 < len(args):
			i++
			src.Version = args[i]
		case strings.HasPrefix(args[i], "--version="):
			src.Version = strings.TrimPrefix(args[i], "--version=")
		case args[i] == "--url" && i+1 < len(args):
			i++
			src.URL = args[i]
		case strings.HasPrefix(args[i], "--url="):
			src.URL = strings.TrimPrefix(args[i], "--url=")
		case args[i] == "--sha256" && i+1 < len(args):
			i++
			src.SHA256 = args[i]
		case strings.HasPrefix(args[i], "--sha256="):
			src.SHA256 = strings.TrimPrefix(args[i], "--sha256=")
		default:
			return src, false, fmt.Errorf("unknown flag %q (want --version/--url/--sha256/--no-restart)", args[i])
		}
	}
	if src.Version == "" || src.URL == "" || src.SHA256 == "" {
		return src, false, fmt.Errorf("need --version, --url and --sha256 (see nexus upgrade --help)")
	}
	return src, noRestart, nil
}

func localUpgradeManager() (*upgrade.Manager, string, error) {
	dir, err := identity.DefaultDir()
	if err != nil {
		return nil, "", err
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, "", fmt.Errorf("locate nexus binary: %w", err)
	}
	return &upgrade.Manager{Dir: dir, ExePath: exe, Version: version}, dir, nil
}

func cmdUpgradeStatus() error {
	mgr, dir, err := localUpgradeManager()
	if err != nil {
		return err
	}
	st, err := mgr.LoadStatus()
	if err != nil {
		return err
	}
	h, err := upgrade.ReadDaemonHealth(dir)
	if err != nil {
		return err
	}
	fmt.Printf("upgrade: %s\n", st.State)
	fmt.Printf("  current version: %s\n", st.CurrentVersion)
	if st.TargetVersion != "" {
		fmt.Printf("  target version:  %s\n", st.TargetVersion)
	}
	if st.State == upgrade.StateDownloading || st.State == upgrade.StateVerifying {
		fmt.Printf("  progress:        %d%%\n", st.Progress)
	}
	if st.Error != "" {
		fmt.Printf("  error:           %s\n", st.Error)
	}
	if st.RestartPending {
		fmt.Printf("  restart pending: yes (new binary staged, daemon still on %s)\n", st.CurrentVersion)
	}
	if h.Present {
		alive := "dead (stale daemon.json)"
		if h.Alive {
			alive = "alive"
		}
		fmt.Printf("  daemon:          pid %d, version %s, %s\n", h.PID, h.Version, alive)
	} else {
		fmt.Printf("  daemon:          not running\n")
	}
	return nil
}

func cmdUpgradeCheck(src upgrade.Source) error {
	mgr, _, err := localUpgradeManager()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := mgr.VerifySource(ctx, src); err != nil {
		return err
	}
	fmt.Printf("upgrade check: %s at %s verifies (sha256 + reported version)\n", src.Version, src.URL)
	return nil
}

func cmdUpgradeStart(src upgrade.Source, restart bool) error {
	mgr, dir, err := localUpgradeManager()
	if err != nil {
		return err
	}
	argv, _ := upgrade.ReadDaemonArgv(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if _, err := mgr.Stage(ctx, src, argv); err != nil {
		return err
	}
	fmt.Printf("upgrade: staged %s (sha256 verified)\n", src.Version)
	if !restart {
		fmt.Println("upgrade: staged only — restart the daemon to take it (state: awaiting-restart)")
		return nil
	}
	if err := spawnUpgradeWatcher(mgr.ExePath, dir, src.Version, false); err != nil {
		return err
	}
	if err := stopLocalDaemon(dir); err != nil {
		return fmt.Errorf("stop daemon for upgrade: %w", err)
	}
	return waitUpgradeTerminal(mgr, src.Version)
}

func cmdUpgradeRollback() error {
	mgr, dir, err := localUpgradeManager()
	if err != nil {
		return err
	}
	prev, err := mgr.PrevBinaryVersion()
	if err != nil {
		return err
	}
	if err := spawnUpgradeWatcher(mgr.ExePath, dir, prev, true); err != nil {
		return err
	}
	if err := stopLocalDaemon(dir); err != nil {
		return fmt.Errorf("stop daemon for rollback: %w", err)
	}
	return waitUpgradeTerminal(mgr, prev)
}

// waitUpgradeTerminal polls upgrade.json until the watcher reports
// a terminal state, and reports the outcome honestly: a rollback is
// a failure of the upgrade, not a success.
func waitUpgradeTerminal(mgr *upgrade.Manager, target string) error {
	ctx, cancel := context.WithTimeout(context.Background(), upgradeTimeout)
	defer cancel()
	for {
		st, err := mgr.LoadStatus()
		if err != nil {
			return err
		}
		switch st.State {
		case upgrade.StateSucceeded:
			fmt.Printf("upgrade: now on %s\n", target)
			return nil
		case upgrade.StateRolledBack:
			return fmt.Errorf("upgrade to %s failed (%s); rolled back to %s", target, st.Error, st.CurrentVersion)
		case upgrade.StateFailed:
			return fmt.Errorf("upgrade to %s failed: %s", target, st.Error)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("upgrade to %s did not finish within %s (state %s; check `nexus upgrade status`)", target, upgradeTimeout, st.State)
		case <-time.After(2 * time.Second):
		}
	}
}

func cmdUpgradeFleet(args []string) error {
	var src upgrade.Source
	var devices []string
	all := false
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--all":
			all = true
		case args[i] == "--device" && i+1 < len(args):
			i++
			devices = append(devices, strings.Split(args[i], ",")...)
		case strings.HasPrefix(args[i], "--device="):
			devices = append(devices, strings.Split(strings.TrimPrefix(args[i], "--device="), ",")...)
		case args[i] == "--version" && i+1 < len(args):
			i++
			src.Version = args[i]
		case strings.HasPrefix(args[i], "--version="):
			src.Version = strings.TrimPrefix(args[i], "--version=")
		case args[i] == "--url" && i+1 < len(args):
			i++
			src.URL = args[i]
		case strings.HasPrefix(args[i], "--url="):
			src.URL = strings.TrimPrefix(args[i], "--url=")
		case args[i] == "--sha256" && i+1 < len(args):
			i++
			src.SHA256 = args[i]
		case strings.HasPrefix(args[i], "--sha256="):
			src.SHA256 = strings.TrimPrefix(args[i], "--sha256=")
		default:
			return fmt.Errorf("unknown flag %q (want --all/--device/--version/--url/--sha256)", args[i])
		}
	}
	if src.Version == "" || src.URL == "" || src.SHA256 == "" {
		return fmt.Errorf("need --version, --url and --sha256 (see nexus upgrade --help)")
	}
	if !all && len(devices) == 0 {
		return fmt.Errorf("need --all or --device <name> (see nexus upgrade --help)")
	}
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	resp, err := c.Upgrade.UpgradeFleet(context.Background(), connect.NewRequest(&nexusv1.UpgradeFleetRequest{
		Source:  &nexusv1.UpgradeSource{Version: src.Version, Url: src.URL, Sha256: src.SHA256},
		Devices: devices,
		All:     all,
	}))
	if err != nil {
		return err
	}
	failed := 0
	for _, r := range resp.Msg.GetResults() {
		line := fmt.Sprintf("  %-20s %s", r.GetDevice(), upgradeStateString(r.GetState()))
		if r.GetVersion() != "" {
			line += " (now " + r.GetVersion() + ")"
		}
		if r.GetError() != "" {
			line += ": " + r.GetError()
		}
		fmt.Println(line)
		if r.GetState() == nexusv1.UpgradeState_UPGRADE_STATE_FAILED {
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("fleet upgrade: %d device(s) failed", failed)
	}
	return nil
}

func upgradeStateString(s nexusv1.UpgradeState) string {
	switch s {
	case nexusv1.UpgradeState_UPGRADE_STATE_SUCCEEDED:
		return "upgraded"
	case nexusv1.UpgradeState_UPGRADE_STATE_FAILED:
		return "failed"
	case nexusv1.UpgradeState_UPGRADE_STATE_ROLLED_BACK:
		return "rolled back"
	case nexusv1.UpgradeState_UPGRADE_STATE_ROLLING_BACK:
		return "rolling back"
	default:
		return strings.ToLower(strings.TrimPrefix(s.String(), "UPGRADE_STATE_"))
	}
}

// stopLocalDaemon stops the running daemon so the watcher can swap
// the binary: via the service manager when installed, else by
// SIGTERM to the pid in daemon.json. A daemon that is not running
// is not an error.
func stopLocalDaemon(dir string) error {
	if inst, err := platform.NewServiceInstaller(); err == nil {
		if st, serr := inst.Status(); serr == nil && st != platform.ServiceNotInstalled {
			if st == platform.ServiceRunning {
				return inst.Stop()
			}
			return nil
		}
	}
	h, err := upgrade.ReadDaemonHealth(dir)
	if err != nil {
		return err
	}
	if !h.Present || !h.Alive {
		return nil
	}
	if err := platform.TerminatePID(h.PID); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return upgrade.WaitPIDExit(ctx, h.PID, 500*time.Millisecond)
}

// spawnUpgradeWatcher starts the detached watcher that owns the
// swap, restart, verify and rollback. The watcher outlives this
// process (setsid on Unix) and logs to <dir>/upgrade-watch.log.
// On Windows the watcher cannot swap the binary it is itself
// running from, so apply re-execs from a copy first (see
// cmdUpgradeApply); the spawner does not need to care.
func spawnUpgradeWatcher(exePath, dir, target string, rollback bool) error {
	args := []string{"upgrade", "apply", "--home", dir, "--target", target, "--timeout", "90s"}
	if rollback {
		args = append(args, "--rollback")
	}
	cmd := exec.Command(exePath, args...)
	platform.DetachForDaemon(cmd)
	logFile, err := os.OpenFile(filepath.Join(dir, "upgrade-watch.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("open watcher log: %w", err)
	}
	defer logFile.Close()
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("spawn upgrade watcher: %w", err)
	}
	// The watcher owns the rest; this process exits without waiting.
	return nil
}

// cmdUpgradeApply is the detached watcher. It reads the staged
// upgrade (or the .prev binary for --rollback), waits for the old
// daemon pid to exit, swaps, restarts, and verifies — rolling back
// when the new binary does not come up healthy. It logs to
// upgrade-watch.log (its stdout/stderr) and records the terminal
// state in upgrade.json.
func cmdUpgradeApply(args []string) error {
	var home, target string
	var rollback bool
	timeout := 90 * time.Second
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--home" && i+1 < len(args):
			i++
			home = args[i]
		case strings.HasPrefix(args[i], "--home="):
			home = strings.TrimPrefix(args[i], "--home=")
		case args[i] == "--target" && i+1 < len(args):
			i++
			target = args[i]
		case strings.HasPrefix(args[i], "--target="):
			target = strings.TrimPrefix(args[i], "--target=")
		case args[i] == "--rollback":
			rollback = true
		case args[i] == "--timeout" && i+1 < len(args):
			i++
			d, err := time.ParseDuration(args[i])
			if err != nil {
				return fmt.Errorf("bad --timeout %q: %w", args[i], err)
			}
			timeout = d
		default:
			return fmt.Errorf("unknown apply flag %q", args[i])
		}
	}
	if home == "" || target == "" {
		return fmt.Errorf("upgrade apply needs --home and --target")
	}
	logger := log.New(os.Stderr, "upgrade-watch: ", log.LstdFlags)
	// On Windows the watcher runs from the very binary it must
	// replace, and Windows refuses to rename a running executable.
	// Re-exec from a copy in the state dir first; the copy is
	// removed when the watch finishes.
	if runtime.GOOS == "windows" && os.Getenv("NEXUS_UPGRADE_WATCHER_COPY") == "" {
		return reexecWatcherCopy(home, target, rollback, timeout, logger)
	}
	return runUpgradeWatcher(home, target, rollback, timeout, logger)
}

func reexecWatcherCopy(home, target string, rollback bool, timeout time.Duration, logger *log.Logger) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	copyPath := filepath.Join(home, "nexus-watch.exe")
	raw, err := os.ReadFile(exe)
	if err != nil {
		return fmt.Errorf("read own binary for watcher copy: %w", err)
	}
	if err := os.WriteFile(copyPath, raw, 0o755); err != nil {
		return fmt.Errorf("write watcher copy: %w", err)
	}
	defer os.Remove(copyPath)
	args := []string{"upgrade", "apply", "--home", home, "--target", target, "--timeout", timeout.String()}
	if rollback {
		args = append(args, "--rollback")
	}
	cmd := exec.Command(copyPath, args...)
	cmd.Env = append(os.Environ(), "NEXUS_UPGRADE_WATCHER_COPY=1")
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	logger.Printf("re-executing watcher from copy %s", copyPath)
	return cmd.Run()
}

func runUpgradeWatcher(home, target string, rollback bool, timeout time.Duration, logger *log.Logger) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate nexus binary: %w", err)
	}
	mgr := &upgrade.Manager{Dir: home, ExePath: exe}
	st, err := mgr.LoadStatus()
	if err != nil {
		return err
	}
	// The old daemon must be gone before the swap: wait for its pid
	// (from daemon.json, read before anything exits).
	h, err := upgrade.ReadDaemonHealth(home)
	if err != nil {
		return err
	}
	if h.Present && h.Alive {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := upgrade.WaitPIDExit(ctx, h.PID, 500*time.Millisecond)
		cancel()
		if err != nil {
			st.State = upgrade.StateFailed
			st.Error = err.Error()
			_ = mgr.SaveStatus(st)
			return err
		}
	}
	oldVersion := h.Version
	if oldVersion == "" {
		oldVersion = st.CurrentVersion
	}
	// Swap.
	st.State = upgrade.StateInstalling
	st.TargetVersion = target
	if err := mgr.SaveStatus(st); err != nil {
		return err
	}
	if rollback {
		if err := mgr.RollbackSwap(); err != nil {
			st.State = upgrade.StateFailed
			st.Error = err.Error()
			_ = mgr.SaveStatus(st)
			return err
		}
	} else {
		if err := mgr.Swap(); err != nil {
			st.State = upgrade.StateFailed
			st.Error = err.Error()
			_ = mgr.SaveStatus(st)
			return err
		}
	}
	logger.Printf("swapped in %s (rollback=%v)", target, rollback)
	// Restart and verify.
	if err := startDaemonForUpgrade(home, mgr); err != nil {
		return failWatcher(mgr, st, target, oldVersion, fmt.Errorf("restart after swap: %w", err), logger)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if _, err := upgrade.WaitHealthy(ctx, home, target, 2*time.Second); err != nil {
		if rollback {
			// A rollback run has no further fallback: the old
			// binary is already back in place and still does
			// not come up. Record the terminal failure.
			st.State = upgrade.StateFailed
			st.Error = err.Error()
			_ = mgr.SaveStatus(st)
			return err
		}
		return failWatcher(mgr, st, target, oldVersion, err, logger)
	}
	st.State = upgrade.StateSucceeded
	st.CurrentVersion = target
	st.RestartPending = false
	st.Error = ""
	_ = mgr.SaveStatus(st)
	logger.Printf("upgrade to %s verified healthy", target)
	return nil
}

// failWatcher rolls back to the previous binary after a failed
// upgrade attempt, then verifies the old version comes back. A
// rollback run (rollback=true) has no further fallback: its failure
// is terminal.
func failWatcher(mgr *upgrade.Manager, st upgrade.Status, target, oldVersion string, cause error, logger *log.Logger) error {
	logger.Printf("upgrade to %s failed (%v); rolling back", target, cause)
	st.State = "rolling-back"
	st.Error = cause.Error()
	_ = mgr.SaveStatus(st)
	if err := mgr.RollbackSwap(); err != nil {
		st.State = upgrade.StateFailed
		st.Error = fmt.Sprintf("upgrade to %s failed (%v) and rollback failed: %v", target, cause, err)
		_ = mgr.SaveStatus(st)
		return fmt.Errorf("%s", st.Error)
	}
	if err := startDaemonForUpgrade(mgr.Dir, mgr); err != nil {
		st.State = upgrade.StateFailed
		st.Error = fmt.Sprintf("upgrade to %s failed (%v) and rollback restart failed: %v", target, cause, err)
		_ = mgr.SaveStatus(st)
		return fmt.Errorf("%s", st.Error)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if _, err := upgrade.WaitHealthy(ctx, mgr.Dir, oldVersion, 2*time.Second); err != nil {
		st.State = upgrade.StateFailed
		st.Error = fmt.Sprintf("upgrade to %s failed (%v) and rolled-back daemon did not come up: %v", target, cause, err)
		_ = mgr.SaveStatus(st)
		return fmt.Errorf("%s", st.Error)
	}
	st.State = upgrade.StateRolledBack
	st.CurrentVersion = oldVersion
	st.RestartPending = false
	_ = mgr.SaveStatus(st)
	logger.Printf("rolled back to %s", oldVersion)
	return fmt.Errorf("upgrade to %s failed (%v); rolled back to %s", target, cause, oldVersion)
}

// startDaemonForUpgrade restarts the daemon after a swap: via the
// service manager when installed, else by re-executing the binary
// with the argv the daemon recorded at start.
func startDaemonForUpgrade(home string, mgr *upgrade.Manager) error {
	if inst, err := platform.NewServiceInstaller(); err == nil {
		if st, serr := inst.Status(); serr == nil && st != platform.ServiceNotInstalled {
			return inst.Start()
		}
	}
	argv := restartArgv(home, mgr)
	cmd := exec.Command(mgr.ExePath, argv[1:]...)
	platform.DetachForDaemon(cmd)
	// Capture the restarted daemon's output instead of discarding
	// it: a daemon that dies on start otherwise leaves no trace
	// for the watcher (or the operator) to diagnose. The log is
	// append-only across restarts; a failure to open it never
	// blocks the restart itself.
	restartLog, err := os.OpenFile(filepath.Join(home, "daemon-restart.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err == nil {
		defer restartLog.Close()
		cmd.Stdout = restartLog
		cmd.Stderr = restartLog
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("re-exec daemon: %w", err)
	}
	return nil
}

// restartArgv resolves the argv for the watcher's daemon re-exec.
// argv[0] is the binary path as the daemon saw it; the live binary
// after the swap is mgr.ExePath, which is what gets executed —
// argv[1:] carries the daemon's flags, so every fallback below
// must keep the "daemon" subcommand in argv[1:]. Precedence:
// daemon-argv.json (written at daemon start, survives shutdown),
// then the argv Stage recorded in upgrade.json, then `daemon`
// with default flags.
func restartArgv(home string, mgr *upgrade.Manager) []string {
	if argv, _ := upgrade.ReadDaemonArgv(home); len(argv) > 0 {
		return argv
	}
	if st, err := mgr.LoadStatus(); err == nil && len(st.Argv) > 0 {
		return st.Argv
	}
	return []string{mgr.ExePath, "daemon"}
}
