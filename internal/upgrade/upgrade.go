// Package upgrade implements verified upgrades with automatic
// rollback (R67) and the machinery fleet upgrades (R68) build on.
//
// The flow, in the uniform shape the CLI, the daemon and the
// detached watcher all use:
//
//  1. Stage: download the new binary, verify its SHA-256 (the hash
//     the operator pinned when they issued the upgrade — a
//     corrupted or substituted download is refused before anything
//     is swapped), then run the staged binary's `version` subcommand
//     and require it to print exactly the target version. A staged
//     binary that cannot even report its version never becomes the
//     live one.
//  2. Swap: the live binary is renamed to <exe>.prev (the previous
//     version, kept for rollback) and the staged binary takes its
//     place. The swap only ever runs while the daemon is stopped:
//     on Linux a rename of a running binary works, on Windows it
//     does not, and the watcher model below makes the distinction
//     moot.
//  3. Restart + verify: the daemon is restarted (service manager
//     when installed, re-exec with the recorded argv otherwise) and
//     the new daemon.json must show the target version with a live
//     pid within the timeout. The pid check matters: a daemon that
//     crashes after writing daemon.json leaves a stale file behind,
//     and a version match alone would call that healthy.
//  4. Rollback: when the new binary does not come up healthy, the
//     .prev binary is swapped back in, the daemon is restarted
//     again, and the state is recorded as rolled_back — the network
//     keeps running on the old version instead of a dead daemon.
//
// The detached watcher (`nexus upgrade apply`) owns steps 2–4: the
// daemon (or the CLI) stages, spawns the watcher, and stops the
// daemon; the watcher waits for the old pid to exit, swaps,
// restarts, verifies, and rolls back on failure. The upgrade state
// lives in upgrade.json next to the state dir (0600: it records the
// daemon's argv for the re-exec path), so `nexus upgrade status`
// reports the truth after a restart, not a fresh "idle".
//
// Verification is SHA-256, not a signature: there is no signature
// infrastructure in the tree yet, and this package does not pretend
// otherwise. A signature check is a follow-up once keys exist.
package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/medivhc/nexus-go/internal/platform"
)

// State is the upgrade state machine (proto UpgradeState mirrors
// these values).
type State string

const (
	StateIdle            State = "idle"
	StateDownloading     State = "downloading"
	StateVerifying       State = "verifying"
	StateInstalling      State = "installing"
	StateAwaitingRestart State = "awaiting-restart"
	StateSucceeded       State = "succeeded"
	StateFailed          State = "failed"
	StateRolledBack      State = "rolled-back"
)

// Source names the new binary: an https (or file://, for tests)
// URL plus the lowercase hex SHA-256 of the exact bytes there.
type Source struct {
	Version string
	URL     string
	SHA256  string
}

// Status is the persisted upgrade state (upgrade.json).
type Status struct {
	State          State  `json:"state"`
	CurrentVersion string `json:"current_version"`
	TargetVersion  string `json:"target_version,omitempty"`
	Progress       int    `json:"progress_percent,omitempty"`
	Error          string `json:"error,omitempty"`
	RestartPending bool   `json:"restart_pending,omitempty"`
	UpdatedUnix    int64  `json:"updated_unix"`
	// Argv is the daemon's exact start argv, recorded so the
	// watcher can re-exec a foreground daemon after the swap.
	// 0600 file, same trust domain as the loopback token.
	Argv []string `json:"argv,omitempty"`
	// StagedPath is the staged binary waiting for the watcher.
	StagedPath string `json:"staged_path,omitempty"`
}

// Manager owns one node's upgrade state. Dir is the state
// directory (upgrade.json lives there); ExePath is the live binary
// to replace (os.Executable()); Version is the version this binary
// reports.
type Manager struct {
	Dir     string
	ExePath string
	Version string
	// HTTPClient, when non-nil, performs the download (tests inject
	// a fake transport; nil means http.DefaultClient).
	HTTPClient *http.Client
	// Logger, when non-nil, receives one line per stage.
	Logger interface {
		Printf(format string, args ...any)
	}
	// MaxDownloadBytes bounds the download (default 200 MiB).
	MaxDownloadBytes int64
}

func (m *Manager) logf(format string, args ...any) {
	if m.Logger != nil {
		m.Logger.Printf(format, args...)
	}
}

func (m *Manager) statePath() string { return filepath.Join(m.Dir, "upgrade.json") }

// StagedPath is where a staged binary waits for the watcher.
func (m *Manager) StagedPath() string { return filepath.Join(m.Dir, "nexus.new") }

// PrevPath is the previous binary, kept for rollback.
func (m *Manager) PrevPath() string { return m.ExePath + ".prev" }

func (m *Manager) maxBytes() int64 {
	if m.MaxDownloadBytes > 0 {
		return m.MaxDownloadBytes
	}
	return 200 << 20
}

func (m *Manager) httpClient() *http.Client {
	if m.HTTPClient != nil {
		return m.HTTPClient
	}
	return http.DefaultClient
}

// LoadStatus reads upgrade.json; a missing file is the idle state.
func (m *Manager) LoadStatus() (Status, error) {
	raw, err := os.ReadFile(m.statePath())
	if err != nil {
		if os.IsNotExist(err) {
			return Status{State: StateIdle, CurrentVersion: m.Version}, nil
		}
		return Status{}, fmt.Errorf("upgrade: read state: %w", err)
	}
	var st Status
	if err := json.Unmarshal(raw, &st); err != nil {
		return Status{}, fmt.Errorf("upgrade: state file is corrupt: %w", err)
	}
	if st.State == "" {
		st.State = StateIdle
	}
	if st.CurrentVersion == "" {
		st.CurrentVersion = m.Version
	}
	return st, nil
}

// saveStatus persists st atomically (tmp file + rename, the
// same shape as shares.json/listen.json): a truncating WriteFile
// lets a concurrent LoadStatus read a torn file mid-write and
// report "state file is corrupt" (M2). Readers only ever see the
// old complete file or the new complete file.
func (m *Manager) saveStatus(st Status) error {
	st.UpdatedUnix = time.Now().Unix()
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(m.Dir, 0o700); err != nil {
		return fmt.Errorf("upgrade: create state dir: %w", err)
	}
	tmp := m.statePath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("upgrade: write state: %w", err)
	}
	if err := os.Rename(tmp, m.statePath()); err != nil {
		return fmt.Errorf("upgrade: commit state: %w", err)
	}
	return nil
}

// SaveStatus persists st (exported for the watcher, which owns the
// terminal states).
func (m *Manager) SaveStatus(st Status) error { return m.saveStatus(st) }

// VerifySource downloads src to a temp file, checks its SHA-256 and
// runs its `version` subcommand, and reports whether the bytes are
// a usable upgrade target. It stages nothing.
func (m *Manager) VerifySource(ctx context.Context, src Source) error {
	if err := validateSource(src); err != nil {
		return err
	}
	tmp, err := m.download(ctx, src, nil)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := verifyStagedVersion(tmp, src.Version); err != nil {
		return err
	}
	return nil
}

func validateSource(src Source) error {
	if src.Version == "" {
		return errors.New("upgrade: target version is empty")
	}
	if src.URL == "" {
		return errors.New("upgrade: download URL is empty")
	}
	u, err := url.Parse(src.URL)
	if err != nil {
		return fmt.Errorf("upgrade: bad download URL %q: %w", src.URL, err)
	}
	switch u.Scheme {
	case "https", "http", "file":
	default:
		return fmt.Errorf("upgrade: unsupported download URL scheme %q (want https or file)", u.Scheme)
	}
	if len(src.SHA256) != 64 {
		return fmt.Errorf("upgrade: sha256 must be 64 hex characters, got %d", len(src.SHA256))
	}
	if _, err := hex.DecodeString(src.SHA256); err != nil {
		return fmt.Errorf("upgrade: sha256 is not hex: %w", err)
	}
	return nil
}

// Stage downloads src, verifies it, and leaves the staged binary at
// StagedPath with the state file at awaiting-restart. The caller
// (CLI or daemon) then spawns the watcher and stops the daemon; the
// watcher performs the swap. argv is recorded for the watcher's
// re-exec path (foreground daemons); nil means "daemon with
// default flags".
func (m *Manager) Stage(ctx context.Context, src Source, argv []string) (Status, error) {
	if err := validateSource(src); err != nil {
		return Status{}, err
	}
	if src.Version == m.Version {
		return Status{}, fmt.Errorf("upgrade: already on version %s", m.Version)
	}
	st := Status{State: StateDownloading, CurrentVersion: m.Version, TargetVersion: src.Version}
	if err := m.saveStatus(st); err != nil {
		return Status{}, err
	}
	progress := func(pct int) {
		st.Progress = pct
		_ = m.saveStatus(st)
	}
	staged, err := m.download(ctx, src, progress)
	if err != nil {
		st.State = StateFailed
		st.Error = err.Error()
		_ = m.saveStatus(st)
		return st, err
	}
	st.State = StateVerifying
	st.Progress = 100
	if err := m.saveStatus(st); err != nil {
		_ = os.Remove(staged)
		return Status{}, err
	}
	if err := verifyStagedVersion(staged, src.Version); err != nil {
		_ = os.Remove(staged)
		st.State = StateFailed
		st.Error = err.Error()
		_ = m.saveStatus(st)
		return st, err
	}
	// Move the verified download into place for the watcher.
	if err := os.Rename(staged, m.StagedPath()); err != nil {
		// Cross-device rename (tmp on another filesystem): copy.
		if cerr := copyFile(staged, m.StagedPath()); cerr != nil {
			_ = os.Remove(staged)
			st.State = StateFailed
			st.Error = fmt.Sprintf("stage verified binary: %v", cerr)
			_ = m.saveStatus(st)
			return st, fmt.Errorf("upgrade: stage verified binary: %w", cerr)
		}
		_ = os.Remove(staged)
	}
	if err := os.Chmod(m.StagedPath(), 0o755); err != nil {
		return Status{}, fmt.Errorf("upgrade: chmod staged binary: %w", err)
	}
	st.State = StateAwaitingRestart
	st.RestartPending = true
	st.Argv = argv
	st.StagedPath = m.StagedPath()
	st.Error = ""
	if err := m.saveStatus(st); err != nil {
		return Status{}, err
	}
	m.logf("upgrade: staged version %s (sha256 verified)", src.Version)
	return st, nil
}

// download fetches src to a temp file in Dir (or a fresh temp file
// when progress is nil and the caller wants it elsewhere — always
// in Dir here, so the rename to StagedPath stays on one
// filesystem). It verifies the SHA-256 before returning.
func (m *Manager) download(ctx context.Context, src Source, progress func(int)) (string, error) {
	var body io.ReadCloser
	var total int64 = -1
	u, _ := url.Parse(src.URL)
	if u.Scheme == "file" {
		f, err := os.Open(u.Path)
		if err != nil {
			return "", fmt.Errorf("upgrade: open %s: %w", src.URL, err)
		}
		body = f
		if info, err := f.Stat(); err == nil {
			total = info.Size()
		}
	} else {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
		if err != nil {
			return "", fmt.Errorf("upgrade: build request: %w", err)
		}
		resp, err := m.httpClient().Do(req)
		if err != nil {
			return "", fmt.Errorf("upgrade: download %s: %w", src.URL, err)
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			return "", fmt.Errorf("upgrade: download %s: HTTP %s", src.URL, resp.Status)
		}
		body = resp.Body
		total = resp.ContentLength
	}
	defer body.Close()
	tmp, err := os.CreateTemp(m.Dir, "nexus.download-*")
	if err != nil {
		return "", fmt.Errorf("upgrade: create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
	}()
	sum := sha256.New()
	limited := io.LimitReader(body, m.maxBytes()+1)
	buf := make([]byte, 1<<20)
	var written int64
	for {
		n, rerr := limited.Read(buf)
		if n > 0 {
			written += int64(n)
			if written > m.maxBytes() {
				_ = tmp.Close()
				_ = os.Remove(tmpPath)
				return "", fmt.Errorf("upgrade: download exceeds %d bytes", m.maxBytes())
			}
			sum.Write(buf[:n])
			if _, werr := tmp.Write(buf[:n]); werr != nil {
				_ = tmp.Close()
				_ = os.Remove(tmpPath)
				return "", fmt.Errorf("upgrade: write download: %w", werr)
			}
			if progress != nil && total > 0 {
				progress(int(written * 100 / total))
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			return "", fmt.Errorf("upgrade: download %s: %w", src.URL, rerr)
		}
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("upgrade: close download: %w", err)
	}
	got := hex.EncodeToString(sum.Sum(nil))
	if got != strings.ToLower(src.SHA256) {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("upgrade: sha256 mismatch: download is %s, want %s (refusing a corrupted or substituted binary)", got, strings.ToLower(src.SHA256))
	}
	// The staged binary must be executable for its `version` check
	// (and for the eventual rename into place).
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("upgrade: chmod download: %w", err)
	}
	return tmpPath, nil
}

// verifyStagedVersion runs `<path> version` and requires the
// output to name exactly want ("nexus <want>"). A binary that
// cannot start, or reports another version, is not an upgrade.
func verifyStagedVersion(path, want string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "version")
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("upgrade: staged binary %s failed to report its version: %w", path, err)
	}
	got := strings.TrimSpace(string(out))
	if got != "nexus "+want {
		return fmt.Errorf("upgrade: staged binary reports %q, want %q", got, "nexus "+want)
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// Swap installs the staged binary as the live one, keeping the
// current binary at PrevPath for rollback. The daemon must already
// be stopped. A failed second rename restores the old binary, so a
// half-swap never leaves the install without a live binary.
func (m *Manager) Swap() error {
	staged := m.StagedPath()
	if _, err := os.Stat(staged); err != nil {
		return fmt.Errorf("upgrade: no staged binary at %s", staged)
	}
	_ = os.Remove(m.PrevPath())
	if err := os.Rename(m.ExePath, m.PrevPath()); err != nil {
		return fmt.Errorf("upgrade: back up current binary: %w", err)
	}
	if err := os.Rename(staged, m.ExePath); err != nil {
		_ = os.Rename(m.PrevPath(), m.ExePath)
		return fmt.Errorf("upgrade: install staged binary: %w", err)
	}
	return nil
}

// RollbackSwap restores the previous binary (.prev) as the live
// one. The daemon must already be stopped. The failed binary is
// kept at <exe>.failed for inspection instead of being deleted.
func (m *Manager) RollbackSwap() error {
	if _, err := os.Stat(m.PrevPath()); err != nil {
		return fmt.Errorf("upgrade: no previous binary at %s to roll back to", m.PrevPath())
	}
	failed := m.ExePath + ".failed"
	_ = os.Remove(failed)
	if err := os.Rename(m.ExePath, failed); err != nil {
		return fmt.Errorf("upgrade: move failed binary aside: %w", err)
	}
	if err := os.Rename(m.PrevPath(), m.ExePath); err != nil {
		_ = os.Rename(failed, m.ExePath)
		return fmt.Errorf("upgrade: restore previous binary: %w", err)
	}
	return nil
}

// PrevBinaryVersion runs the previous binary's `version` subcommand
// and reports what it prints. It is the rollback pre-check: a .prev
// that cannot even report its version is not a safe rollback target.
func (m *Manager) PrevBinaryVersion() (string, error) {
	if _, err := os.Stat(m.PrevPath()); err != nil {
		return "", fmt.Errorf("upgrade: no previous binary at %s to roll back to", m.PrevPath())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, m.PrevPath(), "version")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("upgrade: previous binary failed to report its version: %w", err)
	}
	got := strings.TrimSpace(string(out))
	ver, ok := strings.CutPrefix(got, "nexus ")
	if !ok || ver == "" {
		return "", fmt.Errorf("upgrade: previous binary reports %q", got)
	}
	return ver, nil
}

// ReadDaemonArgv reads dir/daemon-argv.json (written by the daemon
// at start, 0600): the daemon's exact start argv, for the watcher's
// re-exec path. A missing file means "daemon with default flags".
func ReadDaemonArgv(dir string) ([]string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "daemon-argv.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("upgrade: read daemon-argv.json: %w", err)
	}
	var doc struct {
		Argv []string `json:"argv"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("upgrade: daemon-argv.json is corrupt: %w", err)
	}
	return doc.Argv, nil
}

type DaemonHealth struct {
	Version string
	PID     int
	Alive   bool
	Present bool
}

// ReadDaemonHealth reads dir/daemon.json and checks the pid. A
// daemon.json with a dead pid is a stale file from a crashed
// daemon, not a running one.
func ReadDaemonHealth(dir string) (DaemonHealth, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "daemon.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return DaemonHealth{}, nil
		}
		return DaemonHealth{}, fmt.Errorf("upgrade: read daemon.json: %w", err)
	}
	var st struct {
		PID     int    `json:"pid"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return DaemonHealth{}, fmt.Errorf("upgrade: daemon.json is corrupt: %w", err)
	}
	h := DaemonHealth{Version: st.Version, PID: st.PID, Present: true}
	if st.PID > 0 {
		h.Alive = platform.PidAlive(st.PID)
	}
	return h, nil
}

// WaitHealthy polls daemon.json until a live daemon reports
// version, or ctx ends. It returns the health at the moment the
// version matched (or the last health seen on timeout).
func WaitHealthy(ctx context.Context, dir, version string, poll time.Duration) (DaemonHealth, error) {
	var last DaemonHealth
	for {
		h, err := ReadDaemonHealth(dir)
		if err != nil {
			return last, err
		}
		last = h
		if h.Present && h.Alive && h.Version == version {
			return h, nil
		}
		select {
		case <-ctx.Done():
			return last, fmt.Errorf("upgrade: daemon did not come up healthy on version %s (last seen: present=%v alive=%v version=%q)", version, h.Present, h.Alive, h.Version)
		case <-time.After(poll):
		}
	}
}

// WaitPIDExit waits for pid to disappear (or for ctx to end). A
// pid <= 0 or an already-absent pid returns immediately.
func WaitPIDExit(ctx context.Context, pid int, poll time.Duration) error {
	if pid <= 0 {
		return nil
	}
	for {
		if !platform.PidAlive(pid) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("upgrade: pid %d did not exit", pid)
		case <-time.After(poll):
		}
	}
}
