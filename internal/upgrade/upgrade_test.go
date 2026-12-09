package upgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFakeBinary(t *testing.T, dir, name, version string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	script := "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo \"nexus " + version + "\"; exit 0; fi\necho \"fake nexus " + version + "\"\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}
	return path
}

func sha256File(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestStageSwapRollback(t *testing.T) {
	dir := t.TempDir()
	exe := writeFakeBinary(t, dir, "nexus", "0.1.0")
	target := writeFakeBinary(t, dir, "nexus-0.1.1", "0.1.1")
	m := &Manager{Dir: dir, ExePath: exe, Version: "0.1.0"}
	src := Source{Version: "0.1.1", URL: "file://" + target, SHA256: sha256File(t, target)}

	st, err := m.Stage(context.Background(), src, []string{"daemon"})
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	if st.State != StateAwaitingRestart || st.TargetVersion != "0.1.1" || !st.RestartPending {
		t.Fatalf("Stage status = %+v, want awaiting-restart for 0.1.1 with restart pending", st)
	}
	if _, err := os.Stat(m.StagedPath()); err != nil {
		t.Fatalf("staged binary missing: %v", err)
	}
	// The live binary is still the old one until the swap.
	if out := runVersion(t, exe); out != "nexus 0.1.0" {
		t.Fatalf("live binary before swap = %q, want 0.1.0", out)
	}
	if err := m.Swap(); err != nil {
		t.Fatalf("Swap: %v", err)
	}
	if out := runVersion(t, exe); out != "nexus 0.1.1" {
		t.Fatalf("live binary after swap = %q, want 0.1.1", out)
	}
	if out := runVersion(t, m.PrevPath()); out != "nexus 0.1.0" {
		t.Fatalf("prev binary = %q, want 0.1.0", out)
	}
	// Rollback restores the old binary and keeps the failed one
	// aside for inspection.
	if err := m.RollbackSwap(); err != nil {
		t.Fatalf("RollbackSwap: %v", err)
	}
	if out := runVersion(t, exe); out != "nexus 0.1.0" {
		t.Fatalf("live binary after rollback = %q, want 0.1.0", out)
	}
	if _, err := os.Stat(exe + ".failed"); err != nil {
		t.Fatalf("failed binary not kept aside: %v", err)
	}
}

func runVersion(t *testing.T, path string) string {
	t.Helper()
	out, err := exec.Command(path, "version").Output()
	if err != nil {
		t.Fatalf("run %s version: %v", path, err)
	}
	return strings.TrimSpace(string(out))
}

func TestStageRejectsBadHash(t *testing.T) {
	dir := t.TempDir()
	exe := writeFakeBinary(t, dir, "nexus", "0.1.0")
	target := writeFakeBinary(t, dir, "nexus-0.1.1", "0.1.1")
	m := &Manager{Dir: dir, ExePath: exe, Version: "0.1.0"}
	// A hash that does not match the bytes: the download must be
	// refused before anything is staged.
	src := Source{Version: "0.1.1", URL: "file://" + target, SHA256: strings.Repeat("0", 64)}
	if _, err := m.Stage(context.Background(), src, nil); err == nil {
		t.Fatalf("Stage with a wrong sha256 must fail")
	}
	if _, err := os.Stat(m.StagedPath()); !os.IsNotExist(err) {
		t.Fatalf("staged binary must not exist after a hash failure")
	}
	st, err := m.LoadStatus()
	if err != nil {
		t.Fatalf("LoadStatus: %v", err)
	}
	if st.State != StateFailed {
		t.Fatalf("status after hash failure = %v, want failed", st.State)
	}
}

func TestStageRejectsWrongStagedVersion(t *testing.T) {
	dir := t.TempDir()
	exe := writeFakeBinary(t, dir, "nexus", "0.1.0")
	// The file claims 0.1.1 in the URL but reports 0.1.0: the
	// staged-binary version check must refuse it.
	target := writeFakeBinary(t, dir, "nexus-0.1.1", "0.1.0")
	m := &Manager{Dir: dir, ExePath: exe, Version: "0.1.0"}
	src := Source{Version: "0.1.1", URL: "file://" + target, SHA256: sha256File(t, target)}
	if _, err := m.Stage(context.Background(), src, nil); err == nil {
		t.Fatalf("Stage with a mislabelled binary must fail")
	}
}

func TestStageRejectsSameVersion(t *testing.T) {
	dir := t.TempDir()
	exe := writeFakeBinary(t, dir, "nexus", "0.1.0")
	target := writeFakeBinary(t, dir, "nexus-0.1.1", "0.1.0")
	m := &Manager{Dir: dir, ExePath: exe, Version: "0.1.0"}
	src := Source{Version: "0.1.0", URL: "file://" + target, SHA256: sha256File(t, target)}
	if _, err := m.Stage(context.Background(), src, nil); err == nil {
		t.Fatalf("Stage to the running version must fail")
	}
}

func TestRollbackWithoutPrevFails(t *testing.T) {
	dir := t.TempDir()
	exe := writeFakeBinary(t, dir, "nexus", "0.1.0")
	m := &Manager{Dir: dir, ExePath: exe, Version: "0.1.0"}
	if err := m.RollbackSwap(); err == nil {
		t.Fatalf("RollbackSwap without a .prev must fail")
	}
}

func TestVerifySource(t *testing.T) {
	dir := t.TempDir()
	exe := writeFakeBinary(t, dir, "nexus", "0.1.0")
	target := writeFakeBinary(t, dir, "nexus-0.1.1", "0.1.1")
	m := &Manager{Dir: dir, ExePath: exe, Version: "0.1.0"}
	src := Source{Version: "0.1.1", URL: "file://" + target, SHA256: sha256File(t, target)}
	if err := m.VerifySource(context.Background(), src); err != nil {
		t.Fatalf("VerifySource: %v", err)
	}
	if _, err := os.Stat(m.StagedPath()); !os.IsNotExist(err) {
		t.Fatalf("VerifySource must stage nothing")
	}
}

func TestDaemonHealth(t *testing.T) {
	dir := t.TempDir()
	// No daemon.json: not present.
	h, err := ReadDaemonHealth(dir)
	if err != nil {
		t.Fatalf("ReadDaemonHealth (absent): %v", err)
	}
	if h.Present || h.Alive {
		t.Fatalf("absent daemon.json = %+v, want not present", h)
	}
	// Live pid + matching version: healthy.
	writeDaemonJSON(t, dir, os.Getpid(), "0.1.1")
	h, err = ReadDaemonHealth(dir)
	if err != nil {
		t.Fatalf("ReadDaemonHealth: %v", err)
	}
	if !h.Present || !h.Alive || h.Version != "0.1.1" {
		t.Fatalf("live daemon health = %+v, want present+alive+0.1.1", h)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := WaitHealthy(ctx, dir, "0.1.1", 10*time.Millisecond); err != nil {
		t.Fatalf("WaitHealthy (matching): %v", err)
	}
	// Stale daemon.json: the pid is dead, so the file must NOT
	// count as a healthy daemon even though the version matches.
	writeDaemonJSON(t, dir, 1<<30, "0.1.1")
	h, err = ReadDaemonHealth(dir)
	if err != nil {
		t.Fatalf("ReadDaemonHealth (stale): %v", err)
	}
	if h.Alive {
		t.Fatalf("dead pid must not read alive: %+v", h)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel2()
	if _, err := WaitHealthy(ctx2, dir, "0.1.1", 10*time.Millisecond); err == nil {
		t.Fatalf("WaitHealthy must time out on a stale daemon.json")
	}
	// A dead pid exits immediately.
	ctx3, cancel3 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel3()
	if err := WaitPIDExit(ctx3, 1<<30, 10*time.Millisecond); err != nil {
		t.Fatalf("WaitPIDExit (dead pid): %v", err)
	}
}

func writeDaemonJSON(t *testing.T, dir string, pid int, version string) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"pid": pid, "version": version})
	if err != nil {
		t.Fatalf("marshal daemon.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "daemon.json"), raw, 0o644); err != nil {
		t.Fatalf("write daemon.json: %v", err)
	}
}
