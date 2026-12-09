package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/upgrade"
)

func writeFakeUpgradeBinary(t *testing.T, dir, name, version string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	script := "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo \"nexus " + version + "\"; exit 0; fi\necho \"fake nexus " + version + "\"\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}
	return path
}

func sha256FileHex(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestUpgradeServiceStatusAndStart(t *testing.T) {
	dir := t.TempDir()
	exe := writeFakeUpgradeBinary(t, dir, "nexus", "0.1.0")
	target := writeFakeUpgradeBinary(t, dir, "nexus-0.1.1", "0.1.1")
	mgr := &upgrade.Manager{Dir: dir, ExePath: exe, Version: "0.1.0"}
	svc := NewUpgradeService(mgr)
	ctx := context.Background()

	st, err := svc.GetUpgradeStatus(ctx, connect.NewRequest(&nexusv1.GetUpgradeStatusRequest{}))
	if err != nil {
		t.Fatalf("GetUpgradeStatus (idle): %v", err)
	}
	if st.Msg.GetState() != nexusv1.UpgradeState_UPGRADE_STATE_IDLE || st.Msg.GetCurrentVersion() != "0.1.0" {
		t.Fatalf("idle status = %+v", st.Msg)
	}
	// Rollback with no previous binary is refused.
	if _, err := svc.RollbackUpgrade(ctx, connect.NewRequest(&nexusv1.RollbackUpgradeRequest{})); err == nil {
		t.Fatalf("RollbackUpgrade without a .prev must fail")
	}
	// Fleet without wiring is refused.
	if _, err := svc.UpgradeFleet(ctx, connect.NewRequest(&nexusv1.UpgradeFleetRequest{
		Source: &nexusv1.UpgradeSource{Version: "0.1.1", Url: "file://" + target, Sha256: sha256FileHex(t, target)},
		All:    true,
	})); err == nil {
		t.Fatalf("UpgradeFleet without fleet wiring must fail")
	}
	// Start a no-restart upgrade: the service stages in the
	// background; poll until it reaches awaiting-restart.
	if _, err := svc.StartUpgrade(ctx, connect.NewRequest(&nexusv1.StartUpgradeRequest{
		Source:  &nexusv1.UpgradeSource{Version: "0.1.1", Url: "file://" + target, Sha256: sha256FileHex(t, target)},
		Restart: false,
	})); err != nil {
		t.Fatalf("StartUpgrade: %v", err)
	}
	// A second start while the first is in flight is refused.
	if _, err := svc.StartUpgrade(ctx, connect.NewRequest(&nexusv1.StartUpgradeRequest{
		Source:  &nexusv1.UpgradeSource{Version: "0.1.1", Url: "file://" + target, Sha256: sha256FileHex(t, target)},
		Restart: false,
	})); err == nil {
		t.Fatalf("second StartUpgrade must fail while one is running")
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		st, err = svc.GetUpgradeStatus(ctx, connect.NewRequest(&nexusv1.GetUpgradeStatusRequest{}))
		if err != nil {
			t.Fatalf("GetUpgradeStatus (poll): %v", err)
		}
		if st.Msg.GetState() == nexusv1.UpgradeState_UPGRADE_STATE_AWAITING_RESTART {
			break
		}
		if st.Msg.GetState() == nexusv1.UpgradeState_UPGRADE_STATE_FAILED {
			t.Fatalf("upgrade failed: %s", st.Msg.GetError())
		}
		if time.Now().After(deadline) {
			t.Fatalf("upgrade did not reach awaiting-restart (state %v)", st.Msg.GetState())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if st.Msg.GetTargetVersion() != "0.1.1" || !st.Msg.GetRestartPending() {
		t.Fatalf("staged status = %+v, want target 0.1.1 with restart pending", st.Msg)
	}
	if _, err := os.Stat(filepath.Join(dir, "nexus.new")); err != nil {
		t.Fatalf("staged binary missing: %v", err)
	}
	// A bad hash is refused by the service, not staged.
	bad := NewUpgradeService(&upgrade.Manager{Dir: t.TempDir(), ExePath: exe, Version: "0.1.0"})
	if _, err := bad.StartUpgrade(ctx, connect.NewRequest(&nexusv1.StartUpgradeRequest{
		Source:  &nexusv1.UpgradeSource{Version: "0.1.1", Url: "file://" + target, Sha256: "0000000000000000000000000000000000000000000000000000000000000000"},
		Restart: false,
	})); err != nil {
		t.Fatalf("StartUpgrade (bad hash) must be accepted for staging, failing in the background: %v", err)
	}
	deadline = time.Now().Add(10 * time.Second)
	for {
		st, err = bad.GetUpgradeStatus(ctx, connect.NewRequest(&nexusv1.GetUpgradeStatusRequest{}))
		if err != nil {
			t.Fatalf("GetUpgradeStatus (bad hash poll): %v", err)
		}
		if st.Msg.GetState() == nexusv1.UpgradeState_UPGRADE_STATE_FAILED {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("bad-hash upgrade did not fail (state %v)", st.Msg.GetState())
		}
		time.Sleep(50 * time.Millisecond)
	}
}
