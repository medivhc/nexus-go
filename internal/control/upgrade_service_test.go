package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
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

// fakeUpgradeClient is a scripted UpgradeServiceClient: only the
// legs the fleet test drives are scripted, the rest refuse.
type fakeUpgradeClient struct {
	startUpgrade func(ctx context.Context, req *connect.Request[nexusv1.StartUpgradeRequest]) (*connect.Response[nexusv1.StartUpgradeResponse], error)
	getStatus    func(ctx context.Context, req *connect.Request[nexusv1.GetUpgradeStatusRequest]) (*connect.Response[nexusv1.GetUpgradeStatusResponse], error)
}

func (f *fakeUpgradeClient) GetUpgradeStatus(ctx context.Context, req *connect.Request[nexusv1.GetUpgradeStatusRequest]) (*connect.Response[nexusv1.GetUpgradeStatusResponse], error) {
	return f.getStatus(ctx, req)
}

func (f *fakeUpgradeClient) StartUpgrade(ctx context.Context, req *connect.Request[nexusv1.StartUpgradeRequest]) (*connect.Response[nexusv1.StartUpgradeResponse], error) {
	return f.startUpgrade(ctx, req)
}

func (f *fakeUpgradeClient) RollbackUpgrade(ctx context.Context, req *connect.Request[nexusv1.RollbackUpgradeRequest]) (*connect.Response[nexusv1.RollbackUpgradeResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("fake: RollbackUpgrade not scripted"))
}

func (f *fakeUpgradeClient) UpgradeFleet(ctx context.Context, req *connect.Request[nexusv1.UpgradeFleetRequest]) (*connect.Response[nexusv1.UpgradeFleetResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("fake: UpgradeFleet not scripted"))
}

// TestUpgradeOneDeviceRedialsAfterRestart (I5 fix waveC, M3): the
// remote daemon exits during its restart, so the client
// StartUpgrade used is dead by polling time and never recovers.
// upgradeOneDevice must dial fresh for its polls: the first
// (dead) client fails every status call, the second dial reaches
// the restarted daemon and reports succeeded. Before the fix the
// poll reused the dead client forever and the device timed out
// FAILED after the whole budget.
func TestUpgradeOneDeviceRedialsAfterRestart(t *testing.T) {
	dev := core.Device{PeerID: core.PeerID{0x01}, Name: "far-device"}
	src := upgrade.Source{Version: "0.1.1", URL: "file:///nonexistent", SHA256: "0000000000000000000000000000000000000000000000000000000000000000"}
	svc := NewUpgradeService(&upgrade.Manager{Dir: t.TempDir(), ExePath: "/nonexistent/nexus", Version: "0.1.0"})
	// Shrink the fleet budget so the test runs in milliseconds
	// (and so the pre-fix shape fails fast instead of after 3m).
	svc.fleetTimeout = 10 * time.Second
	svc.fleetPollInterval = 100 * time.Millisecond
	dials := 0
	svc.dialPeer = func(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (*Client, func(), error) {
		dials++
		if dials == 1 {
			// Pre-restart client: StartUpgrade is accepted,
			// but every status poll fails — the daemon is gone.
			return &Client{Upgrade: &fakeUpgradeClient{
				startUpgrade: func(ctx context.Context, req *connect.Request[nexusv1.StartUpgradeRequest]) (*connect.Response[nexusv1.StartUpgradeResponse], error) {
					return connect.NewResponse(&nexusv1.StartUpgradeResponse{State: nexusv1.UpgradeState_UPGRADE_STATE_DOWNLOADING}), nil
				},
				getStatus: func(ctx context.Context, req *connect.Request[nexusv1.GetUpgradeStatusRequest]) (*connect.Response[nexusv1.GetUpgradeStatusResponse], error) {
					return nil, errors.New("fake: connection closed with the old daemon")
				},
			}}, func() {}, nil
		}
		// Post-restart client: the new daemon reports succeeded.
		return &Client{Upgrade: &fakeUpgradeClient{
			getStatus: func(ctx context.Context, req *connect.Request[nexusv1.GetUpgradeStatusRequest]) (*connect.Response[nexusv1.GetUpgradeStatusResponse], error) {
				return connect.NewResponse(&nexusv1.GetUpgradeStatusResponse{
					State:          nexusv1.UpgradeState_UPGRADE_STATE_SUCCEEDED,
					CurrentVersion: "0.1.1",
					TargetVersion:  "0.1.1",
				}), nil
			},
		}}, func() {}, nil
	}
	res := svc.upgradeOneDevice(context.Background(), dev, src)
	if res.State != nexusv1.UpgradeState_UPGRADE_STATE_SUCCEEDED {
		t.Fatalf("result = %v (%s), want SUCCEEDED", res.State, res.Error)
	}
	if res.Version != "0.1.1" {
		t.Fatalf("version = %q, want 0.1.1", res.Version)
	}
	if dials < 2 {
		t.Fatalf("dials = %d, want >= 2 (a fresh dial after the restart)", dials)
	}
}
