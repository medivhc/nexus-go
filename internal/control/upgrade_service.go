package control

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/upgrade"
)

// UpgradeService serves UpgradeService (R67/R68): verified upgrade
// with automatic rollback on this daemon, and fleet upgrade to
// other roster devices.
//
// Local flow: StartUpgrade stages the new binary (download +
// SHA-256 + staged version check) in the background, then — when
// restart is true — spawns the detached watcher (`nexus upgrade
// apply`) and asks the daemon to exit gracefully. The watcher waits
// for the old pid to exit, swaps the binary, restarts the daemon,
// and verifies the new version comes up healthy, rolling back when
// it does not. The RPC returns as soon as the upgrade is accepted;
// poll GetUpgradeStatus for progress.
//
// Fleet flow (R68): UpgradeFleet fans the same source out to the
// named roster devices (or all of them except this one) by calling
// each device's UpgradeService over the QUIC control plane
// (DialPeer, direct only — same limitation as vault sync), then
// polls each until it reaches a terminal state or the per-device
// timeout elapses. A device that never answers is reported, not
// hidden.
type UpgradeService struct {
	mgr *upgrade.Manager
	// fleet wiring (WithFleet); nil transport means no fleet support.
	transport relay.Transport
	pool      *relay.PoolImpl
	store     RosterStore
	self      core.PeerID
	// requestShutdown, when set, asks the daemon to exit gracefully
	// after the watcher is spawned. The daemon wires it; without it
	// a restart upgrade stages but never restarts.
	requestShutdown func()
	// spawnWatcher, when set, spawns the detached watcher for the
	// target version (rollback=false) or a rollback (rollback=true).
	// The daemon wires it to `nexus upgrade apply`; without it a
	// restart upgrade stages but never restarts.
	spawnWatcher func(target string, rollback bool) error
	// dialPeer dials a peer's control plane (default DialPeer).
	// Tests override it with a scripted dial to simulate a
	// restart: the first client dies with the old daemon, the
	// next dial reaches the restarted one (M3).
	dialPeer func(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (*Client, func(), error)
	// fleetTimeout / fleetPollInterval override the fleet
	// defaults below; zero means the defaults. Tests shrink
	// them so the restart-redial path runs in milliseconds.
	fleetTimeout      time.Duration
	fleetPollInterval time.Duration

	Logger interface {
		Printf(format string, args ...any)
	}

	mu      sync.Mutex
	running bool // a stage is in progress
}

// NewUpgradeService returns an UpgradeService over mgr. The manager
// owns the state dir, the live binary path and the running version.
func NewUpgradeService(mgr *upgrade.Manager) *UpgradeService {
	return &UpgradeService{mgr: mgr}
}

// WithFleet wires the fan-out path: the transport and pool used to
// dial peers, the roster store used to resolve them, and this
// device's own PeerID (fleet targets exclude self).
func (s *UpgradeService) WithFleet(tr relay.Transport, pool *relay.PoolImpl, store RosterStore, self core.PeerID) *UpgradeService {
	s.transport = tr
	s.pool = pool
	s.store = store
	s.self = self
	return s
}

// WithShutdown wires the graceful-shutdown trigger the daemon owns.
func (s *UpgradeService) WithShutdown(fn func()) *UpgradeService {
	s.requestShutdown = fn
	return s
}

// WithWatcher wires the detached-watcher spawner the daemon owns.
func (s *UpgradeService) WithWatcher(fn func(target string, rollback bool) error) *UpgradeService {
	s.spawnWatcher = fn
	return s
}

func (s *UpgradeService) logf(format string, args ...any) {
	if s.Logger != nil {
		s.Logger.Printf(format, args...)
	}
}

func upgradeStateToProto(st upgrade.State) nexusv1.UpgradeState {
	switch st {
	case upgrade.StateIdle:
		return nexusv1.UpgradeState_UPGRADE_STATE_IDLE
	case upgrade.StateDownloading:
		return nexusv1.UpgradeState_UPGRADE_STATE_DOWNLOADING
	case upgrade.StateVerifying:
		return nexusv1.UpgradeState_UPGRADE_STATE_VERIFYING
	case upgrade.StateInstalling:
		return nexusv1.UpgradeState_UPGRADE_STATE_INSTALLING
	case upgrade.StateAwaitingRestart:
		return nexusv1.UpgradeState_UPGRADE_STATE_AWAITING_RESTART
	case upgrade.StateSucceeded:
		return nexusv1.UpgradeState_UPGRADE_STATE_SUCCEEDED
	case upgrade.StateFailed:
		return nexusv1.UpgradeState_UPGRADE_STATE_FAILED
	case upgrade.StateRolledBack:
		return nexusv1.UpgradeState_UPGRADE_STATE_ROLLED_BACK
	case "rolling-back":
		return nexusv1.UpgradeState_UPGRADE_STATE_ROLLING_BACK
	default:
		return nexusv1.UpgradeState_UPGRADE_STATE_UNSPECIFIED
	}
}

func (s *UpgradeService) statusToProto(st upgrade.Status) *nexusv1.GetUpgradeStatusResponse {
	return &nexusv1.GetUpgradeStatusResponse{
		State:           upgradeStateToProto(st.State),
		CurrentVersion:  st.CurrentVersion,
		TargetVersion:   st.TargetVersion,
		ProgressPercent: int32(st.Progress),
		Error:           st.Error,
		RestartPending:  st.RestartPending,
		UpdatedUnix:     st.UpdatedUnix,
	}
}

// GetUpgradeStatus returns the current upgrade state. Read-time
// reconciliation: a state of awaiting-restart on a daemon that is
// already running the target version means the upgrade succeeded
// (e.g. the operator restarted the daemon by hand instead of the
// watcher doing it) — report succeeded, not a stale pending state.
func (s *UpgradeService) GetUpgradeStatus(ctx context.Context, req *connect.Request[nexusv1.GetUpgradeStatusRequest]) (*connect.Response[nexusv1.GetUpgradeStatusResponse], error) {
	st, err := s.mgr.LoadStatus()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if st.State == upgrade.StateAwaitingRestart && st.TargetVersion != "" && st.TargetVersion == s.mgr.Version {
		st.State = upgrade.StateSucceeded
		st.RestartPending = false
		_ = s.mgr.SaveStatus(st)
	}
	return connect.NewResponse(s.statusToProto(st)), nil
}

// StartUpgrade begins an upgrade from source. Only one stage runs
// at a time; a second call while one is in progress is refused
// rather than queued.
func (s *UpgradeService) StartUpgrade(ctx context.Context, req *connect.Request[nexusv1.StartUpgradeRequest]) (*connect.Response[nexusv1.StartUpgradeResponse], error) {
	srcMsg := req.Msg.GetSource()
	if srcMsg == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("upgrade source is missing"))
	}
	src := upgrade.Source{Version: srcMsg.GetVersion(), URL: srcMsg.GetUrl(), SHA256: srcMsg.GetSha256()}
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("an upgrade is already in progress"))
	}
	st, err := s.mgr.LoadStatus()
	if err != nil {
		s.mu.Unlock()
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	switch st.State {
	case upgrade.StateDownloading, upgrade.StateVerifying, upgrade.StateInstalling, upgrade.StateAwaitingRestart:
		s.mu.Unlock()
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("an upgrade to %s is already %s", st.TargetVersion, st.State))
	}
	s.running = true
	s.mu.Unlock()
	restart := req.Msg.GetRestart()
	go s.runUpgrade(src, restart)
	return connect.NewResponse(&nexusv1.StartUpgradeResponse{
		State: nexusv1.UpgradeState_UPGRADE_STATE_DOWNLOADING,
	}), nil
}

func (s *UpgradeService) runUpgrade(src upgrade.Source, restart bool) {
	defer func() {
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
	}()
	// The daemon's argv for the watcher's re-exec path: the daemon
	// recorded it at start in daemon-argv.json (see upgrade.ReadDaemonArgv).
	argv, _ := upgrade.ReadDaemonArgv(s.mgr.Dir)
	st, err := s.mgr.Stage(context.Background(), src, argv)
	if err != nil {
		s.logf("upgrade: stage %s failed: %v", src.Version, err)
		return
	}
	s.logf("upgrade: staged %s, restart=%v", src.Version, restart)
	if !restart {
		return
	}
	if s.spawnWatcher == nil || s.requestShutdown == nil {
		st.State = upgrade.StateFailed
		st.Error = "upgrade: daemon cannot restart itself (no watcher/shutdown wiring)"
		_ = s.mgr.SaveStatus(st)
		return
	}
	if err := s.spawnWatcher(src.Version, false); err != nil {
		st.State = upgrade.StateFailed
		st.Error = fmt.Sprintf("upgrade: spawn watcher: %v", err)
		_ = s.mgr.SaveStatus(st)
		return
	}
	// Let the RPC response flush before the daemon exits: the
	// caller polls GetUpgradeStatus, and a shutdown mid-response
	// would look like a failed upgrade.
	time.AfterFunc(2*time.Second, s.requestShutdown)
}

// RollbackUpgrade restores the previous binary. Like StartUpgrade
// it spawns the watcher and exits: the watcher swaps .prev back
// in, restarts, and verifies the old version comes up.
func (s *UpgradeService) RollbackUpgrade(ctx context.Context, req *connect.Request[nexusv1.RollbackUpgradeRequest]) (*connect.Response[nexusv1.RollbackUpgradeResponse], error) {
	if _, err := s.mgr.LoadStatus(); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if _, err := s.mgr.PrevBinaryVersion(); err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("an upgrade is already in progress"))
	}
	s.running = true
	s.mu.Unlock()
	go s.runRollback()
	return connect.NewResponse(&nexusv1.RollbackUpgradeResponse{
		State: nexusv1.UpgradeState_UPGRADE_STATE_ROLLING_BACK,
	}), nil
}

func (s *UpgradeService) runRollback() {
	defer func() {
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
	}()
	prev, err := s.mgr.PrevBinaryVersion()
	if err != nil {
		s.logf("upgrade: rollback refused: %v", err)
		return
	}
	st, _ := s.mgr.LoadStatus()
	st.State = "rolling-back"
	st.TargetVersion = prev
	st.RestartPending = true
	_ = s.mgr.SaveStatus(st)
	if s.spawnWatcher == nil || s.requestShutdown == nil {
		st.State = upgrade.StateFailed
		st.Error = "upgrade: daemon cannot restart itself (no watcher/shutdown wiring)"
		_ = s.mgr.SaveStatus(st)
		return
	}
	if err := s.spawnWatcher(prev, true); err != nil {
		st.State = upgrade.StateFailed
		st.Error = fmt.Sprintf("upgrade: spawn watcher: %v", err)
		_ = s.mgr.SaveStatus(st)
		return
	}
	time.AfterFunc(2*time.Second, s.requestShutdown)
}

// UpgradeFleet fans source out to the named roster devices, or all
// of them except this one. Each device is upgraded sequentially:
// a fleet is a handful of personal devices, and a failure on one
// must not rush the next.
func (s *UpgradeService) UpgradeFleet(ctx context.Context, req *connect.Request[nexusv1.UpgradeFleetRequest]) (*connect.Response[nexusv1.UpgradeFleetResponse], error) {
	if s.transport == nil || s.store == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("fleet upgrade is not wired on this daemon"))
	}
	srcMsg := req.Msg.GetSource()
	if srcMsg == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("upgrade source is missing"))
	}
	src := upgrade.Source{Version: srcMsg.GetVersion(), URL: srcMsg.GetUrl(), SHA256: srcMsg.GetSha256()}
	targets, err := s.fleetTargets(req.Msg.GetDevices(), req.Msg.GetAll())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	resp := &nexusv1.UpgradeFleetResponse{}
	for _, dev := range targets {
		resp.Results = append(resp.Results, s.upgradeOneDevice(ctx, dev, src))
	}
	return connect.NewResponse(resp), nil
}

func (s *UpgradeService) fleetTargets(names []string, all bool) ([]core.Device, error) {
	roster, err := s.store.Roster()
	if err != nil {
		return nil, fmt.Errorf("read roster: %w", err)
	}
	if all {
		var out []core.Device
		for _, d := range roster {
			if d.PeerID == s.self {
				continue
			}
			out = append(out, d)
		}
		if len(out) == 0 {
			return nil, errors.New("no other devices in the roster")
		}
		return out, nil
	}
	if len(names) == 0 {
		return nil, errors.New("no devices named (pass --device or --all)")
	}
	var out []core.Device
	for _, name := range names {
		found := false
		for _, d := range roster {
			if string(d.Name) == name || hex.EncodeToString(d.PeerID[:]) == name {
				if d.PeerID == s.self {
					return nil, fmt.Errorf("device %q is this device; upgrade it with `nexus upgrade start` instead", name)
				}
				out = append(out, d)
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("device %q is not in the roster", name)
		}
	}
	return out, nil
}

// fleetDeviceTimeout bounds one device's whole upgrade (stage +
// restart + verify) before it is reported as failed.
const fleetDeviceTimeout = 3 * time.Minute

// fleetPollInterval is the gap between status polls of one device.
const fleetPollInterval = 5 * time.Second

// fleetPollTimeout bounds one poll attempt (dial + status). A poll
// on the pre-restart connection can hang while the dead QUIC
// connection is being noticed; without a per-attempt bound that
// hang would eat the whole device budget before any redial.
const fleetPollTimeout = 10 * time.Second

// dial dials dev's control plane, through the test override when
// one is set.
func (s *UpgradeService) dial(ctx context.Context, dev core.Device) (*Client, func(), error) {
	if s.dialPeer != nil {
		return s.dialPeer(ctx, dev.PeerID, dev.Addrs)
	}
	return DialPeer(ctx, s.transport, dev.PeerID, dev.Addrs)
}

func (s *UpgradeService) upgradeOneDevice(ctx context.Context, dev core.Device, src upgrade.Source) *nexusv1.DeviceUpgradeResult {
	res := &nexusv1.DeviceUpgradeResult{Device: string(dev.Name)}
	timeout := s.fleetTimeout
	if timeout <= 0 {
		timeout = fleetDeviceTimeout
	}
	interval := s.fleetPollInterval
	if interval <= 0 {
		interval = fleetPollInterval
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client, closeFn, err := s.dial(dctx, dev)
	if err != nil {
		res.State = nexusv1.UpgradeState_UPGRADE_STATE_FAILED
		res.Error = fmt.Sprintf("dial: %v", err)
		return res
	}
	_, err = client.Upgrade.StartUpgrade(dctx, connect.NewRequest(&nexusv1.StartUpgradeRequest{
		Source:  &nexusv1.UpgradeSource{Version: src.Version, Url: src.URL, Sha256: src.SHA256},
		Restart: true,
	}))
	// The StartUpgrade client is done here: the remote daemon
	// exits during its restart, so that connection is dead by the
	// time polling matters and never recovers (M3). Close it and
	// dial fresh for every poll below.
	closeFn()
	if err != nil {
		res.State = nexusv1.UpgradeState_UPGRADE_STATE_FAILED
		res.Error = fmt.Sprintf("start upgrade: %v", err)
		return res
	}
	// Poll until a terminal state. Dial errors while polling mean
	// "restarting", not "failed" — only the timeout decides that.
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-dctx.Done():
			res.State = nexusv1.UpgradeState_UPGRADE_STATE_FAILED
			res.Error = "timed out waiting for the device to report its upgrade result"
			return res
		case <-tick.C:
			pctx, pcancel := context.WithTimeout(dctx, fleetPollTimeout)
			pollClient, pollClose, err := s.dial(pctx, dev)
			if err != nil {
				pcancel()
				continue
			}
			st, err := pollClient.Upgrade.GetUpgradeStatus(pctx, connect.NewRequest(&nexusv1.GetUpgradeStatusRequest{}))
			pollClose()
			pcancel()
			if err != nil {
				continue
			}
			msg := st.Msg
			res.Version = msg.GetCurrentVersion()
			switch msg.GetState() {
			case nexusv1.UpgradeState_UPGRADE_STATE_SUCCEEDED:
				res.State = nexusv1.UpgradeState_UPGRADE_STATE_SUCCEEDED
				return res
			case nexusv1.UpgradeState_UPGRADE_STATE_FAILED:
				res.State = nexusv1.UpgradeState_UPGRADE_STATE_FAILED
				res.Error = msg.GetError()
				return res
			case nexusv1.UpgradeState_UPGRADE_STATE_ROLLED_BACK:
				res.State = nexusv1.UpgradeState_UPGRADE_STATE_ROLLED_BACK
				res.Error = msg.GetError()
				return res
			}
		}
	}
}
