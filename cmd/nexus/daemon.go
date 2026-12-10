package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/agent"
	"github.com/medivhc/nexus-go/internal/console"
	"github.com/medivhc/nexus-go/internal/control"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/doctor"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/observe"
	"github.com/medivhc/nexus-go/internal/platform"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/routing"
	"github.com/medivhc/nexus-go/internal/share"
	"github.com/medivhc/nexus-go/internal/transport"
	"github.com/medivhc/nexus-go/internal/upgrade"
	"github.com/medivhc/nexus-go/internal/vault"
	"github.com/medivhc/nexus-go/internal/webnode"
)

func init() { Register("daemon", cmdDaemon) }

const daemonUsage = `usage: nexus daemon [--listen :4433] [--socks-port 1080] [--http-port 8080] [--internal-port 18081] [--upstream-socks5 host:port] [--policy-file path] [--tun on|off]

Start the daemon: listen for QUIC connections and serve the network.

  --listen <addr>         listen address (default :4433 when nothing
                          was recorded at init/join time; without this
                          flag the daemon inherits the recorded address)
  --socks-port <port>     unified entry SOCKS5+HTTP mixed port (default 1080)
  --http-port <port>      unified entry HTTP proxy port (default 8080)
  --internal-port <port>  internal SOCKS5 hand-off port (default 18081, reserved)
  --upstream-socks5 <hp>  upstream SOCKS5 for public UDP / via rules (R111)
  --policy-file <path>    JSON policy bundle (rules + exits + constraints) applied at start (R125)
  --tun <on|off>          TUN virtual interface (default on; Linux only, needs CAP_NET_ADMIN)
  --tun-name <name>       TUN interface name (default nexus0)

TUN (R43/R91, full node): with --tun on (the default) the daemon
brings up the nexus0 interface with this node's TUN address
(100.64.0.0/10, derived from its PeerID) and forwards UDP that
arrives through it — to the owning peer over a QUIC datagram when
the destination is another TUN address, or out this node's egress
otherwise. TUN is best-effort: when it cannot come up (no
privilege, unsupported platform, --tun off) the daemon logs the
reason loudly and keeps serving QUIC without TUN, and daemon.json
records tun_ok=false so nexus doctor says so instead of claiming
a TUN interface that does not exist.

Accepted streams are dispatched by kind byte: 0x01 control goes to the
control dispatcher (join, roster-sync, roster-notice by op byte; an
HTTP method start goes to the M3 Connect control plane instead, and
only roster members that are not revoked reach it — a stranger that
completes the QUIC handshake is refused before any RPC is served;
join by op byte stays open to non-members, gated by the join code),
0x02 terminal goes to the M4 terminal dispatcher (persistent sessions,
roster members only, revoked peers refused before any frame is read),
0x03 service goes to the M5 service dispatcher (published services,
roster members only), 0x05 relay goes to the relay forwarder (roster
members only). Other stream kinds are closed: their owners (file
0x04) land in later iterations.

Unified entry (M5): the daemon also serves the loopback entry —
SOCKS5 :1080 + HTTP proxy :8080 (mihomo embedded, bound to 127.0.0.1
only; ports configurable with the flags above). .internal names resolve
inside the network and never reach public DNS. If the entry fails to
start (e.g. the ports are taken), the daemon keeps serving QUIC +
roster sync and logs the failure loudly instead of dying — and
daemon.json records entry_ok=false with the error, so the failure is
visible instead of a daemon that claims to listen (遗留 22). The
internal hand-off port 18081 is reserved (B8): it can never be a
published service or an entry port, and the publish health probe
refuses it outright.

Rules (M5, I4): "nexus route set" writes rules to rules.json and the
entry reloads mihomo live; --policy-file applies a whole bundle at
start. A rule that names a device exit (exit:<device>) blocks instead
of drifting — the exit-forward protocol is I5.

Roster sync (I2 Phase 1): a member daemon pulls the roster from the
manager on start, every 5 minutes, and whenever the manager notifies
it of a change or connects to it; nexus devices --refresh pulls
manually. On the manager the daemon also watches the roster version
and best-effort notifies members after a change (revoke included).
When the manager cannot be reached the last known roster is kept and
the failure is logged, never silently treated as current.

While running, the daemon writes ~/.nexus/daemon.json (pid, version,
listen address) so nexus doctor can verify it is alive; the file is
removed on graceful shutdown. SIGINT / SIGTERM shut the daemon down
gracefully. Stop it with "kill -TERM <pid>" using the pid in
daemon.json — never "pkill -f" over SSH: pkill matches argv, and the
daemon's home dir lives in its environment, not argv, so a pattern
built from the test/home name matches only the invoking shell, kills
the session, and leaves the daemon running (I5 wave B fix, minor 6).

R158 loopback token (I3): the daemon generates a fresh token on every
start, writes it 0600 to ~/.nexus/control-token, and deletes it on
graceful shutdown. The loopback control plane requires the token
(header X-Nexus-Loopback-Token); the QUIC face does not use it. The
token is never logged. Local callers (nexus CLI, nexus ui) read the
file and send the header automatically.
`

// joinCodeVerifier adapts identity.FileStore's Check/ConsumeJoinCode to
// the relay.JoinCodeVerifier interface (method names differ).
type joinCodeVerifier struct {
	s *identity.FileStore
}

func (v joinCodeVerifier) CheckCode(code string) error {
	return v.s.CheckJoinCode(code)
}

func (v joinCodeVerifier) ConsumeCode(code string) error {
	return v.s.ConsumeJoinCode(code)
}

// daemonStatus is the ~/.nexus/daemon.json file this daemon writes while
// it runs. Format is owned by internal/doctor (see its package doc).
// EntryOK/EntryError record the unified entry's start outcome
// (遗留 22): a daemon whose entry failed to bind must not look like
// one that is listening. Tun* records the TUN interface's start
// outcome (R43/R149): TunOK nil means TUN was not reported (never
// happens for this daemon — it always reports), false means TUN is
// down with the reason in TunError. Controller* records the mihomo
// external-controller's start outcome (I5-D6, M7 note): ControllerOK
// nil means no controller was configured, true means it answered
// /version after Parse, false means it did not, with the reason in
// ControllerError. It is deliberately separate from EntryOK: the
// controller is the diagnosis API, not the unified entry
// (SOCKS5+HTTP), so a dead controller never flips entry_ok.
type daemonStatus struct {
	PID             int    `json:"pid"`
	Version         string `json:"version"`
	StartedAtUnix   int64  `json:"started_at_unix"`
	ListenAddr      string `json:"listen_addr"`
	ControlAddr     string `json:"control_addr"`
	EntryOK         bool   `json:"entry_ok"`
	EntryError      string `json:"entry_error,omitempty"`
	ControllerOK    *bool  `json:"controller_ok,omitempty"`
	ControllerError string `json:"controller_error,omitempty"`
	ControllerAddr  string `json:"controller_addr,omitempty"`
	TunName         string `json:"tun_name,omitempty"`
	TunAddr         string `json:"tun_addr,omitempty"`
	TunOK           *bool  `json:"tun_ok,omitempty"`
	TunError        string `json:"tun_error,omitempty"`
	// ArgsSummary is the redacted start command (R154): the flags
	// this daemon started with, with secrets and tokens scrubbed
	// (observe.Redact plus URL-userinfo stripping — a SOCKS5 URL
	// can carry credentials). Never the raw argv: daemon.json is
	// 0644. The exact argv, for the upgrade watcher's re-exec path,
	// lives separately in daemon-argv.json (0600).
	ArgsSummary string `json:"args_summary,omitempty"`
	// BinarySHA256 is the first 16 hex chars of the live binary's
	// SHA-256 at start (R154): a reader that hashes the binary on
	// disk and finds a different value knows the binary was
	// replaced under this running daemon — "待重启生效".
	BinarySHA256 string `json:"binary_sha256,omitempty"`
}

// daemonTUNStatus is the TUN half of daemonStatus, built by
// cmdDaemon before writeDaemonStatus runs.
type daemonTUNStatus struct {
	Name  string
	Addr  string
	OK    *bool
	Error string
}

// daemonControllerStatus is the external-controller half of
// daemonStatus (I5-D6, M7 note), built by cmdDaemon from
// Entry.ControllerStatus after entry.Start.
type daemonControllerStatus struct {
	OK    *bool
	Error string
	Addr  string
}

func boolPtr(b bool) *bool { return &b }

// redactStartupArgs renders the daemon's start command for
// daemon.json (R154): the argv joined, with secrets scrubbed.
// observe.Redact handles token-ish key=value pairs; on top of it
// any URL userinfo (user:pass@ in a SOCKS5 URL) is stripped, since
// a flag value is not a key=value pair and Redact would not see it.
// The result must never contain a secret: daemon.json is 0644.
func redactStartupArgs(args []string) string {
	scrubbed := make([]string, len(args))
	for i, a := range args {
		if idx := strings.Index(a, "://"); idx >= 0 {
			if at := strings.Index(a[idx+3:], "@"); at >= 0 {
				a = a[:idx+3] + a[idx+3+at+1:]
			}
		}
		scrubbed[i] = a
	}
	return observe.Redact(strings.Join(scrubbed, " "))
}

// binarySHA256Prefix returns the first 16 hex characters of the
// running binary's SHA-256 (R154), or "" when the binary cannot be
// read. The full hash is unnecessary: 64 bits is plenty to detect
// "the binary on disk is not the one this daemon started from".
func binarySHA256Prefix() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	f, err := os.Open(exe)
	if err != nil {
		return ""
	}
	defer f.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return ""
	}
	return hex.EncodeToString(sum.Sum(nil))[:16]
}

// writeDaemonArgv records the daemon's exact start argv in
// daemon-argv.json (0600) for the upgrade watcher's re-exec path
// (R67): a foreground daemon restarted after a swap must come back
// with the same flags. The file is written on every daemon start
// and survives shutdown — the watcher reads it after this process
// has exited, so removing it would leave the watcher with no argv
// at all. It holds the raw argv (a flag value could carry
// credentials), so it is never 0644 and never printed.
func writeDaemonArgv(dir string) (string, error) {
	data, err := json.Marshal(struct {
		Argv []string `json:"argv"`
	}{Argv: os.Args})
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "daemon-argv.json")
	// Atomic write (tmp + rename, like upgrade.json): the watcher
	// reads this file after the daemon exits, and must never see
	// a torn write.
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", err
	}
	return path, nil
}

func writeDaemonStatus(dir, listenAddr, controlAddr string, entryOK bool, entryErr string, tun daemonTUNStatus, controller daemonControllerStatus) (string, error) {
	st := daemonStatus{
		PID:             os.Getpid(),
		Version:         version,
		StartedAtUnix:   time.Now().Unix(),
		ListenAddr:      listenAddr,
		ControlAddr:     controlAddr,
		EntryOK:         entryOK,
		EntryError:      entryErr,
		ControllerOK:    controller.OK,
		ControllerError: controller.Error,
		ControllerAddr:  controller.Addr,
		TunName:         tun.Name,
		TunAddr:         tun.Addr,
		TunOK:           tun.OK,
		TunError:        tun.Error,
		ArgsSummary:     redactStartupArgs(os.Args),
		BinarySHA256:    binarySHA256Prefix(),
	}
	data, err := json.Marshal(st)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "daemon.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// webServiceInfo converts a core.Service to the web plane's shape
// (I5-C2): same fields plus the R159 group, which the frozen proto
// Service message cannot carry.
func webServiceInfo(s core.Service) webnode.ServiceInfo {
	return webnode.ServiceInfo{
		Name:   s.Name,
		Device: string(s.Device),
		Proto:  s.Proto,
		Port:   s.Port,
		Health: string(s.Health),
		Group:  s.Group,
	}
}

func cmdDaemon(args []string) error {
	if hasHelp(args) {
		fmt.Print(daemonUsage)
		return nil
	}
	_, flags, err := parseMixedArgs(args)
	if err != nil {
		return err
	}
	if err := checkFlags(flags, "listen", "socks-port", "http-port", "internal-port", "upstream-socks5", "policy-file", "tun", "tun-name"); err != nil {
		return err
	}
	// N-1 (scheme A): without --listen the daemon inherits the
	// listen address recorded at init/join time (listen.json, or
	// the roster's own entry for stores that predate it), or the
	// last address it successfully listened on — never silently
	// the :4433 default, which would strand a printed join code
	// whose --via points at the configured port.
	addr, err := resolveDaemonListen(flags["listen"])
	if err != nil {
		return err
	}
	entryCfg := routing.DefaultEntryConfig()
	if v := flags["socks-port"]; v != "" {
		if n, err := parsePortFlag("socks-port", v); err != nil {
			return err
		} else {
			entryCfg.MixedPort = n
		}
	}
	if v := flags["http-port"]; v != "" {
		if n, err := parsePortFlag("http-port", v); err != nil {
			return err
		} else {
			entryCfg.HTTPPort = n
		}
	}
	if v := flags["internal-port"]; v != "" {
		if n, err := parsePortFlag("internal-port", v); err != nil {
			return err
		} else {
			entryCfg.InternalSOCKS = n
		}
	}
	if v := flags["upstream-socks5"]; v != "" {
		entryCfg.UpstreamSOCKS5 = v
	}
	if err := entryCfg.Validate(); err != nil {
		return err
	}
	policyFilePath := flags["policy-file"]

	// --tun on|off (default on): "off" disables the TUN interface
	// outright; anything else means on (an invalid value is a
	// usage error, not a silent default).
	tunOff := false
	switch v := flags["tun"]; v {
	case "", "on", "true", "1":
	case "off", "false", "0":
		tunOff = true
	default:
		return fmt.Errorf("bad --tun %q: want on or off", v)
	}
	// --tun-name (default nexus0): the interface name. Two
	// daemons on one host (dev / test setups) need distinct
	// names, or the second Start fails on the taken name.
	tunName := flags["tun-name"]
	if tunName == "" {
		tunName = routing.TUNInterfaceName
	}
	if len(tunName) >= 16 {
		return fmt.Errorf("bad --tun-name %q: interface names are at most 15 bytes", tunName)
	}

	opts := daemonOpts{
		listen:     addr,
		entryCfg:   entryCfg,
		policyFile: policyFilePath,
		tunOff:     tunOff,
		tunName:    tunName,
	}
	// R146 (I5 wave B fix): when the SCM starts this binary as a
	// Windows service, the service handler owns the lifecycle —
	// the daemon runs under the Service Control Manager, not a
	// login session, and stops on Stop/Shutdown instead of console
	// signals (there is no console). Anywhere else the daemon runs
	// in the foreground as before.
	if platform.IsServiceProcess() {
		return runDaemonService(opts)
	}
	return runDaemonCore(opts, nil)
}

// daemonOpts is the parsed `nexus daemon` configuration, shared by
// the foreground path and the Windows service path (R146).
type daemonOpts struct {
	listen     netip.AddrPort
	entryCfg   routing.EntryConfig
	policyFile string
	tunOff     bool
	tunName    string
}

// runDaemonCore starts the daemon and serves until ctx is done.
// stop is nil in the foreground path (SIGINT/SIGTERM own shutdown);
// in service mode the Windows service handler closes it on
// Stop/Shutdown instead (there are no console signals under SCM).
func runDaemonCore(opts daemonOpts, stop <-chan struct{}) error {
	// ECN off, process-wide, before any QUIC socket exists (I5 D1).
	//
	// quic-go v0.54.0 reads QUIC_GO_DISABLE_ECN per socket, at wrap
	// time (sys_conn_oob.go newConn -> isECNEnabled), and a
	// connection fixes enableECN once, at creation, from its first
	// socket's capabilities — but switchToNewPath never re-checks
	// it for the new path's socket. If the sockets disagree, the
	// first ECT-marked data packet after a migration panics the
	// whole daemon (oobConn.WritePacket: "tried to send an
	// ECN-marked packet although ECN is disabled", in
	// switchToNewPath's send-queue goroutine — unrecoverable).
	//
	// The sockets DO disagree in this daemon, deterministically:
	// mihomo's default config sets experimental
	// quic-go-disable-ecn: true (metacubex/mihomo config.go
	// RawExperimental, citing quic-go#4178), and its ApplyConfig
	// calls os.Setenv("QUIC_GO_DISABLE_ECN", "true") at mihomo
	// init — AFTER the daemon has already created its first QUIC
	// sockets (transport init / Listen), which therefore get
	// ECN on, while every socket created later (including every
	// migration socket from transport.Migrator) gets ECN off.
	// Live-caught 2026-12-10 (NU, two-netns test): migration
	// itself succeeded ("migrated session ... to 10.201.0.3:47945")
	// and the next data packet crashed the daemon; with the flag
	// set from process start the same migration succeeds and the
	// session survives. Upgrading quic-go does not help (v0.66.0
	// has the same panic site and the same switchToNewPath).
	//
	// Setting the flag here, first, makes every socket in the
	// daemon agree (ECN off) — and mihomo's later Setenv(true) is
	// then a no-op, so mihomo's own behaviour is unchanged. The
	// cost is no ECN marking on nexus QUIC paths; on mesh/VPN
	// links that is negligible next to a daemon crash on the
	// first egress change. Do not move this below any transport
	// or listener creation: the flag is read per socket, so a
	// socket wrapped before this line would silently reintroduce
	// the split.
	_ = os.Setenv("QUIC_GO_DISABLE_ECN", "true")

	addr := opts.listen
	entryCfg := opts.entryCfg
	policyFilePath := opts.policyFile
	tunOff := opts.tunOff
	tunName := opts.tunName

	store, err := identity.DefaultStore()
	if err != nil {
		return err
	}
	self, selfPriv := store.Self()
	// The daemon needs the root public key (roster verification), not
	// the private half: Root() fails with ErrNotManagingDevice on a
	// joined member device, so check RootPublic() here. (Live-test
	// catch, 2026-12-09: the first version refused to start on any
	// non-managing device.)
	if _, err := store.RootPublic(); err != nil {
		return fmt.Errorf("state holds no root key; run `nexus init <name>` or `nexus join <code>` first")
	}
	deviceName := deviceNameFromRoster(store, self)
	dir, err := identity.DefaultDir()
	if err != nil {
		return err
	}
	// M12: one observer for the whole daemon — transport, relay
	// pool, terminal manager and routing engine all report to it
	// (see internal/observe). A sink failure falls back to
	// memory-only recording; the daemon never fails to start over it.
	obs, closeObs := newObserver(dir)
	defer closeObs()
	// R148: this machine's stable id, advertised in the handshake
	// and in the roster entry. Best-effort: a platform that cannot
	// provide one reports an empty id ("unknown machine"), never a
	// daemon that refuses to start. (No log line here: the shared
	// redacting logger is created below; the empty id is visible
	// in `nexus devices`.)
	machineID, _ := platform.MachineID()
	selfDesc := relay.SelfDesc{
		Version:   version,
		Caps:      relay.DefaultCaps(),
		MachineID: machineID,
	}
	tr, err := transport.New(transport.Options{
		Credentials: store.Credentials(),
		DeviceName:  deviceName,
		MachineID:   machineID,
		Observe:     obs,
		// Handshake-layer revocation (I4, legacy 5): a revoked
		// peer's QUIC handshake is refused outright, so no TLS
		// session is established. FileStore.IsRevoked is a local
		// roster read under the store mutex — cheap enough to run
		// inside the handshake.
		Revoked: store.IsRevoked,
	})
	if err != nil {
		return fmt.Errorf("build transport: %w", err)
	}
	if err := tr.Listen(addr); err != nil {
		return err
	}

	// The shared logger redacts secrets/tokens on every line (M12):
	// every module that logs through it is covered by the one rule.
	// A service has no console, so in service mode the log goes to
	// <home>/daemon.log instead of stderr (R146); if that file
	// cannot be opened the daemon still starts (stderr is
	// discarded by the SCM, but a logging failure must not fail
	// the service).
	logOut := io.Writer(os.Stderr)
	if stop != nil {
		if f, err := os.OpenFile(filepath.Join(dir, "daemon.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			defer f.Close()
			logOut = f
		}
	}
	logger := observe.NewLogger(log.New(logOut, "nexus: ", log.LstdFlags))
	// N-1 (scheme A): record the address this daemon actually
	// listens on, so the next bare `nexus daemon` — and the
	// Windows service, which starts it with no flags — inherits
	// it. A failure only warns: the roster re-advertise below
	// still records the address, and a daemon must not fail to
	// start over its own config record.
	if err := writeConfiguredListenAddr(dir, addr); err != nil {
		logger.Printf("listen config: could not record listen address %s: %v (next bare start falls back to the roster/default)", addr, err)
	}
	adapted := relay.AdaptTransport(tr)
	srv := &relay.Server{
		Transport: adapted,
		Store:     store,
		Verifier:  joinCodeVerifier{store},
		Self:      self,
		Logger:    logger,
	}
	// R126 distribution (fix-i4-review1): the manager serves the
	// signed connection config it holds, read fresh from disk per
	// request, so `nexus connconfig issue` takes effect without a
	// daemon restart. Members serve nothing (no file on disk).
	// The read-error log is deduplicated with the poller's (N4):
	// a corrupt file would otherwise log once per member pull.
	connConfigLog := &connConfigErrorLog{}
	srv.ConnConfig = func() *relay.SignedConnectionConfig {
		signed, err := relay.LoadSignedConnConfig(dir)
		if err != nil {
			connConfigLog.logReadError(logger, err)
			return nil
		}
		connConfigLog.noteReadOK(logger)
		return signed
	}
	pool := relay.NewPool(adapted, store, self)
	pool.Observe = obs
	// R126: apply the persisted connection config at startup — the
	// file the syncer wrote on receipt, or the manager's last
	// issued one — so the policy is in force before the first pull.
	if signed, err := relay.LoadSignedConnConfig(dir); err != nil {
		logger.Printf("connection config: read %s: %v (starting with the default policy)", relay.ConnConfigFileName, err)
	} else if signed != nil {
		if err := pool.ApplyConnectionConfig(*signed); err != nil {
			logger.Printf("connection config: apply v%d failed: %v (starting with the default policy)", signed.Config.Version, err)
		} else {
			logger.Printf("connection config: applied v%d (%d relay(s) allowed, transit=%v, max-hops=%d)", signed.Config.Version, len(signed.Config.Relays), signed.Config.TransitAllowed, signed.Config.MaxHopsEffective())
		}
	}
	// Re-advertise the listen addresses (I4 m5-rules, the
	// :4433/:14533 fix): init/join recorded the --listen flag
	// (default :4433), and a daemon started on another port would
	// otherwise leave the roster lying forever — every cross-device
	// dial goes to the recorded port, not the listening one. The
	// manager rewrites its own entry (re-signed, version bumped);
	// a member announces to the manager (op 0x0A self-description,
	// falling back to op 0x09 addresses-only on an older manager),
	// which re-signs it. A failed announce is logged, not fatal: the syncer
	// retries it after each successful pull while the roster still
	// shows stale addresses for this device.
	advertised := parseAddrStrings(localAddrs(int(addr.Port())))
	if changed, version, err := relay.RefreshOwnEntry(store, self, advertised, selfDesc); err != nil {
		logger.Printf("roster: re-advertise own listen addresses failed: %v (roster keeps the recorded addresses)", err)
	} else if changed {
		logger.Printf("roster: re-advertised listen addresses %v (roster version %d)", advertised, version)
	} else if _, err := store.Root(); err != nil {
		// Member (no root key): announce to the manager.
		if rec, merr := store.Manager(); merr == nil && rec.Peer != self {
			actx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			version, selfApplied, aerr := relay.AnnounceSelfOrAddrs(actx, adapted, pool, rec.Peer, relay.ResolveManagerAddrs(store, rec), advertised, selfDesc, self, selfPriv)
			cancel()
			if aerr != nil {
				logger.Printf("roster: announce listen addresses to manager failed: %v (will retry after the next roster pull)", aerr)
			} else if selfApplied {
				logger.Printf("roster: manager updated our self-description (roster version %d)", version)
			} else {
				logger.Printf("roster: manager updated our listen addresses (roster version %d)", version)
			}
		}
	}
	// The control plane (Connect services over loopback + QUIC 0x01)
	// is wired after the engine below: all four services register
	// on one mux before ListenLoopback starts serving, so no
	// registration races with a live server.

	// Roster sync (I2 Phase 1): the syncer pulls from the recorded
	// manager; the watcher pushes notices from the manager. The
	// server reports manager connections and roster notices back to
	// the syncer as pull triggers, and newly revoked peers lose their
	// live connections through TerminatePeers.
	// M4 (terminal): the session manager. Sessions live in the
	// daemon (see internal/terminal/doc.go); the CLI only reaches
	// them through the control plane. Load errors are logged, not
	// fatal: a corrupt sessions file must not keep the daemon (and
	// the whole network) down. The Manager refuses to overwrite a
	// file it failed to load (Save returns an error while
	// loadFailed), so the operator sees the error, fixes or moves
	// the file, and restarts; nothing is silently dropped.
	termMgr := newTerminalManager(dir, store, tr, pool, self, deviceName)
	termMgr.Observe = obs
	// The migration loop (internal/terminal/migrate.go) reports its
	// decisions — address change seen, migration attempted/succeeded/
	// failed — through Manager.logf, which is a no-op unless Logger
	// is set. Without this line a migration is invisible in
	// production: the session either survives or it does not, and
	// the daemon log says nothing about which path it took. (I5 D1)
	termMgr.Logger = logger
	if err := termMgr.Load(); err != nil {
		logger.Printf("terminal: load sessions: %v (starting with no sessions)", err)
	}
	srv.OnTerminalStream = func(ctx context.Context, peer core.PeerID, s relay.Stream) {
		termMgr.ServeStream(ctx, peer, terminalStreamAdapter{s})
	}
	// The control plane registers the same manager below
	// (control.NewTerminalService(termMgr)) — one Manager, one
	// session set, whether the call arrives over loopback Connect
	// or over a QUIC 0x02 stream.
	//
	// Revocation ends both the connection and the session: the
	// relay kills live streams (TerminatePeers) and the terminal
	// manager kills local session processes owned by the peer and
	// marks its remote refs dead. It cannot kill a process on the
	// revoked peer itself; that side refuses the next attach.
	terminateRevoked := func(peers []core.PeerID) {
		srv.TerminatePeers(peers)
		for _, p := range peers {
			termMgr.TerminatePeer(p)
		}
	}
	syncer := &relay.Syncer{
		Transport: adapted,
		Store:     store,
		Pool:      pool,
		Self:      self,
		// Re-advertise retry (see above): after each successful
		// pull the syncer announces the listen addresses again
		// while the roster still shows stale ones for this device.
		AdvertiseAddrs: advertised,
		SelfDesc:       selfDesc,
		SelfKey:        selfPriv,
		Logger:         logger,
		OnRevoked:      terminateRevoked,
		// R126: persist a received connection config to disk — the
		// file the next daemon start loads before the first pull,
		// and the file this daemon's own poller re-reads.
		OnConnectionConfig: func(signed relay.SignedConnectionConfig) {
			if err := relay.SaveSignedConnConfig(dir, signed); err != nil {
				logger.Printf("connection config: persist v%d failed: %v", signed.Config.Version, err)
				return
			}
			logger.Printf("connection config: persisted v%d", signed.Config.Version)
		},
		OnStatus: func(st relay.SyncStatus) {
			if err := writeSyncStatus(dir, st); err != nil {
				logger.Printf("write sync status: %v", err)
			}
		},
	}
	// M8 (Vault, I4): the local encrypted store + the syncer that
	// carries secrets to the owner's other devices over their control
	// planes (control.DialPeer). A local Put pushes out through the
	// VaultService OnPut hook (registered with the control plane
	// below); a roster change triggers a pull via OnRosterNotice.
	// A vault that cannot initialise fails the daemon start: a
	// state directory that cannot hold a key cannot hold daemon
	// state either, so failing fast with a clear error beats
	// serving a network whose Vault silently answers nothing.
	vaultStore, err := vault.New(dir)
	if err != nil {
		return fmt.Errorf("vault: %w", err)
	}
	// Versioned writes (I5-E1, M1): local puts stamp their version
	// with this node's PeerID as the origin.
	vaultStore.Self = self
	vaultSyncer := &vault.Syncer{
		Store:  store,
		Vault:  vaultStore,
		Self:   self,
		Logger: logger,
		DialPeer: func(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (vault.RemoteVault, func(), error) {
			c, closeFn, err := control.DialPeer(ctx, adapted, peer, addrs)
			if err != nil {
				return nil, nil, err
			}
			return c.RemoteVault(), closeFn, nil
		},
	}
	if rec, err := store.Manager(); err == nil {
		srv.ManagerPeer = rec.Peer
	}
	srv.OnManagerConn = syncer.Trigger
	srv.OnRosterNotice = func(version uint64) {
		syncer.Trigger()
		vaultSyncer.Trigger()
	}
	watcher := &relay.RosterWatcher{
		Transport: adapted,
		Store:     store,
		Self:      self,
		Terminate: terminateRevoked,
		// Primary revocation push (I4, legacy 6): broadcast each new
		// version to live control-channel subscribers; the watcher
		// still dials out op 0x03 notices for unsubscribed members.
		Broadcast: srv.Broadcast,
		Logger:    logger,
	}

	// M5 (I4): routing engine + service dispatcher + unified entry.
	// The engine owns the published-service registry and name
	// resolution; the dispatcher serves inbound 0x03 service streams
	// (direct and relayed); the entry serves SOCKS5 + HTTP on
	// loopback only, with ports from the daemon flags. The entry is
	// best-effort: if its ports are taken it logs loudly and the
	// daemon keeps serving QUIC — but daemon.json records
	// entry_ok=false, so nothing claims to listen that does not
	// (遗留 22). Remote service queries (ListAllServices / remote
	// Resolve) go over the QUIC control plane via remoteServiceLister.
	engine := routing.NewEngine(dir, store, self, routing.NewRelayDialer(adapted, pool))
	engine.Logger = logger
	engine.Observe = obs
	engine.RemoteLister = &remoteServiceLister{store: store, dialer: routing.NewRelayDialer(adapted, pool)}
	if policyFilePath != "" {
		pf, err := loadPolicyFile(policyFilePath)
		if err != nil {
			return err
		}
		if _, err := engine.ApplyPolicyBundle(pf.Rules, pf.Exits, pf.Policy); err != nil {
			return fmt.Errorf("apply policy file %s: %w", policyFilePath, err)
		}
		logger.Printf("policy file %s applied (%d rules, %d exits)", policyFilePath, len(pf.Rules), len(pf.Exits))
	}
	dispatcher := &routing.ServiceDispatcher{Engine: engine, Logger: logger}
	srv.ServiceHandler = dispatcher.Handle

	// TUN (R43/R91, full node): bring up the TUN interface and
	// wire inbound QUIC datagrams to the manager. Best-effort,
	// like the entry: a failure is logged loudly and recorded in
	// daemon.json (tun_ok=false), and the daemon keeps serving
	// QUIC without TUN. The DatagramHandler is wired only after
	// Start succeeds, so a manager without a live device never
	// accepts mesh datagrams; Stop runs on shutdown via the
	// defer below.
	var tunStatus daemonTUNStatus
	switch {
	case tunOff:
		tunStatus = daemonTUNStatus{OK: boolPtr(false), Error: "TUN disabled with --tun off"}
	case !routing.TUNSupported():
		tunStatus = daemonTUNStatus{OK: boolPtr(false), Error: "TUN is not supported on this platform (macOS needs a Network Extension, Windows needs a wintun driver install; see R146)"}
	default:
		tunMgr := routing.NewTUNManager(engine, routing.TUNConfig{Name: tunName, Logger: logger})
		if err := tunMgr.Start(); err != nil {
			logger.Printf("tun: interface did not come up: %v (daemon keeps serving QUIC without TUN)", err)
			tunStatus = daemonTUNStatus{OK: boolPtr(false), Error: err.Error()}
		} else {
			// Wire the handler only on a live device: a
			// manager without a TUN interface must not accept
			// mesh datagrams it cannot inject or answer.
			srv.DatagramHandler = tunMgr.HandleDatagram
			defer tunMgr.Stop()
			tunStatus = daemonTUNStatus{Name: tunMgr.InterfaceName(), Addr: tunMgr.SelfAddr().String(), OK: boolPtr(true)}
			logger.Printf("tun: interface %s up (%s, mtu %d)", tunMgr.InterfaceName(), tunMgr.SelfAddr(), routing.TUNMTU)
		}
	}

	entry := routing.NewEntry(engine, entryCfg)
	// Rule changes (SetRule / policy apply / rollback) reload the
	// mihomo entry live; a failed reload is logged loudly, never
	// silently swallowed.
	engine.OnRulesChanged = func(rules []routing.Rule) {
		if err := entry.Reload(rules); err != nil {
			logger.Printf("mihomo rule reload failed: %v (previous rules still in effect)", err)
		}
	}
	entryOK, entryErr := true, ""
	if err := entry.Start(); err != nil {
		entryOK, entryErr = false, err.Error()
		logger.Printf("unified entry (SOCKS5 :%d / HTTP :%d) failed to start: %v", entryCfg.MixedPort, entryCfg.HTTPPort, err)
	} else {
		defer entry.Stop()
		logger.Printf("unified entry listening on 127.0.0.1:%d (SOCKS5) and 127.0.0.1:%d (HTTP)", entryCfg.MixedPort, entryCfg.HTTPPort)
	}
	// External-controller (I5-D6, M7 note): recorded in daemon.json
	// (controller_ok) whether or not the entry came up. A dead
	// controller is logged loudly — it used to be visible only in
	// mihomo's own log — but it never flips entry_ok: the entry
	// (SOCKS5+HTTP) and the diagnosis API are different things.
	controllerOK, controllerErr := entry.ControllerStatus()
	controllerStatus := daemonControllerStatus{OK: controllerOK, Error: controllerErr, Addr: entryCfg.ExternalController}
	if controllerOK != nil && !*controllerOK {
		logger.Printf("mihomo external-controller (%s) is down: %s (diagnosis API unavailable; entry unaffected)", entryCfg.ExternalController, controllerErr)
	}

	// Control plane (I2 integration): one Connect handler serves the
	// loopback listener (CLI/Web, via control.DialLocal) and, via
	// relay.Server.ControlHTTP, QUIC 0x01 control streams from network
	// peers. All five I2/I3 services register here, on the mux M3 built,
	// with the managers M4/M5 built — nothing is built twice.
	// ListenLoopback picks a free loopback port; the actual address
	// goes into daemon.json's control_addr.
	//
	// R158 (I3): the loopback listener requires a token that only this
	// daemon run knows. Generate it fresh, write it 0600 for the
	// local CLI / nexus ui to read, and delete it when the daemon
	// stops (defer runs on every return path below, including
	// start-up failures after this point). The token value is never
	// logged. The QUIC face never sees it.
	token, err := control.GenerateLoopbackToken()
	if err != nil {
		return err
	}
	if err := control.WriteLoopbackToken(dir, token); err != nil {
		return err
	}
	defer control.RemoveLoopbackToken(dir)
	// R67: the upgrade shutdown trigger. The UpgradeService calls
	// requestUpgradeShutdown after staging and spawning the
	// watcher; the goroutine by the signal handling below turns it
	// into the same graceful shutdown a SIGTERM performs, so the
	// watcher can swap the binary once this process has exited.
	upgradeShutdown := make(chan struct{})
	var upgradeShutdownOnce sync.Once
	requestUpgradeShutdown := func() {
		upgradeShutdownOnce.Do(func() { close(upgradeShutdown) })
	}
	ctrlSrv := control.New()
	ctrlSrv.SetLoopbackToken(token)
	ctrlSrv.RegisterNode(control.NewNodeService(store).WithMachineID(machineID).WithJoiner(adapted, pool, self, deviceName, localAddrs(int(addr.Port()))))
	ctrlSrv.RegisterTerminal(control.NewTerminalService(termMgr))
	ctrlSrv.RegisterDirectory(control.NewDirectoryService(engine))
	ctrlSrv.RegisterRouting(control.NewRoutingService(engine).WithPaths(adapted, pool, store))
	doctorRunner, err := doctor.NewRunner(doctor.Options{
		HomeDir:   dir,
		Store:     store,
		Transport: tr,
	})
	if err != nil {
		return fmt.Errorf("doctor runner: %w", err)
	}
	ctrlSrv.RegisterDoctor(control.NewDoctorService(doctorRunner,
		// P4 (M12): remote diagnosis dials a roster peer over the
		// same adapted transport and relay pool the daemon already
		// uses, resolving the peer against this daemon's roster.
		control.WithRemoteDoctor(control.NewRemoteDoctorDialer(adapted, pool, store))))
	// M8 (Vault, I4): the VaultService serves the local store; its
	// OnPut hook pushes each stored secret to the owner's other
	// devices (best-effort, in its own goroutine — a slow or offline
	// peer must never stall the PutSecret response; the peer's
	// periodic pull is the backstop).
	vaultSvc := control.NewVaultService(vaultStore)
	// OnPut push gate (I5-D2, M-1): at most one push round per secret
	// name per second, with a trailing round for events that arrived
	// mid-round — the bound that stops any OnPut-class trigger from
	// fanning out without limit (the change-gate broke the one known
	// echo; the gate bounds the whole class). Fire never blocks the
	// PutSecret response: the gate owns the push goroutine.
	pushGate := vault.NewPushGate(vault.DefaultPushGateWindow, func(name string) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		// PushSecretWithRetry (M-1): bounded exponential
		// backoff, never a hot retry — a failing peer backs
		// off per attempt and the call gives up after 5
		// rounds, leaving the peer's periodic pull as the
		// backstop.
		if err := vaultSyncer.PushSecretWithRetry(ctx, name); err != nil {
			logger.Printf("vault: push secret to peers failed: %v", err)
		}
	})
	vaultSvc.OnPut = func(name string) { pushGate.Fire(name) }
	ctrlSrv.RegisterVault(vaultSvc)
	// M9 (I4): the agent runtime. The Runner executes tasks on this
	// daemon (terminal_exec via the terminal Manager, service_query
	// via the routing Engine); its question store is the ask_human
	// mailbox. Tasks from a previous daemon run are reconciled by
	// NewRunner (a "running" record becomes failed, honestly).
	agentDir := filepath.Join(dir, "agent")
	agentQuestions := agent.NewQuestionStore(filepath.Join(agentDir, "questions"))
	agentQuestions.Logger = logger
	// m8 push (I5 C1): the asking daemon dials every roster member
	// and delivers the question over the control plane
	// (NotifyQuestion), the same dial-out shape as the vault push
	// above — best-effort, in a goroutine, never stalling Ask.
	// A member that is offline learns nothing new; its periodic
	// ListQuestions (or a re-ask) is the backstop. The question
	// stays data-only: it asks, it never authorises.
	agentQuestions.Device = deviceName
	agentQuestions.OnAsk = func(q agent.Question) {
		go func() {
			roster, err := store.Roster()
			if err != nil {
				logger.Printf("ask_human: push: read roster: %v", err)
				return
			}
			for _, dev := range roster {
				if dev.PeerID == self {
					continue
				}
				dev := dev
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					c, closeFn, err := control.DialPeer(ctx, adapted, dev.PeerID, dev.Addrs)
					if err != nil {
						logger.Printf("ask_human: push to %s: %v", dev.Name, err)
						return
					}
					defer closeFn()
					_, err = c.Agent.NotifyQuestion(ctx, connect.NewRequest(&nexusv1.NotifyQuestionRequest{
						Question: &nexusv1.QuestionInfo{
							Id: q.ID, TaskId: q.TaskID, Question: q.Question,
							Kind: q.Kind, Options: q.Options, Status: "pending",
							CreatedAtUnix: q.CreatedAt, OriginDevice: deviceName,
						},
					}))
					if err != nil {
						logger.Printf("ask_human: push to %s: %v", dev.Name, err)
					}
				}()
			}
		}()
	}
	agentRunner, err := agent.NewRunner(agentDir, termMgr, engine, agentQuestions)
	if err != nil {
		return fmt.Errorf("agent runtime: %w", err)
	}
	agentRunner.Logger = logger
	agentSvc := control.NewAgentService(agentRunner, agentQuestions)
	// m8 push, answer leg (I5 C1): answering a question asked on
	// another device dials that device's daemon over the control
	// plane (same DialPeer shape as the vault push) and answers
	// where the waiter is listening. Best-effort dial errors are
	// the caller's verdict — no local fallback, which would
	// answer a question that does not exist here.
	agentSvc.RemoteAnswer = func(ctx context.Context, device, questionID, answer string) (string, error) {
		roster, err := store.Roster()
		if err != nil {
			return "", fmt.Errorf("agent: answer on %q: read roster: %w", device, err)
		}
		var dev core.Device
		found := false
		for _, d := range roster {
			if string(d.Name) == device {
				dev, found = d, true
				break
			}
		}
		if !found {
			return "", fmt.Errorf("agent: answer on %q: device is not in the roster", device)
		}
		dctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		c, closeFn, err := control.DialPeer(dctx, adapted, dev.PeerID, dev.Addrs)
		if err != nil {
			return "", fmt.Errorf("agent: answer on %q: dial: %w", device, err)
		}
		defer closeFn()
		resp, err := c.Agent.AnswerQuestion(dctx, connect.NewRequest(&nexusv1.AnswerQuestionRequest{
			QuestionId: questionID, Answer: answer,
		}))
		if err != nil {
			return "", err
		}
		return resp.Msg.GetNormalizedAnswer(), nil
	}
	ctrlSrv.RegisterAgent(agentSvc)
	// R67/R68 (I5 wave C3): the upgrade service. The manager owns
	// the state dir, the live binary path and the running version;
	// the fleet path reuses the daemon's transport, pool and roster.
	upgExe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate nexus binary for upgrades: %w", err)
	}
	upgMgr := &upgrade.Manager{Dir: dir, ExePath: upgExe, Version: version}
	upgMgr.Logger = logger
	ctrlSrv.RegisterUpgrade(control.NewUpgradeService(upgMgr).
		WithFleet(adapted, pool, store, self).
		WithShutdown(requestUpgradeShutdown).
		WithWatcher(func(target string, rollback bool) error {
			return spawnUpgradeWatcher(upgExe, dir, target, rollback)
		}))
	// Temporary shares (I5 C1, R73/R160/R161): the store lives under
	// the daemon dir (shares.json, 0600); the service resolves
	// targets through the routing engine and fans remote shares out
	// to the owning daemon over the QUIC control plane.
	shareStore, err := share.NewStore(filepath.Join(dir, "shares"), deviceName)
	if err != nil {
		return fmt.Errorf("shares: %w", err)
	}
	shareSvc := control.NewShareService(shareStore, engine, deviceName, self)
	shareSvc.Roster = func() ([]core.Device, error) { return store.Roster() }
	shareSvc.Remote = &remoteShareDialer{store: store, dialer: routing.NewRelayDialer(adapted, pool)}
	shareSvc.SessionExists = func(device, sessionID string) bool {
		if device == "" || device == deviceName {
			for _, s := range termMgr.List() {
				if s.ID == sessionID {
					return true
				}
			}
			return false
		}
		// Remote: unknown without dialing — accept the target and
		// fail at use time instead of refusing a live session.
		return true
	}
	ctrlSrv.RegisterShare(shareSvc)
	// Guest surface (I5 C1): browser guests reach shares and the
	// VNC websocket through the loopback listener without the R158
	// token — the share token IS the credential. The owner mode of
	// the VNC websocket takes the daemon's loopback token.
	ctrlSrv.SetGuestHandler(&control.GuestHandler{
		Shares:        shareSvc,
		Engine:        engine,
		LoopbackToken: func() string { return token },
		Logger:        logger,
	})
	// Web console (M10, I3 integration): the daemon serves the built
	// console at "/" on the loopback listener. Static files are not
	// token-gated (see control.Server.SetConsoleHandler); every API
	// call the console makes still carries the R158 token header.
	ctrlSrv.SetConsoleHandler(console.Handler())
	// Web-node plane (M10, I5-C2): browser sessions, passkeys and
	// the service proxy (internal/webnode). Loopback-only, mounted
	// at /web/* and /svc/* by control.Server; the QUIC bridge never
	// serves it. Adapters here are thin: the handler owns the HTTP
	// shape, the engine owns the facts.
	webHandler, err := webnode.New(webnode.Config{
		Dir:           dir,
		ValidLoopback: func(tok string) bool { return control.ValidLoopbackToken(token, tok) },
		ResolveService: func(ctx context.Context, name string) (webnode.ServiceInfo, error) {
			if !strings.Contains(name, ".internal") {
				svcs, err := engine.ListServices()
				if err != nil {
					return webnode.ServiceInfo{}, err
				}
				for _, s := range svcs {
					if short := strings.SplitN(s.Name, ".", 2)[0]; strings.EqualFold(short, name) {
						return webServiceInfo(s), nil
					}
				}
				return webnode.ServiceInfo{}, fmt.Errorf("no local service with short name %q", name)
			}
			res, err := engine.Resolve(name)
			if err != nil {
				return webnode.ServiceInfo{}, err
			}
			if res.Service.Port == 0 {
				return webnode.ServiceInfo{}, fmt.Errorf("service %q resolved but its device's registry did not answer, so no port is known", name)
			}
			return webServiceInfo(res.Service), nil
		},
		DialService: engine.DialService,
		ListLocalServices: func() ([]webnode.ServiceInfo, error) {
			svcs, err := engine.ListServices()
			if err != nil {
				return nil, err
			}
			out := make([]webnode.ServiceInfo, 0, len(svcs))
			for _, s := range svcs {
				out = append(out, webServiceInfo(s))
			}
			return out, nil
		},
		PublishService: func(ctx context.Context, svc webnode.ServiceInfo) (string, error) {
			name := svc.Name
			if parsed, ok := routing.ParseInternalName(name); ok {
				if parsed.Service == "" {
					return "", fmt.Errorf("bad name %q: it names a device, not a service", name)
				}
				name = parsed.Full
			} else if !strings.Contains(name, ".") {
				selfName := engine.SelfName()
				if selfName == "" {
					return "", errors.New("this device has no name in the roster yet; run `nexus init <name>` or `nexus join <code>` first")
				}
				name = strings.ToLower(name) + "." + strings.ToLower(selfName) + ".internal"
			} else {
				return "", fmt.Errorf("bad name %q: want a service name like code-server, or a full <service>.<device>.internal name", name)
			}
			proto := svc.Proto
			if proto == "" {
				proto = "http"
			}
			coreSvc := core.Service{
				Name:   name,
				Device: core.NodeID(engine.SelfName()),
				Proto:  proto,
				Port:   svc.Port,
				Group:  strings.ToLower(strings.TrimSpace(svc.Group)),
			}
			if err := engine.Publish(coreSvc); err != nil {
				return "", err
			}
			return name, nil
		},
		RevokeService: func(ctx context.Context, name string) error {
			return engine.RevokeService(name)
		},
		Network: func() webnode.NetworkInfo {
			var st daemonStatus
			if data, err := os.ReadFile(filepath.Join(dir, "daemon.json")); err == nil {
				_ = json.Unmarshal(data, &st)
			}
			return webnode.NetworkInfo{
				Version:         version,
				StartedAtUnix:   st.StartedAtUnix,
				ListenAddr:      st.ListenAddr,
				ControlAddr:     st.ControlAddr,
				EntryOK:         st.EntryOK,
				EntryError:      st.EntryError,
				ControllerOK:    st.ControllerOK,
				ControllerError: st.ControllerError,
				ControllerAddr:  st.ControllerAddr,
				SOCKS5Port:      entryCfg.MixedPort,
				HTTPPort:        entryCfg.HTTPPort,
				InternalPort:    entryCfg.InternalSOCKS,
				UpstreamSOCKS:   entryCfg.UpstreamSOCKS5,
				TUNName:         st.TunName,
				TUNAddr:         st.TunAddr,
				TUNOK:           st.TunOK,
				TUNError:        st.TunError,
			}
		},
	})
	if err != nil {
		return fmt.Errorf("web-node plane: %w", err)
	}
	ctrlSrv.SetWebNodeHandler(webHandler, webHandler.ValidateSession)
	controlAddr, err := ctrlSrv.ListenLoopback(":0")
	if err != nil {
		return fmt.Errorf("control plane loopback: %w", err)
	}
	srv.ControlHTTP = ctrlSrv.ServeStream
	statusPath, err := writeDaemonStatus(dir, addr.String(), controlAddr, entryOK, entryErr, tunStatus, controllerStatus)
	if err != nil {
		return fmt.Errorf("write daemon status: %w", err)
	}
	// R67/R154: the exact argv for the upgrade watcher's re-exec
	// path (0600 — the raw argv may carry credentials). A failure
	// to record it is not fatal: the watcher falls back to the
	// argv Stage recorded in upgrade.json, then to `daemon` with
	// default flags.
	if _, err := writeDaemonArgv(dir); err != nil {
		logger.Printf("write daemon argv: %v (upgrade re-exec will use default flags)", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if stop != nil {
		// Service mode (R146): the Windows service handler owns
		// shutdown — it closes stop on Stop/Shutdown. There are
		// no console signals under the SCM.
		go func() {
			<-stop
			logger.Println("shutting down")
			cancel()
		}()
	} else {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		go func() {
			<-sigCh
			logger.Println("shutting down")
			cancel()
			// A second signal means the graceful shutdown is
			// stuck (I5-D4, M6: a wedged subsystem once held
			// shutdown forever and the daemon ignored SIGTERM
			// until SIGKILL). Exit at once instead of hanging:
			// saves are atomic renames, so a mid-save exit
			// loses at most persistThrottle of scrollback —
			// the same outcome as a SIGKILL.
			<-sigCh
			logger.Println("shutting down: second signal received, exiting immediately")
			os.Exit(1)
		}()
	}
	// R67: an accepted upgrade shuts the daemon down the same way
	// (the watcher restarts it on the new binary).
	go func() {
		<-upgradeShutdown
		logger.Println("shutting down for upgrade")
		cancel()
	}()

	// The syncer pulls on start and every 5 minutes (and on trigger);
	// the watcher only acts on the managing device (it logs once and
	// returns elsewhere), so starting both unconditionally is safe.
	// The control channel is the member side of the persistent push
	// (I4, legacy 6): it subscribes to the manager and triggers a
	// pull on every version frame, so revocations converge in
	// seconds instead of on the next 5-minute pull. It runs only on
	// non-managing devices — the manager already knows its own
	// version, and subscribing to itself would be a loopback no-op.
	go syncer.Run(ctx)
	go watcher.Run(ctx)
	// Address hygiene (I5-D2, M-1): the startup snapshot of this
	// device's listen addresses is frozen, so an interface address
	// that vanishes mid-run (DHCP change, unplugged LAN — the
	// 172.168.12.x entries in the A4 roster) stayed in the roster
	// and was dialed every round until the daemon restarted. The
	// refresh re-reads the interfaces every minute; on change the
	// manager rewrites its own entry and a member updates the
	// syncer's announce set and triggers a pull, so maybeAnnounce
	// re-announces. No change means no work: no roster churn, no
	// dial.
	go refreshAdvertisedAddrs(ctx, store, syncer, self, selfDesc, int(addr.Port()), logger)
	// R126 live reload: the manager's CLI writes connconfig.json
	// while the daemon runs — re-read it every 10s and apply newer
	// versions, so an issued config reaches this daemon's own pool
	// without a restart. On a member the file only changes when the
	// syncer persists a received config, so the poll is a no-op
	// there (a version that is not newer is skipped).
	go applyConnConfigPoller(ctx, dir, pool, logger, connConfigLog)
	// Relay prober (I5-E, route B): ListRelays/ListPaths read the
	// probe cache but nothing ever filled it (Probe was only called
	// by tests), so the network page's relay pool showed "未探测"
	// forever. The prober sweeps the pool every 20s (under the 30s
	// cache TTL) so real RTTs stay fresh; it stops with the daemon.
	pool.StartProbing(ctx)
	if _, err := store.Root(); err != nil {
		channel := &relay.ControlChannel{
			Transport: adapted,
			Store:     store,
			Pool:      pool,
			Self:      self,
			Logger:    logger,
			OnVersion: func(uint64) { syncer.Trigger() },
		}
		go channel.Run(ctx)
	}
	// The vault syncer pulls on the same cadence (start + 5 minutes +
	// trigger): secrets converge the same way the roster does.
	go vaultSyncer.Run(ctx)
	// M9: the question watcher wakes AskHuman waiters whose question
	// was answered by another process (`nexus agent answer` writes
	// the answer file; the RPC waiter lives here).
	go agentQuestions.Watch(ctx)

	// M3 migration wiring (I5 D1): the address watcher reports
	// local-address changes to the terminal manager, which migrates
	// live attach connections to their new egress (QUIC connection
	// migration, transport.Migrator) instead of waiting for the
	// liveness timeout to re-dial. The watcher is cheap (one
	// InterfaceAddrs poll per second) and inert when nothing
	// changes; the loop ends with ctx, and the watcher itself stops
	// on the deferred cancel below via its own context. Started
	// here — not at termMgr construction — because this is where
	// the daemon lifetime context exists, and no attach pump can
	// exist before Serve anyway.
	addrWatcher := platform.NewAddrWatcher(platform.DefaultAddrPollInterval)
	addrWatcher.Start(ctx)
	termMgr.StartAddressMigration(ctx, addrWatcher)

	fmt.Printf("nexus daemon listening on %s (device %s)\n", addr, shortHex(self))
	err = srv.Serve(ctx)
	_ = os.Remove(statusPath)
	// daemon-argv.json is intentionally NOT removed here: it is
	// the upgrade watcher's restart record, and the watcher reads
	// it after this process has exited. It is rewritten on every
	// daemon start, so it cannot go stale. (Removing it used to
	// leave the watcher with no argv at all, and the fallback
	// exec'd the binary with no subcommand — the daemon never
	// came back after an upgrade or rollback.)
	// Stop running agent tasks before the terminal manager: tasks
	// execute through termMgr, and their goroutines append records and
	// transcripts under the agent dir, so shutdown waits for them
	// instead of exiting mid-write.
	_ = agentRunner.Close()
	_ = termMgr.Close() // kills session processes, persists scrollback
	_ = tr.Close()
	return err
}

// refreshAdvertisedAddrs periodically recomputes this device's listen
// addresses (I5-D2, M-1): the startup snapshot is frozen, so an
// interface address that vanishes mid-run (DHCP change, unplugged
// LAN — the 172.168.12.x entries in the A4 roster) stayed in the
// roster and was dialed every round until the daemon restarted.
// Every minute the daemon re-reads its interfaces; on change the
// manager rewrites its own entry (RefreshOwnEntry) and a member
// updates the syncer's announce set and triggers a pull, so
// maybeAnnounce re-announces after the next pull. No change means no
// work at all: no roster churn, no dial. A failed refresh is logged
// and retried next minute; it never stops the daemon.
func refreshAdvertisedAddrs(ctx context.Context, store *identity.FileStore, syncer *relay.Syncer, self core.PeerID, selfDesc relay.SelfDesc, port int, logger *log.Logger) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now := parseAddrStrings(localAddrs(port))
		if changed, version, err := relay.RefreshOwnEntry(store, self, now, selfDesc); err != nil {
			logger.Printf("roster: refresh own addresses failed: %v", err)
		} else if changed {
			logger.Printf("roster: local addresses changed, re-advertised %v (roster version %d)", now, version)
			syncer.Trigger()
		} else if syncer.SetAdvertiseAddrs(now) {
			logger.Printf("roster: local addresses changed, will re-announce %v", now)
			syncer.Trigger()
		}
	}
}

// connConfigErrorLog deduplicates repeated connection-config failure
// logs (I5-A2, review N4): a corrupt or badly-signed connconfig.json
// used to log one line per 10s poll tick — and once per member pull
// via the server's ConnConfig closure — forever. The broken-ness is
// never swallowed: the first occurrence logs loudly, a *different*
// failure logs again, and recovery logs once. The current state stays
// queryable at any time via `nexus connconfig show`, which reads the
// same file and reports the same error. One instance is shared by the
// poller and the ConnConfig closure (different goroutines); the mutex
// makes that safe.
type connConfigErrorLog struct {
	mu       sync.Mutex
	readErr  string // "" = last read was fine (or nothing reported yet)
	applyErr string // keyed by version+error; "" = last apply was fine
}

// logReadError records a connconfig.json read failure, logging it only
// when it differs from the last one already reported.
func (l *connConfigErrorLog) logReadError(logger *log.Logger, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if msg := err.Error(); msg != l.readErr {
		l.readErr = msg
		logger.Printf("connection config: read %s: %v (serving none / keeping the default policy)", relay.ConnConfigFileName, err)
	}
}

// noteReadOK clears a previously reported read failure and logs the
// recovery once, so an operator watching the log sees the config come
// back — the counterpart of the first failure line.
func (l *connConfigErrorLog) noteReadOK(logger *log.Logger) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.readErr != "" {
		l.readErr = ""
		logger.Printf("connection config: readable again (previous read error cleared)")
	}
}

// logApplyError records a config-apply failure, logging it only when
// it differs from the last one already reported.
func (l *connConfigErrorLog) logApplyError(logger *log.Logger, version uint64, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if msg := fmt.Sprintf("v%d: %v", version, err); msg != l.applyErr {
		l.applyErr = msg
		logger.Printf("connection config: apply v%d failed: %v", version, err)
	}
}

// noteApplied clears a previously reported apply failure and logs the
// successful apply (once per version: the poller only calls this when
// a strictly newer version applied).
func (l *connConfigErrorLog) noteApplied(logger *log.Logger, signed *relay.SignedConnectionConfig) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.applyErr = ""
	logger.Printf("connection config: applied v%d (%d relay(s) allowed, transit=%v, max-hops=%d)", signed.Config.Version, len(signed.Config.Relays), signed.Config.TransitAllowed, signed.Config.MaxHopsEffective())
}

// applyConnConfigPoller re-reads connconfig.json every 10s and applies
// newer versions to the pool (R126 live reload for the manager's
// CLI-issued configs). A version that is not newer is the steady
// state, not an error; any other apply failure is logged loudly —
// once per distinct failure (see connConfigErrorLog), not once per
// tick.
func applyConnConfigPoller(ctx context.Context, dir string, pool *relay.PoolImpl, logger *log.Logger, elog *connConfigErrorLog) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pollConnConfigOnce(dir, pool, logger, elog)
		}
	}
}

// pollConnConfigOnce is one applyConnConfigPoller tick, extracted so
// the log-once behaviour is unit-testable without waiting out the 10s
// ticker (see TestPollConnConfigOnceLogsCorruptFileOnce).
func pollConnConfigOnce(dir string, pool *relay.PoolImpl, logger *log.Logger, elog *connConfigErrorLog) {
	signed, err := relay.LoadSignedConnConfig(dir)
	if err != nil {
		elog.logReadError(logger, err)
		return
	}
	elog.noteReadOK(logger)
	if signed == nil || signed.Config.Version <= pool.ConnectionConfig().Version {
		return
	}
	if err := pool.ApplyConnectionConfig(*signed); err != nil {
		if errors.Is(err, relay.ErrConnConfigNotNewer) {
			return // a syncer apply landed first; steady state
		}
		elog.logApplyError(logger, signed.Config.Version, err)
		return
	}
	elog.noteApplied(logger, signed)
}

// parsePortFlag parses a --<name> <port> daemon flag value.
func parsePortFlag(name, v string) (int, error) {
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("bad --%s %q: want a port 1-65535", name, v)
	}
	return n, nil
}

// deviceNameFromRoster returns this device's roster name, falling back
// to the local hostname when the roster has no entry for us yet.
func deviceNameFromRoster(store *identity.FileStore, self core.PeerID) string {
	if roster, err := store.Roster(); err == nil {
		for _, d := range roster {
			if d.PeerID == self && d.Name != "" {
				return string(d.Name)
			}
		}
	}
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return ""
}
