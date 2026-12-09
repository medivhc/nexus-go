package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/medivhc/nexus-go/internal/console"
	"github.com/medivhc/nexus-go/internal/control"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/doctor"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/routing"
	"github.com/medivhc/nexus-go/internal/transport"
	"github.com/medivhc/nexus-go/internal/vault"
)

func init() { Register("daemon", cmdDaemon) }

const daemonUsage = `usage: nexus daemon [--listen :4433]

Start the daemon: listen for QUIC connections and serve the network.

  --listen <addr>   listen address (default :4433)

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

Unified entry (M5, I2): the daemon also serves the loopback entry —
SOCKS5 :1080 + HTTP proxy :8080 (mihomo embedded, bound to 127.0.0.1
only). .internal names resolve inside the network and never reach
public DNS. If the entry fails to start (e.g. the ports are taken),
the daemon keeps serving QUIC + roster sync and logs the failure
loudly instead of dying: service access over QUIC still works, only
the local entry is down.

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
gracefully.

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
type daemonStatus struct {
	PID           int    `json:"pid"`
	Version       string `json:"version"`
	StartedAtUnix int64  `json:"started_at_unix"`
	ListenAddr    string `json:"listen_addr"`
	ControlAddr   string `json:"control_addr"`
}

func writeDaemonStatus(dir, listenAddr, controlAddr string) (string, error) {
	st := daemonStatus{
		PID:           os.Getpid(),
		Version:       version,
		StartedAtUnix: time.Now().Unix(),
		ListenAddr:    listenAddr,
		ControlAddr:   controlAddr,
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

func cmdDaemon(args []string) error {
	if hasHelp(args) {
		fmt.Print(daemonUsage)
		return nil
	}
	_, flags, err := parseMixedArgs(args)
	if err != nil {
		return err
	}
	if err := checkFlags(flags, "listen"); err != nil {
		return err
	}
	listen := flags["listen"]
	if listen == "" {
		listen = ":4433"
	}
	addr, err := normalizeListenAddr(listen)
	if err != nil {
		return fmt.Errorf("bad --listen %q: %w", listen, err)
	}

	store, err := identity.DefaultStore()
	if err != nil {
		return err
	}
	self, _ := store.Self()
	// The daemon needs the root public key (roster verification), not
	// the private half: Root() fails with ErrNotManagingDevice on a
	// joined member device, so check RootPublic() here. (Live-test
	// catch, 2026-12-09: the first version refused to start on any
	// non-managing device.)
	if _, err := store.RootPublic(); err != nil {
		return fmt.Errorf("state holds no root key; run `nexus init <name>` or `nexus join <code>` first")
	}
	deviceName := deviceNameFromRoster(store, self)
	tr, err := transport.New(transport.Options{
		Credentials: store.Credentials(),
		DeviceName:  deviceName,
	})
	if err != nil {
		return fmt.Errorf("build transport: %w", err)
	}
	if err := tr.Listen(addr); err != nil {
		return err
	}

	dir, err := identity.DefaultDir()
	if err != nil {
		return err
	}

	logger := log.New(os.Stderr, "nexus: ", log.LstdFlags)
	adapted := relay.AdaptTransport(tr)
	srv := &relay.Server{
		Transport: adapted,
		Store:     store,
		Verifier:  joinCodeVerifier{store},
		Self:      self,
		Logger:    logger,
	}
	pool := relay.NewPool(adapted, store, self)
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
		Logger:    logger,
		OnRevoked: terminateRevoked,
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
		Logger:    logger,
	}

	// M5 (I2): routing engine + service dispatcher + unified entry.
	// The engine owns the published-service registry and name
	// resolution; the dispatcher serves inbound 0x03 service streams
	// (direct and relayed); the entry serves SOCKS5 :1080 + HTTP
	// :8080 on loopback only. The entry is best-effort: if its ports
	// are taken it logs loudly and the daemon keeps serving QUIC.
	engine := routing.NewEngine(dir, store, self, routing.NewRelayDialer(adapted, pool))
	engine.Logger = logger
	dispatcher := &routing.ServiceDispatcher{Engine: engine, Logger: logger}
	srv.ServiceHandler = dispatcher.Handle
	entry := routing.NewEntry(engine, routing.DefaultEntryConfig())
	if err := entry.Start(); err != nil {
		logger.Printf("unified entry (SOCKS5 :1080 / HTTP :8080) failed to start: %v (QUIC service access still works)", err)
	} else {
		defer entry.Stop()
		logger.Printf("unified entry listening on 127.0.0.1:1080 (SOCKS5) and 127.0.0.1:8080 (HTTP)")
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
	ctrlSrv := control.New()
	ctrlSrv.SetLoopbackToken(token)
	ctrlSrv.RegisterNode(control.NewNodeService(store).WithJoiner(adapted, pool, self, deviceName, localAddrs(int(addr.Port()))))
	ctrlSrv.RegisterTerminal(control.NewTerminalService(termMgr))
	ctrlSrv.RegisterDirectory(control.NewDirectoryService(engine))
	ctrlSrv.RegisterRouting(control.NewRoutingService(engine))
	doctorRunner, err := doctor.NewRunner(doctor.Options{
		HomeDir:   dir,
		Store:     store,
		Transport: tr,
	})
	if err != nil {
		return fmt.Errorf("doctor runner: %w", err)
	}
	ctrlSrv.RegisterDoctor(control.NewDoctorService(doctorRunner))
	// M8 (Vault, I4): the VaultService serves the local store; its
	// OnPut hook pushes each stored secret to the owner's other
	// devices (best-effort, in its own goroutine — a slow or offline
	// peer must never stall the PutSecret response; the peer's
	// periodic pull is the backstop).
	vaultSvc := control.NewVaultService(vaultStore)
	vaultSvc.OnPut = func(name string) {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := vaultSyncer.PushSecret(ctx, name); err != nil {
				logger.Printf("vault: push secret to peers failed: %v", err)
			}
		}()
	}
	ctrlSrv.RegisterVault(vaultSvc)
	// Web console (M10, I3 integration): the daemon serves the built
	// console at "/" on the loopback listener. Static files are not
	// token-gated (see control.Server.SetConsoleHandler); every API
	// call the console makes still carries the R158 token header.
	ctrlSrv.SetConsoleHandler(console.Handler())
	controlAddr, err := ctrlSrv.ListenLoopback(":0")
	if err != nil {
		return fmt.Errorf("control plane loopback: %w", err)
	}
	srv.ControlHTTP = ctrlSrv.ServeStream
	statusPath, err := writeDaemonStatus(dir, addr.String(), controlAddr)
	if err != nil {
		return fmt.Errorf("write daemon status: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		logger.Println("shutting down")
		cancel()
	}()

	// The syncer pulls on start and every 5 minutes (and on trigger);
	// the watcher only acts on the managing device (it logs once and
	// returns elsewhere), so starting both unconditionally is safe.
	go syncer.Run(ctx)
	go watcher.Run(ctx)
	// The vault syncer pulls on the same cadence (start + 5 minutes +
	// trigger): secrets converge the same way the roster does.
	go vaultSyncer.Run(ctx)

	fmt.Printf("nexus daemon listening on %s (device %s)\n", addr, shortHex(self))
	err = srv.Serve(ctx)
	_ = os.Remove(statusPath)
	_ = termMgr.Close() // kills session processes, persists scrollback
	_ = tr.Close()
	return err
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
