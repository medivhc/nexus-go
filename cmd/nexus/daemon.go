package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/transport"
)

func init() { Register("daemon", cmdDaemon) }

const daemonUsage = `usage: nexus daemon [--listen :4433]

Start the daemon: listen for QUIC connections and serve the network.

  --listen <addr>   listen address (default :4433)

Accepted streams are dispatched by kind byte: 0x01 control goes to the
control dispatcher (join, roster-sync, roster-notice by op byte),
0x02 terminal goes to the session manager (M4: open/attach/exec/
resize over the 0x02 stream, roster members only, revoked peers
refused before any frame is read), 0x05 relay goes to the relay
forwarder (roster members only). Other stream kinds are closed: their
owner (service 0x03) lands in a later iteration.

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

func writeDaemonStatus(dir, listenAddr string) (string, error) {
	st := daemonStatus{
		PID:           os.Getpid(),
		Version:       version,
		StartedAtUnix: time.Now().Unix(),
		ListenAddr:    listenAddr,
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
	statusPath, err := writeDaemonStatus(dir, addr.String())
	if err != nil {
		return fmt.Errorf("write daemon status: %w", err)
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
	// Roster sync (I2 Phase 1): the syncer pulls from the recorded
	// manager; the watcher pushes notices from the manager. The
	// server reports manager connections and roster notices back to
	// the syncer as pull triggers, and newly revoked peers lose their
	// live connections through TerminatePeers.
	pool := relay.NewPool(adapted, store, self)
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
	// M3 integration: the control server registers the handler with
	// control.NewTerminalService(termMgr); this file does not build
	// the Connect server itself.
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
	if rec, err := store.Manager(); err == nil {
		srv.ManagerPeer = rec.Peer
	}
	srv.OnManagerConn = syncer.Trigger
	srv.OnRosterNotice = func(version uint64) {
		syncer.Trigger()
	}
	watcher := &relay.RosterWatcher{
		Transport: adapted,
		Store:     store,
		Self:      self,
		Terminate: terminateRevoked,
		Logger:    logger,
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
