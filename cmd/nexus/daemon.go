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
join handler (new devices join with a code), 0x05 relay goes to the
relay forwarder (roster members only). Other stream kinds are closed:
their owners (terminal 0x02, service 0x03) land in later iterations.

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
	srv := &relay.Server{
		Transport: relay.AdaptTransport(tr),
		Store:     store,
		Verifier:  joinCodeVerifier{store},
		Self:      self,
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

	fmt.Printf("nexus daemon listening on %s (device %s)\n", addr, shortHex(self))
	err = srv.Serve(ctx)
	_ = os.Remove(statusPath)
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
