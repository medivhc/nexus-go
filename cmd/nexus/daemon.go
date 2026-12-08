package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/medivhc/nexus-go/internal/relay"
)

func init() { Register("daemon", cmdDaemon) }

const daemonUsage = `usage: nexus daemon [--listen :4433]

Start the daemon: listen for QUIC connections and serve the network.

  --listen <addr>   listen address (default :4433)

Accepted streams are dispatched by kind byte: 0x01 control goes to the
join handler (new devices join with a code), 0x05 relay goes to the
relay forwarder (roster members only). Other stream kinds are closed:
their owners (terminal 0x02, service 0x03) land in later iterations.

SIGINT / SIGTERM shut the daemon down gracefully.
`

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

	store, err := openStore()
	if err != nil {
		return err
	}
	self, priv := store.Self()
	if priv == nil {
		return fmt.Errorf("state holds no identity; run `nexus init <name>` first")
	}
	tr, err := newQUICTransport(self, priv)
	if err != nil {
		return fmt.Errorf("build transport: %w", err)
	}
	if err := tr.Listen(addr); err != nil {
		return err
	}

	logger := log.New(os.Stderr, "nexus: ", log.LstdFlags)
	srv := &relay.Server{
		Transport: tr,
		Store:     store,
		Verifier:  store,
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
	if err := srv.Serve(ctx); err != nil {
		return err
	}
	_ = tr.Close()
	return nil
}
