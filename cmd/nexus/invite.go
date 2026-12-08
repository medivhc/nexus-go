package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/medivhc/nexus-go/internal/control"
	"github.com/medivhc/nexus-go/internal/identity"
)

func init() { Register("invite", cmdInvite) }

const inviteUsage = `usage: nexus invite

Issue a fresh join code for the next device (R02, R62). Only the
managing device can issue codes: it holds the root private key, and
the code is recorded against it (single-use, valid for 10 minutes).

  On the new device, run:

    nexus join <code> --via <manager-address>

  where <manager-address> is this machine's address printed below.
  After the new device joins, compare the root fingerprint it prints
  with the one shown by nexus init on this machine before trusting
  the new device's membership.
`

func cmdInvite(args []string) error {
	if hasHelp(args) {
		fmt.Print(inviteUsage)
		return nil
	}
	if _, flags, err := parseMixedArgs(args); err != nil {
		return err
	} else if err := checkFlags(flags); err != nil {
		return err
	}
	store, err := identity.DefaultStore()
	if err != nil {
		return err
	}
	code, err := store.IssueJoinCode(10 * time.Minute)
	if err != nil {
		switch {
		case errors.Is(err, identity.ErrNotManagingDevice):
			return fmt.Errorf("join codes can only be issued on the managing device (this device does not hold the root key); run this on the device that ran `nexus init`")
		case errors.Is(err, identity.ErrNoRoot):
			return fmt.Errorf("this device is not initialized yet; run `nexus init <name>` first")
		default:
			return fmt.Errorf("issue join code: %w", err)
		}
	}
	manager := firstAddr(localAddrs(managerPort()))
	root, err := store.Root()
	if err != nil {
		return fmt.Errorf("read root key: %w", err)
	}
	self, _ := store.Self()
	fmt.Println("join code issued")
	fmt.Printf("  join code: %s  (valid for 10 minutes, single-use)\n", code)
	fmt.Printf("  manager:   %s\n", manager)
	fmt.Printf("  manager peer id: %s\n", hex.EncodeToString(self[:]))
	fmt.Printf("  root fingerprint (root public key): %s\n", hex.EncodeToString(root.Public))
	fmt.Println("  next: on the new device, run:")
	fmt.Printf("        nexus join %s --via %s\n", code, manager)
	fmt.Println("  when the new device cannot reach the manager directly, it can")
	fmt.Println("  join through any relay member instead (I2 Phase 1):")
	fmt.Printf("        nexus join %s --via-relay <relay-address> --expect-peer %s\n", code, hex.EncodeToString(self[:]))
	return nil
}

// managerPort is the QUIC port the manager address below must carry:
// the listen_addr of the running daemon (daemon.json), so `nexus
// invite` prints the same address the roster, daemon.json and the
// Invite RPC report. When the daemon is not running there is no
// daemon.json to read — invite still works (it only needs the local
// store), and the port falls back to the default :4433.
func managerPort() int {
	const defaultPort = 4433
	listenAddr, err := control.ReadDaemonListenAddr()
	if err != nil {
		return defaultPort
	}
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return defaultPort
	}
	n, err := strconv.Atoi(port)
	if err != nil || n <= 0 || n > 65535 {
		return defaultPort
	}
	return n
}
