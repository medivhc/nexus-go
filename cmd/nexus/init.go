package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
)

func init() { Register("init", cmdInit) }

const initUsage = `usage: nexus init <name> [--listen :4433]

Create the network on this first device (R01): generate this device's
identity and the network root key, write the local state, and print a
join code for the next device.

  <name>            human-readable name for this device (e.g. xc-pc-linux)
  --listen <addr>   address the daemon listens on (default :4433); the
                    printed manager address is derived from it

The join code is valid for 10 minutes. After init, run:

  nexus daemon

on this machine, then on the new device:

  nexus join <code> --via <manager-address>
`

func cmdInit(args []string) error {
	if hasHelp(args) {
		fmt.Print(initUsage)
		return nil
	}
	pos, flags, err := parseMixedArgs(args)
	if err != nil {
		return err
	}
	if err := checkFlags(flags, "listen"); err != nil {
		return err
	}
	name := ""
	if len(pos) > 0 {
		name = pos[0]
	}
	if name == "" {
		return fmt.Errorf("missing device name\n%s", initUsage)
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
	if err == nil {
		return fmt.Errorf("this device is already initialized (state exists); join a network with `nexus join <code>` instead, or remove the state file to start over")
	}
	if err != errStateMissing {
		return err
	}
	store, err = newStore()
	if err != nil {
		return err
	}

	addrs := localAddrs(int(addr.Port()))
	id, err := store.InitSelf(name, addrs)
	if err != nil {
		return fmt.Errorf("create identity: %w", err)
	}
	rootID, rootPriv, err := identity.GenerateKey()
	if err != nil {
		return fmt.Errorf("generate root key: %w", err)
	}
	// The root public key is the generated PeerID bytes.
	root := identity.RootKey{Public: ed25519.PublicKey(rootID[:]), Private: rootPriv}
	if err := store.SetRoot(root); err != nil {
		return fmt.Errorf("store root key: %w", err)
	}
	selfDev := store.SelfDevice()
	sig, err := relay.SignRosterEntry(root, selfDev)
	if err != nil {
		return fmt.Errorf("sign own roster entry: %w", err)
	}
	if err := store.AddDevice(selfDev, sig); err != nil {
		return fmt.Errorf("admit self to roster: %w", err)
	}
	code, err := identity.NewJoinCode(root, 10*time.Minute)
	if err != nil {
		return fmt.Errorf("create join code: %w", err)
	}
	if err := store.IssueCode(code, 10*time.Minute); err != nil {
		return fmt.Errorf("record join code: %w", err)
	}

	manager := firstAddr(addrs)
	fmt.Println("network initialized")
	fmt.Printf("  device:    %s (%s)\n", name, shortHex(id))
	fmt.Printf("  join code: %s  (valid for 10 minutes)\n", code)
	fmt.Printf("  manager:   %s\n", manager)
	fmt.Println("  next: run `nexus daemon` on this machine, then on the new device:")
	fmt.Printf("        nexus join %s --via %s\n", code, manager)
	return nil
}

func shortHex(id [32]byte) string { return hex.EncodeToString(id[:8]) }

func firstAddr(addrs []string) string {
	if len(addrs) > 0 {
		return addrs[0]
	}
	return ":4433"
}

func normalizeListenAddr(s string) (netip.AddrPort, error) {
	if strings.HasPrefix(s, ":") {
		s = "[::]" + s
	}
	return netip.ParseAddrPort(s)
}
