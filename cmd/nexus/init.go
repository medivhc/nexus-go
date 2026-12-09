package main

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/platform"
	"github.com/medivhc/nexus-go/internal/relay"
)

func init() { Register("init", cmdInit) }

const initUsage = `usage: nexus init <name> [--listen :4433]

Create the network on this first device (R01): generate this device's
identity and the network root key, write the local state, and print a
join code for the next device.

  <name>            human-readable name for this device (e.g. xc-pc-linux)
  --listen <addr>   address the daemon listens on (default :4433); the
                    printed manager address is derived from it, and a
                    bare nexus daemon later inherits this address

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

	store, err := identity.DefaultStore()
	if err != nil {
		return err
	}
	if _, err := store.Root(); err == nil {
		// Already initialised — except for the half-initialised
		// state InitAsManager repairs (N7): root saved, roster
		// missing the self entry (crash between the two writes).
		// Only that state falls through to the repair below; a
		// healthy store still refuses a second init.
		selfID, _ := store.Self()
		roster, rerr := store.Roster()
		selfPresent := false
		if rerr == nil {
			for _, d := range roster {
				if d.PeerID == selfID {
					selfPresent = true
				}
			}
		}
		if selfPresent || rerr != nil {
			return fmt.Errorf("this device is already initialized (it holds a root key); join a network with `nexus join <code>` instead, or remove %s to start over", stateDirNote())
		}
	} else if err == identity.ErrNotManagingDevice {
		return fmt.Errorf("this device is already a member of a network; remove %s to start over", stateDirNote())
	} else if err != nil && err != identity.ErrNoRoot {
		return err
	}

	root, err := store.InitAsManager()
	if err != nil {
		return fmt.Errorf("create root key: %w", err)
	}
	self, _ := store.Self()
	// InitAsManager records self as "self" with no addresses; fix the
	// entry up with the real name, candidate addresses and capabilities,
	// re-signed with the root key (AddDevice replaces the same-PeerID
	// entry after verifying the signature).
	addrs := localAddrs(int(addr.Port()))
	// R148: record this machine's id in the roster entry from the
	// start. Best-effort: an unknown machine initialises with an
	// empty id (the daemon's RefreshOwnEntry fills it in when it
	// can).
	machineID, _ := platform.MachineID()
	selfDev := core.Device{
		PeerID:    self,
		Name:      core.NodeID(name),
		Addrs:     parseAddrStrings(addrs),
		Caps:      relay.DefaultCaps(),
		Version:   relay.Version,
		MachineID: machineID,
		LastSeen:  time.Now(),
		Online:    true,
	}
	sig, err := identity.SignDevice(root, selfDev)
	if err != nil {
		return fmt.Errorf("sign own roster entry: %w", err)
	}
	if err := store.AddDevice(selfDev, sig); err != nil {
		return fmt.Errorf("admit self to roster: %w", err)
	}
	// N-1 (scheme A): record the configured listen address so a
	// bare `nexus daemon` (and the service) listens where the
	// printed join code says the manager is. The roster entry
	// above already carries the port; this file is the durable
	// local record — daemon.json only exists while a daemon runs,
	// so it cannot carry the configuration across restarts. A
	// failure only warns: the roster entry stays as the fallback.
	if err := writeConfiguredListenAddr(store.Dir(), addr); err != nil {
		fmt.Printf("  warning: could not record listen address %s: %v (daemon falls back to the roster address)\n", addr, err)
	}
	code, err := store.IssueJoinCode(10 * time.Minute)
	if err != nil {
		return fmt.Errorf("create join code: %w", err)
	}

	manager := firstAddr(addrs)
	fmt.Println("network initialized")
	fmt.Printf("  device:    %s (%s)\n", name, shortHex(self))
	fmt.Printf("  join code: %s  (valid for 10 minutes)\n", code)
	fmt.Printf("  manager:   %s\n", manager)
	// Full root public key fingerprint (hex) — the same value a joining
	// device prints after `nexus join`; compare the two before trusting
	// the new device's membership (I1 fingerprint check; the
	// cryptographic fix is an I4 item).
	fmt.Printf("  root fingerprint (root public key): %s\n", hex.EncodeToString(root.Public))
	// R144: the recovery code is the only way back if this machine's
	// disk dies. Print the shares exactly once, now — `nexus recover
	// show` re-prints them, but nothing else ever will. The operator
	// copies them to paper/offline storage and proves the copy with
	// `nexus recover --verify`; until then `nexus doctor` warns.
	if err := printRecoveryCode(store); err != nil {
		return fmt.Errorf("show recovery code: %w", err)
	}
	fmt.Println("  next: run `nexus daemon` on this machine, then on the new device:")
	fmt.Printf("        nexus join %s --via %s\n", code, manager)
	return nil
}

// printRecoveryCode prints the 3-share recovery code for the current
// root generation (R144), with the copy-and-verify instruction. The
// shares are printed, never stored: the operator's copy is the only
// copy. Shared by `nexus init` and `nexus recover show`.
func printRecoveryCode(store *identity.FileStore) error {
	shares, err := store.SplitRecoveryShares()
	if err != nil {
		return err
	}
	fmt.Println()
	fmt.Println("  RECOVERY CODE — copy these 3 shares to paper or offline")
	fmt.Println("  storage now. Any 2 of the 3 rebuild the root key; lose")
	fmt.Println("  all 3 and the network cannot be recovered. Never store")
	fmt.Println("  them in the Vault, a password manager sync, or chat.")
	for i, sh := range shares {
		fmt.Printf("    share %d: %s\n", i+1, sh)
	}
	fmt.Println("  then prove the copy: re-enter the shares with")
	fmt.Println("    nexus recover --verify --share <share> --share <share>")
	fmt.Println("  (until verified, `nexus doctor` warns the code is unproven)")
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

// stateDirNote renders the state directory for error messages.
func stateDirNote() string {
	if d, err := identity.DefaultDir(); err == nil {
		return d
	}
	return "~/.nexus"
}
