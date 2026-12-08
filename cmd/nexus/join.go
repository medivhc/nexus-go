package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/relay"
)

func init() { Register("join", cmdJoin) }

const joinUsage = `usage: nexus join <code> [--via <addr>] [--name <device-name>]

Join a network with a short join code (R02, R62). The code is the only
way in; inside the network there are no further gates.

  <code>            join code from the managing device (6+6 characters)
  --via <addr>      managing device address, host:port (default :4433
                    port when omitted). Also read from NEXUS_MANAGER.
                    I1 simplification: the manager address is passed in;
                    automatic discovery (rendezvous / LAN) is a later
                    iteration.
  --name <name>     this device's name (default: local hostname)

On success the roster and the network root public key are written to the
local state (~/.nexus/state.json, or NEXUS_STATE).
`

func cmdJoin(args []string) error {
	if hasHelp(args) {
		fmt.Print(joinUsage)
		return nil
	}
	pos, flags, err := parseMixedArgs(args)
	if err != nil {
		return err
	}
	if err := checkFlags(flags, "via", "name"); err != nil {
		return err
	}
	code := ""
	if len(pos) > 0 {
		code = pos[0]
	}
	if code == "" {
		return fmt.Errorf("missing join code\n%s", joinUsage)
	}
	manager := flags["via"]
	if manager == "" {
		manager = os.Getenv("NEXUS_MANAGER")
	}
	if manager == "" {
		return fmt.Errorf("no manager address: pass --via <addr> or set NEXUS_MANAGER")
	}
	managerAddr, err := parseManagerAddr(manager)
	if err != nil {
		return fmt.Errorf("bad manager address %q: %w", manager, err)
	}

	deviceName := flags["name"]
	if deviceName == "" {
		deviceName, _ = os.Hostname()
	}
	if deviceName == "" {
		return fmt.Errorf("no device name: pass --name <name>")
	}

	store, err := openStore()
	if err != nil && err != errStateMissing {
		return err
	}
	if err == errStateMissing {
		store, err = newStore()
		if err != nil {
			return err
		}
	}
	self, priv := store.Self()
	if self == (core.PeerID{}) {
		self, err = store.InitSelf(deviceName, localAddrs(4433))
		if err != nil {
			return fmt.Errorf("create identity: %w", err)
		}
		_, priv = store.Self()
	}

	tr, err := newQUICTransport(self, priv)
	if err != nil {
		return fmt.Errorf("build transport: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	entry, err := relay.Join(ctx, tr, []netip.AddrPort{managerAddr}, code, deviceName, localAddrs(4433), self)
	if err != nil {
		return err
	}
	if err := store.ImportJoin(entry); err != nil {
		return fmt.Errorf("save roster: %w", err)
	}
	fmt.Printf("joined network as %s (%s)\n", deviceName, shortHex(self))
	fmt.Printf("  roster: %d devices, version %d\n", len(entry.Roster), entry.Version)
	fmt.Printf("  root:   %s\n", hex.EncodeToString(entry.Root[:8]))
	return nil
}

// parseMixedArgs extracts --flag value / --flag=value pairs from args in
// any position, returning the remaining positional args. Go's flag
// package stops at the first positional argument, but our usage puts
// flags after it (`nexus join <code> --via <addr>`), so commands use
// this instead of flag.FlagSet.
func parseMixedArgs(args []string) (pos []string, flags map[string]string, err error) {
	flags = map[string]string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			pos = append(pos, a)
			continue
		}
		name := strings.TrimLeft(a, "-")
		if name == "" {
			return nil, nil, fmt.Errorf("bad flag %q", a)
		}
		if j := strings.IndexByte(name, '='); j >= 0 {
			flags[name[:j]] = name[j+1:]
			continue
		}
		if i+1 >= len(args) {
			return nil, nil, fmt.Errorf("flag --%s needs a value", name)
		}
		i++
		flags[name] = args[i]
	}
	return pos, flags, nil
}

// parseManagerAddr parses host[:port]; a bare host defaults to :4433.
func parseManagerAddr(s string) (netip.AddrPort, error) {
	if a, err := netip.ParseAddrPort(s); err == nil {
		return a, nil
	}
	return netip.ParseAddrPort(s + ":4433")
}

// localAddrs returns this machine's non-loopback IPv4 addresses with the
// given port, for advertising as candidate addresses. RFC1918 (LAN/mesh)
// addresses come first so the printed manager address is the reachable
// one on a normal machine. It never fails: worst case it returns
// loopback.
func localAddrs(port int) []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	}
	var private, other []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipnet.IP
			if ip.IsLoopback() || ip.To4() == nil {
				continue
			}
			s := net.JoinHostPort(ip.String(), strconv.Itoa(port))
			if ip.IsPrivate() {
				private = append(private, s)
			} else {
				other = append(other, s)
			}
		}
	}
	out := append(private, other...)
	if len(out) == 0 {
		out = []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	}
	return out
}

// parseAddrStrings parses candidate address strings, skipping bad ones.
func parseAddrStrings(strs []string) []netip.AddrPort {
	out := make([]netip.AddrPort, 0, len(strs))
	for _, s := range strs {
		if a, err := netip.ParseAddrPort(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// checkFlags rejects unknown flags so a typo fails fast instead of
// being silently ignored.
func checkFlags(flags map[string]string, allowed ...string) error {
	for name := range flags {
		ok := false
		for _, a := range allowed {
			if name == a {
				ok = true
			}
		}
		if !ok {
			return fmt.Errorf("unknown flag --%s", name)
		}
	}
	return nil
}

// hasHelp reports whether --help or -h is among the args.
func hasHelp(args []string) bool {
	for _, a := range args {
		if a == "--help" || a == "-h" || a == "-help" {
			return true
		}
	}
	return false
}
