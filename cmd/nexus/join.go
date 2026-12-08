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
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/transport"
)

func init() { Register("join", cmdJoin) }

const joinUsage = `usage: nexus join <code> [--via <addr>] [--via-relay <addr>] [--name <device-name>] [--listen :4433]

Join a network with a short join code (R02, R62). The code is the only
way in; inside the network there are no further gates.

  <code>            join code from the managing device (6+6 characters)
  --via <addr>      managing device address, host:port (default :4433
                    port when omitted). Also read from NEXUS_MANAGER.
                    The host may be a hostname or an IP address. I1
                    simplification: the manager address is passed in;
                    automatic discovery (rendezvous / LAN) is a later
                    iteration.
  --via-relay <addr>
                    join through the relay at this address (0x05 stream
                    relay) instead of dialing the manager direct, so a
                    successful join proves the relay path works. The
                    manager's identity must be in the local roster (a
                    re-join); without it the relay cannot name its
                    target and the join is refused.
  --name <name>     this device's name (default: local hostname)
  --listen <addr>   address this device will listen on when it later
                    runs nexus daemon (default :4433); the candidate
                    addresses advertised to the network use this port

Without --via-relay the join dials direct first and, if that fails,
falls back to the roster's relay candidates — but only when the local
roster already holds a third relay-capable node besides us and the
manager (a two-node roster has no candidates, so no fallback). A
first-time joiner with an empty local roster always dials direct.

On success the roster and the network root public key are written to the
local state (~/.nexus, or $NEXUS_HOME).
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
	if err := checkFlags(flags, "via", "via-relay", "name", "listen"); err != nil {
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
	var viaRelay *netip.AddrPort
	if flags["via-relay"] != "" {
		ra, err := parseManagerAddr(flags["via-relay"])
		if err != nil {
			return fmt.Errorf("bad --via-relay address %q: %w", flags["via-relay"], err)
		}
		viaRelay = &ra
	}

	deviceName := flags["name"]
	if deviceName == "" {
		deviceName, _ = os.Hostname()
	}
	if deviceName == "" {
		return fmt.Errorf("no device name: pass --name <name>")
	}

	// The advertised candidate addresses use the port this device will
	// listen on when it later runs nexus daemon (default :4433).
	listen := flags["listen"]
	if listen == "" {
		listen = ":4433"
	}
	listenAddr, err := normalizeListenAddr(listen)
	if err != nil {
		return fmt.Errorf("bad --listen %q: %w", listen, err)
	}

	store, err := identity.DefaultStore()
	if err != nil {
		return err
	}
	self, _ := store.Self()

	tr, err := transport.New(transport.Options{
		Credentials: store.Credentials(),
		DeviceName:  deviceName,
	})
	if err != nil {
		return fmt.Errorf("build transport: %w", err)
	}
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// The relay path needs the manager's identity (to name it in the
	// relay establishment frame) and relay candidates; both come from
	// the local roster when this device has joined before. A fresh
	// device has neither, and the join stays direct-only.
	adapted := relay.AdaptTransport(tr)
	entry, err := relay.JoinWithOptions(ctx, adapted, []netip.AddrPort{managerAddr}, code, deviceName, localAddrs(int(listenAddr.Port())), self, relay.JoinOptions{
		Pool:        relay.NewPool(adapted, store, self),
		ManagerPeer: managerPeerFromRoster(store, managerAddr),
		ViaRelay:    viaRelay,
	})
	if err != nil {
		return err
	}
	if err := store.ApplyJoinResult(*entry); err != nil {
		return fmt.Errorf("save roster: %w", err)
	}
	fmt.Printf("joined network as %s (%s)\n", deviceName, shortHex(self))
	fmt.Printf("  roster: %d devices, version %d\n", len(entry.Roster), entry.Version)
	// Full root public key fingerprint (hex, same value init prints on
	// the managing device). I1 does not verify the manager's identity
	// cryptographically (zero-PeerID dial trusts the returned root
	// key), so the operator must compare this fingerprint with the one
	// shown on the managing device before trusting the network; the
	// cryptographic fix is an I4 item.
	fmt.Printf("  root fingerprint (root public key): %s\n", hex.EncodeToString(entry.Root))
	fmt.Println("  verify: compare this fingerprint with the one shown on the managing device (nexus init / nexus invite) and only continue using the network if they match")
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

// managerPeerFromRoster resolves a manager address to the PeerID the
// local roster records for it, for the relay join path (the relay
// establishment frame must name its target). It returns the zero PeerID
// when the roster has no entry at that address — the join then stays
// direct-only, or fails clearly when --via-relay forced the relay path.
func managerPeerFromRoster(store *identity.FileStore, addr netip.AddrPort) core.PeerID {
	roster, err := store.Roster()
	if err != nil {
		return core.PeerID{}
	}
	for _, d := range roster {
		for _, a := range d.Addrs {
			if a == addr {
				return d.PeerID
			}
		}
	}
	return core.PeerID{}
}

// parseManagerAddr parses host[:port]; a bare host defaults to :4433.
// The host may be a hostname (resolved via the system resolver) or an
// IP literal. When resolution fails, the error from the old IP-only
// parser is returned so the message stays stable for garbage input.
func parseManagerAddr(s string) (netip.AddrPort, error) {
	if a, err := netip.ParseAddrPort(s); err == nil {
		return a, nil
	}
	hostport := s
	if _, _, err := net.SplitHostPort(s); err != nil {
		hostport = s + ":4433"
	}
	udp, err := net.ResolveUDPAddr("udp", hostport)
	if err != nil {
		if _, origErr := netip.ParseAddrPort(s + ":4433"); origErr != nil {
			return netip.AddrPort{}, origErr
		}
		return netip.AddrPort{}, err
	}
	addr, ok := netip.AddrFromSlice(udp.IP)
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("resolved address %v is not a valid IP", udp.IP)
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(udp.Port)), nil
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
