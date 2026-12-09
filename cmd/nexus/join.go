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
	"github.com/medivhc/nexus-go/internal/platform"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/transport"
)

func init() { Register("join", cmdJoin) }

const joinUsage = `usage: nexus join <code> [--via <addr>] [--via-relay <addr>] [--name <device-name>] [--listen :4433]
       nexus join <bundle> [--via <addr>] [--via-relay <addr>] ...

Join a network with a short join code (R02, R62). The code is the only
way in; inside the network there are no further gates.

  <code>            join code from the managing device (6+6 characters)
  <bundle>          invite bundle from nexus invite
                    (nexus://join/<code>?manager=...&addr=...[&relay=...]):
                    the bundle supplies the code, the manager's PeerID
                    (as --expect-peer) and address (as --via), and a
                    relay (as --via-relay, with its PeerID verified at
                    dial time). An explicit --via / --via-relay /
                    --expect-peer overrides the bundle; a conflicting
                    --expect-peer is an error.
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
                    re-join) or supplied with --expect-peer (a first
                    join: the relay admits the not-yet-member on the
                    join marker, and the manager still decides on the
                    code). Without either, the relay cannot name its
                    target and the join is refused. Explicit
                    --via-relay is forced: if the relay is down the
                    join fails, it never falls back to direct. A
                    relay that came from an invite bundle is only a
                    suggestion — when it is unreachable the join
                    falls back to a direct dial of the bundle's
                    manager address and says so (review M5).
  --expect-peer <hex>
                    expect the manager to be this PeerID (64 hex
                    characters). Before the join code is presented,
                    the joiner asks the manager to sign a fresh nonce
                    with its device key (the identify pre-flight) and
                    verifies the signature under the expected PeerID
                    — on both the direct and the relayed dial, so the
                    relay path is authenticated end to end even
                    though TLS ends at the relay. A mismatch fails
                    fast: the code stays usable and the manager
                    admits nobody.
  --expect-root-fingerprint <hex>
                    expect the manager's network to have this root
                    public key fingerprint (64 hex characters, as
                    printed by nexus init / nexus invite on the
                    managing device). Like --expect-peer, it is
                    checked by the identify pre-flight before the
                    code is presented: the manager reports its root
                    public key under its device-key signature, and a
                    mismatch fails the join with the code unspent and
                    no phantom roster entry. Prefer --expect-peer
                    when the manager's PeerID is known; use this flag
                    when only the fingerprint is known.
                    The fingerprint is a public value, so this form
                    is only as strong as comparing it by hand: it
                    stops the joiner persisting a wrong network's
                    root, but a --via impostor can replay the public
                    fingerprint.
  --name <name>     this device's name (default: local hostname)
  --listen <addr>   address this device will listen on when it later
                    runs nexus daemon (default :4433); the candidate
                    addresses advertised to the network use this port,
                    and the daemon inherits it when started without
                    --listen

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
	if err := checkFlags(flags, "via", "via-relay", "name", "listen", "expect-peer", "expect-root-fingerprint"); err != nil {
		return err
	}
	code := ""
	if len(pos) > 0 {
		code = pos[0]
	}
	if code == "" {
		return fmt.Errorf("missing join code\n%s", joinUsage)
	}
	// Invite bundle (I4, legacy 7): nexus://join/<code>?manager=...
	// supplies the code, the manager's PeerID and addresses, and
	// optionally a relay. A bare code keeps the previous behaviour.
	var bundle *JoinBundle
	if strings.HasPrefix(code, "nexus://") {
		b, err := parseJoinBundle(code)
		if err != nil {
			return err
		}
		bundle = b
		code = b.Code
	}
	manager := flags["via"]
	if manager == "" {
		manager = os.Getenv("NEXUS_MANAGER")
	}
	var managerAddrs []netip.AddrPort
	if manager != "" {
		addrs, err := parseManagerAddrs(manager)
		if err != nil {
			return fmt.Errorf("bad manager address %q: %w", manager, err)
		}
		managerAddrs = addrs
	} else if bundle != nil {
		managerAddrs = bundle.ManagerAddrs
	} else {
		return fmt.Errorf("no manager address: pass --via <addr> or set NEXUS_MANAGER")
	}
	managerAddr := managerAddrs[0]
	var viaRelay []netip.AddrPort
	var expectRelay core.PeerID
	viaRelaySoft := false
	if flags["via-relay"] != "" {
		addrs, err := parseManagerAddrs(flags["via-relay"])
		if err != nil {
			return fmt.Errorf("bad --via-relay address %q: %w", flags["via-relay"], err)
		}
		viaRelay = addrs
	} else if bundle != nil && bundle.HasRelay {
		viaRelay = []netip.AddrPort{bundle.RelayAddr}
		expectRelay = bundle.Relay
		// The bundle's relay is a suggestion from invite time: if
		// it is offline the join falls back to a direct dial of
		// the bundle's manager address (review M5). An explicit
		// --via-relay above stays forced (no fallback).
		viaRelaySoft = true
	}
	// --expect-peer: 64 hex characters, the manager's PeerID.
	// --expect-root-fingerprint: 64 hex characters, the root public
	// key fingerprint printed by `nexus init` / `nexus invite`.
	// The two forms are separate flags because they are checked at
	// different points with different costs (see joinUsage): the
	// PeerID form fails fast on a direct dial before the code is
	// presented, the fingerprint form only after the answer. The
	// all-zero value is rejected for both: relay treats a zero
	// PeerID as "no expectation", so accepting it would silently
	// disable the check the user explicitly asked for (live-test
	// catch 2026-12-09: --expect-peer 0000…0 joined with only the
	// manual prompt).
	expectPeer, err := parseExpectFlag(flags, "expect-peer")
	if err != nil {
		return err
	}
	expectRootFingerprint, err := parseExpectFlag(flags, "expect-root-fingerprint")
	if err != nil {
		return err
	}
	if bundle != nil {
		if expectPeer == (core.PeerID{}) {
			expectPeer = bundle.Manager
		} else if expectPeer != bundle.Manager {
			return fmt.Errorf("--expect-peer %x conflicts with the bundle's manager %x", expectPeer, bundle.Manager)
		}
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

	// R148: the join handshake carries this machine's id, so the
	// manager records it in the new roster entry. Best-effort: an
	// unknown machine joins with an empty id.
	machineID, _ := platform.MachineID()
	tr, err := transport.New(transport.Options{
		Credentials: store.Credentials(),
		DeviceName:  deviceName,
		MachineID:   machineID,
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
	// device has neither, and the join stays direct-only — unless the
	// operator supplied the manager's identity with --expect-peer:
	// that is the manager PeerID asserted out of band, and it names
	// the relay target for a first join via relay (I2 Phase 1).
	// A bundle supplies the same identity (see above).
	managerPeer := core.PeerID{}
	for _, a := range managerAddrs {
		if p := managerPeerFromRoster(store, a); p != (core.PeerID{}) {
			managerPeer = p
			break
		}
	}
	if managerPeer == (core.PeerID{}) {
		managerPeer = expectPeer
	}
	adapted := relay.AdaptTransport(tr)
	entry, err := relay.JoinWithOptions(ctx, adapted, managerAddrs, code, deviceName, localAddrs(int(listenAddr.Port())), self, relay.JoinOptions{
		Pool:                  relay.NewPool(adapted, store, self),
		ManagerPeer:           managerPeer,
		ViaRelay:              viaRelay,
		ViaRelaySoft:          viaRelaySoft,
		ExpectRelay:           expectRelay,
		ExpectPeer:            expectPeer,
		ExpectRootFingerprint: expectRootFingerprint,
		// Downgrade notes (e.g. an unsigned response accepted
		// from an old manager) print to the operator.
		Logf: func(format string, args ...any) {
			fmt.Printf("  note: "+format+"\n", args...)
		},
	})
	if err != nil {
		return err
	}
	if err := store.ApplyJoinResult(*entry); err != nil {
		return fmt.Errorf("save roster: %w", err)
	}
	// N-1 (scheme A): record the configured listen address, as
	// init does — a bare `nexus daemon` on this device must listen
	// where its roster entry says it does. A failure only warns:
	// the roster entry stays as the fallback.
	if err := writeConfiguredListenAddr(store.Dir(), listenAddr); err != nil {
		fmt.Printf("  warning: could not record listen address %s: %v (daemon falls back to the roster address)\n", listenAddr, err)
	}
	// Record the manager for the roster syncer (I2 Phase 1): the entry
	// names it (authenticated connection peer); fall back to the
	// address match when an older peer left it blank. A missing
	// record only disables syncing until a re-join, so a failure to
	// write it warns instead of failing the join.
	mgrPeer := entry.Manager
	if mgrPeer == (core.PeerID{}) {
		mgrPeer = managerPeerFromRoster(store, managerAddr)
	}
	if mgrPeer == (core.PeerID{}) {
		fmt.Println("  warning: manager identity unknown; roster sync unavailable until re-join")
	} else if err := store.SetManager(mgrPeer, managerAddrsFor(store, mgrPeer, managerAddr)); err != nil {
		fmt.Printf("  warning: could not record manager for roster sync: %v\n", err)
	}
	fmt.Printf("joined network as %s (%s)\n", deviceName, shortHex(self))
	fmt.Printf("  roster: %d devices, version %d\n", len(entry.Roster), entry.Version)
	// Full root public key fingerprint (hex, same value init prints on
	// the managing device).
	fmt.Printf("  root fingerprint (root public key): %s\n", hex.EncodeToString(entry.Root))
	if expectPeer != (core.PeerID{}) || expectRootFingerprint != (core.PeerID{}) {
		// The identity check already ran inside Join, before this
		// result was persisted: the fingerprint above is the one
		// that was verified, not one still awaiting comparison.
		verified := "--expect-peer"
		if expectPeer == (core.PeerID{}) {
			verified = "--expect-root-fingerprint"
		} else if expectRootFingerprint != (core.PeerID{}) {
			verified = "--expect-peer and --expect-root-fingerprint"
		}
		fmt.Printf("  manager identity verified against %s\n", verified)
		return nil
	}
	// Without an expectation the join accepts an unsigned response
	// from an old manager per the legacy trust model (a "note:"
	// line above says so when that happens); a signed response is
	// verified regardless. So the operator must still compare this
	// fingerprint with the one shown on the managing device before
	// trusting the network; pass --expect-peer with the manager's
	// PeerID (or --expect-root-fingerprint with the fingerprint)
	// to have the join refuse an unsigned answer outright.
	fmt.Println("  verify: compare this fingerprint with the one shown on the managing device (nexus init / nexus invite) and only continue using the network if they match")
	return nil
}

// parseExpectFlag parses one 64-hex identity flag (--expect-peer or
// --expect-root-fingerprint). Absent means the zero PeerID (no check);
// a malformed, short, or all-zero value is an error, not a silent
// no-op.
func parseExpectFlag(flags map[string]string, name string) (core.PeerID, error) {
	var id core.PeerID
	if flags[name] == "" {
		return id, nil
	}
	b, err := hex.DecodeString(flags[name])
	if err != nil || len(b) != 32 {
		return id, fmt.Errorf("bad --%s %q: want 64 hex characters", name, flags[name])
	}
	copy(id[:], b)
	if id == (core.PeerID{}) {
		what := "manager identity"
		if name == "expect-root-fingerprint" {
			what = "root fingerprint"
		}
		return id, fmt.Errorf("bad --%s %q: the all-zero value is not a valid %s", name, flags[name], what)
	}
	return id, nil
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

// parseManagerAddrs parses host[:port] and returns EVERY address the
// host resolves to (N12): a hostname with both A and AAAA records
// yields both, so --via tries each in turn instead of only the first
// IP the resolver returned. A bare host defaults to :4433; an IP
// literal yields exactly itself. The order is the resolver's order,
// duplicates removed. When resolution fails, the error from the old
// IP-only parser is returned so the message stays stable for garbage
// input.
func parseManagerAddrs(s string) ([]netip.AddrPort, error) {
	if a, err := netip.ParseAddrPort(s); err == nil {
		return []netip.AddrPort{a}, nil
	}
	host, portStr, err := net.SplitHostPort(s)
	port := 4433
	if err == nil {
		p, perr := strconv.Atoi(portStr)
		if perr != nil || p <= 0 || p > 65535 {
			return nil, fmt.Errorf("bad port %q in %q", portStr, s)
		}
		port = p
	} else {
		host = s
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.AddrPort{netip.AddrPortFrom(ip.Unmap(), uint16(port))}, nil
	}
	// The lookup has its own budget (m10, fix-i4-review1): with a
	// Background context a hung resolver would hang the whole join
	// CLI, and the dial's 30s timeout never gets a chance to fire.
	dnsCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(dnsCtx, "ip", host)
	if err != nil {
		if _, origErr := netip.ParseAddrPort(s + ":4433"); origErr != nil {
			return nil, origErr
		}
		return nil, err
	}
	var out []netip.AddrPort
	seen := map[netip.AddrPort]bool{}
	for _, ip := range ips {
		// LookupNetIP already returns netip.Addr; Unmap turns the
		// IPv4-mapped ::ffff:127.0.0.1 form into plain 127.0.0.1.
		ap := netip.AddrPortFrom(ip.Unmap(), uint16(port))
		if !seen[ap] {
			seen[ap] = true
			out = append(out, ap)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("host %q resolved to no addresses", host)
	}
	return out, nil
}

// parseManagerAddr parses host[:port] and returns the first address
// (the old behaviour, kept for single-address callers: invite, bundle
// parsing). Use parseManagerAddrs when every resolved IP matters
// (--via, --via-relay).
func parseManagerAddr(s string) (netip.AddrPort, error) {
	addrs, err := parseManagerAddrs(s)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return addrs[0], nil
}

// managerAddrsFor returns the addresses to record for the manager:
// its current roster addresses first (they track the manager
// re-joining with new addresses), the --via address appended when it
// is not already there. The --via address is the one that
// demonstrably worked at join time, so it must survive in the record:
// when the roster's manager entry is stale (the :4433/:14533 case —
// init recorded the default port, the daemon listens elsewhere),
// the recorded --via address is the member's only way back to the
// manager, and ResolveManagerAddrs merges it into the dial
// candidates instead of letting the stale roster shadow it.
func managerAddrsFor(store *identity.FileStore, peer core.PeerID, via netip.AddrPort) []netip.AddrPort {
	var out []netip.AddrPort
	seen := map[netip.AddrPort]bool{}
	add := func(a netip.AddrPort) {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	if roster, err := store.Roster(); err == nil {
		for _, d := range roster {
			if d.PeerID == peer {
				for _, a := range d.Addrs {
					add(a)
				}
			}
		}
	}
	add(via)
	return out
}

// localAddrs returns this machine's non-loopback IPv4 addresses with the
// given port, for advertising as candidate addresses. Mesh addresses
// (10.144.144.0/24) come first so the printed manager address is the
// reachable one on a normal machine, then other RFC1918, then public.
// It never fails: worst case it returns loopback.
//
// Docker bridge interfaces are excluded (I1 live-test catch: racknerd
// advertised its own docker addresses and got CRYPTO_ERROR wrong peer
// when peers dialed them).
func localAddrs(port int) []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	}
	var ips []netip.Addr
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if skipContainerInterface(iface) {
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
			if addr, ok := netip.AddrFromSlice(ip.To4()); ok {
				ips = append(ips, addr)
			}
		}
	}
	out := orderAdvertisedAddrs(ips, port)
	if len(out) == 0 {
		out = []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	}
	return out
}

// orderAdvertisedAddrs orders interface addresses for the roster:
// mesh first, then other private, then public. The 198.18.0.0/15
// benchmarking range is dropped outright (minor 5): it holds the
// .internal DNS allocation range and local TUN-gateway addresses
// such as Clash's 198.18.0.1, which no peer can dial — SH-YF's
// roster carried 198.18.0.1:4433. WSL 172.x addresses are still
// advertised (they are ordinary RFC1918 from the IP's point of
// view); the dial leg deprioritises non-mesh private addresses
// (SortAddrsForJoiner), so a peer tries mesh first.
func orderAdvertisedAddrs(ips []netip.Addr, port int) []string {
	var mesh, private, other []string
	for _, ip := range ips {
		if relay.BenchmarkPrefix.Contains(ip) {
			continue
		}
		s := net.JoinHostPort(ip.String(), strconv.Itoa(port))
		switch {
		case relay.MeshPrefix.Contains(ip):
			mesh = append(mesh, s)
		case ip.IsPrivate():
			private = append(private, s)
		default:
			other = append(other, s)
		}
	}
	out := append(mesh, private...)
	return append(out, other...)
}

// sysfsNetRoot is the sysfs directory listing network interfaces
// (Linux). Tests point it at a fake tree; production leaves it at
// /sys/class/net.
var sysfsNetRoot = "/sys/class/net"

// skipContainerInterface reports whether iface is a container/bridge
// interface whose addresses must never be advertised: peers dialing
// them reach the local docker network, not this daemon.
//
// I4 (legacy 25): this used to match interface NAMES (docker0,
// br-*, veth*) — a name is not a property, and it missed every
// bridge that docker did not name that way (a user bridge called
// "br0", a podman bridge, a renamed veth). It now matches interface
// ATTRIBUTES, read from sysfs (Linux):
//
//   - the interface IS a bridge: /sys/class/net/<name>/bridge exists
//     (docker0, br-<id>, br0, any bridge);
//   - the interface is ENSLAVED to a bridge: /sys/class/net/<name>/master
//     exists (veth pairs attached to docker0/br-*, macvlan slaves).
//
// A name is never consulted: an interface called "vethXYZ" with no
// bridge/master attribute is a real interface and is kept, and a
// bridge called "eth0" is skipped. On non-Linux systems (no sysfs)
// the function returns false — the down/loopback flag filter above
// still applies — rather than guessing from names.
func skipContainerInterface(iface net.Interface) bool {
	if _, err := os.Stat(sysfsNetRoot + "/" + iface.Name + "/bridge"); err == nil {
		return true
	}
	if _, err := os.Stat(sysfsNetRoot + "/" + iface.Name + "/master"); err == nil {
		return true
	}
	return false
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
