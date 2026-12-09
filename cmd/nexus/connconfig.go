package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
)

func init() { Register("connconfig", cmdConnConfig) }

const connconfigUsage = `usage:
  nexus connconfig issue --relays <name-or-peer,...> [--rendezvous <addr,...>] [--transit true|false] [--max-hops N]
  nexus connconfig show

Connection config (R126): the root-signed connection policy — which
relays members may use, which rendezvous endpoints, whether transit
is allowed, how many hops a transit may take. Only the managing
device can issue one (it holds the root key); members receive it on
their next roster sync and apply it on receipt and at startup.

  issue   sign a new config (version = previous + 1) and save it as
          connconfig.json in the state dir. The manager serves it to
          members on their next pull, and applies it to its own pool
          within ~10s (the daemon re-reads the file). Omitted flags
          keep the previous value; --relays is required for the first
          issue. --relays "" clears the allowlist (any relay member).
          Relay names are roster device names (case-insensitive) or
          hex PeerIDs (full or a unique prefix of at least 8 chars).
  show    print the config this device holds (issued on the manager,
          received on a member), or the default policy when none.

Examples:
  nexus connconfig issue --relays racknerd
  nexus connconfig issue --relays racknerd,nu-sh-1217 --transit false
  nexus connconfig show
`

func cmdConnConfig(args []string) error {
	if len(args) == 0 || hasHelpFlag(args) {
		fmt.Print(connconfigUsage)
		return nil
	}
	switch args[0] {
	case "issue":
		return cmdConnConfigIssue(args[1:])
	case "show":
		return cmdConnConfigShow(args[1:])
	default:
		return fmt.Errorf("unknown connconfig subcommand %q\n\n%s", args[0], connconfigUsage)
	}
}

func cmdConnConfigIssue(args []string) error {
	_, flags, err := parseMixedArgs(args)
	if err != nil {
		return err
	}
	if err := checkFlags(flags, "relays", "rendezvous", "transit", "max-hops"); err != nil {
		return err
	}
	store, err := identity.DefaultStore()
	if err != nil {
		return err
	}
	root, err := store.Root()
	if err != nil {
		if errors.Is(err, identity.ErrNotManagingDevice) {
			return fmt.Errorf("connection configs can only be issued on the managing device (this device does not hold the root key); run this on the device that ran `nexus init`")
		}
		return fmt.Errorf("read root key: %w", err)
	}
	dir := store.Dir()
	prev, err := relay.LoadSignedConnConfig(dir)
	if err != nil {
		return err
	}
	var cfg relay.ConnectionConfig
	if prev == nil {
		cfg = relay.DefaultConnectionConfig()
	} else {
		cfg = prev.Config
	}
	// --relays: required for the first issue (there is no previous
	// allowlist to keep); an explicit empty value clears it.
	relaysFlag, hasRelays := flags["relays"]
	if prev == nil && !hasRelays {
		return fmt.Errorf("--relays is required for the first issue (name the relay(s) members may use, e.g. --relays racknerd)")
	}
	if hasRelays {
		relays, err := resolveRelayPeers(store, relaysFlag)
		if err != nil {
			return err
		}
		cfg.Relays = relays
	}
	if rv, ok := flags["rendezvous"]; ok {
		cfg.Rendezvous = splitCommaList(rv)
	}
	if tv, ok := flags["transit"]; ok {
		parsed, err := strconv.ParseBool(strings.TrimSpace(tv))
		if err != nil {
			return fmt.Errorf("--transit takes true or false, got %q", tv)
		}
		cfg.TransitAllowed = parsed
	}
	if mv, ok := flags["max-hops"]; ok {
		parsed, err := strconv.Atoi(strings.TrimSpace(mv))
		if err != nil || parsed < 0 {
			return fmt.Errorf("--max-hops takes a non-negative integer, got %q", mv)
		}
		cfg.MaxHops = parsed
	}
	cfg.Version = 1
	if prev != nil {
		cfg.Version = prev.Config.Version + 1
	}
	sig, err := relay.SignConnectionConfig(root, cfg)
	if err != nil {
		return fmt.Errorf("sign connection config: %w", err)
	}
	signed := relay.SignedConnectionConfig{Config: cfg, Signature: sig}
	if err := relay.SaveSignedConnConfig(dir, signed); err != nil {
		return err
	}
	names := peerNames(store)
	relays := "any relay member"
	if len(cfg.Relays) > 0 {
		parts := make([]string, len(cfg.Relays))
		for i, p := range cfg.Relays {
			parts[i] = displayPeer(names, p)
		}
		relays = strings.Join(parts, ", ")
	}
	fmt.Printf("connection config v%d issued\n", cfg.Version)
	fmt.Printf("  relays:     %s\n", relays)
	fmt.Printf("  rendezvous: %s\n", rendezvousString(cfg.Rendezvous))
	fmt.Printf("  transit:    %v (max hops %d)\n", cfg.TransitAllowed, cfg.MaxHopsEffective())
	fmt.Println("  members pick it up on their next roster sync; this daemon applies it within ~10s.")
	return nil
}

func cmdConnConfigShow(args []string) error {
	if _, flags, err := parseMixedArgs(args); err != nil {
		return err
	} else if err := checkFlags(flags); err != nil {
		return err
	}
	store, err := identity.DefaultStore()
	if err != nil {
		return err
	}
	dir := store.Dir()
	signed, err := relay.LoadSignedConnConfig(dir)
	if err != nil {
		return err
	}
	if signed == nil {
		d := relay.DefaultConnectionConfig()
		fmt.Println("no connection config stored (default policy in force)")
		fmt.Printf("  relays:     any relay member\n")
		fmt.Printf("  rendezvous: the manager\n")
		fmt.Printf("  transit:    %v (max hops %d)\n", d.TransitAllowed, d.MaxHopsEffective())
		return nil
	}
	cfg := signed.Config
	names := peerNames(store)
	relays := "any relay member"
	if len(cfg.Relays) > 0 {
		parts := make([]string, len(cfg.Relays))
		for i, p := range cfg.Relays {
			parts[i] = displayPeer(names, p)
		}
		relays = strings.Join(parts, ", ")
	}
	fmt.Printf("connection config v%d\n", cfg.Version)
	fmt.Printf("  relays:     %s\n", relays)
	fmt.Printf("  rendezvous: %s\n", rendezvousString(cfg.Rendezvous))
	fmt.Printf("  transit:    %v (max hops %d)\n", cfg.TransitAllowed, cfg.MaxHopsEffective())
	return nil
}

// resolveRelayPeers turns a comma-separated list of roster device
// names (case-insensitive) or hex PeerIDs (full, or a unique prefix of
// at least 8 chars) into PeerIDs. Every entry must name a roster
// member — an allowlist entry the pool can never select is a typo,
// not a policy. An empty string clears the list (any relay member).
func resolveRelayPeers(store *identity.FileStore, arg string) ([]core.PeerID, error) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return nil, nil
	}
	roster, err := store.Roster()
	if err != nil {
		return nil, err
	}
	var out []core.PeerID
	for _, item := range splitCommaList(arg) {
		if isHexString(item) {
			peer, err := resolvePeer(item)
			if err != nil {
				return nil, err
			}
			if !inRoster(roster, peer) {
				return nil, fmt.Errorf("relay %q is not in the roster (only roster members can relay)", item)
			}
			out = append(out, peer)
			continue
		}
		var match core.PeerID
		matches := 0
		for _, d := range roster {
			if strings.EqualFold(string(d.Name), item) {
				match = d.PeerID
				matches++
			}
		}
		switch matches {
		case 0:
			return nil, fmt.Errorf("no device in the roster is named %q", item)
		case 1:
			out = append(out, match)
		default:
			return nil, fmt.Errorf("name %q matches %d devices; use a hex PeerID instead", item, matches)
		}
	}
	return out, nil
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
			return false
		}
	}
	return true
}

func inRoster(roster []core.Device, peer core.PeerID) bool {
	for _, d := range roster {
		if d.PeerID == peer {
			return true
		}
	}
	return false
}

// peerNames maps PeerID to the roster name (or a short hex fallback)
// for display.
func peerNames(store *identity.FileStore) map[core.PeerID]string {
	names := map[core.PeerID]string{}
	roster, err := store.Roster()
	if err != nil {
		return names
	}
	for _, d := range roster {
		names[d.PeerID] = string(d.Name)
	}
	return names
}

func splitCommaList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// displayPeer renders a relay peer as its roster name, or a short hex
// fallback when it has left the roster since the config was issued.
func displayPeer(names map[core.PeerID]string, p core.PeerID) string {
	if name, ok := names[p]; ok && name != "" {
		return name
	}
	return hex.EncodeToString(p[:])[:12]
}

func rendezvousString(rv []string) string {
	if len(rv) == 0 {
		return "the manager"
	}
	return strings.Join(rv, ", ")
}
