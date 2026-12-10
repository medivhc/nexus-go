package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/transport"
)

func init() { Register("devices", cmdDevices) }

const devicesUsage = `usage: nexus devices [--refresh]

List the devices in this network's roster: name, PeerID (first 8 hex
characters), online status, and software version. The roster version
is shown on the first line, with the roster's freshness (local cache
or just pulled, and when the daemon last synced).

  --refresh   pull the roster from the manager first (version query,
              then a pull only when the manager is newer), then list.
              The manager is the one recorded at join time. When the
              manager cannot be reached the local roster is still
              listed, but the command fails: the refresh genuinely did
              not happen, and the failure is reported, not hidden.

The roster is the list of who is in the network (R129); inside the
network every member is fully trusted, so there are no roles or
approvals to show here.
`

func cmdDevices(args []string) error {
	if hasHelp(args) {
		fmt.Print(devicesUsage)
		return nil
	}
	// --refresh is a bare boolean flag; parseMixedArgs expects every
	// flag to carry a value, so strip it before parsing.
	refresh := false
	rest := make([]string, 0, len(args))
	for _, a := range args {
		if a == "--refresh" {
			refresh = true
			continue
		}
		rest = append(rest, a)
	}
	pos, flags, err := parseMixedArgs(rest)
	if err != nil {
		return err
	}
	if err := checkFlags(flags); err != nil {
		return err
	}
	if len(pos) != 0 {
		return fmt.Errorf("usage: nexus devices [--refresh]")
	}
	s, err := identity.DefaultStore()
	if err != nil {
		return err
	}
	dir, err := identity.DefaultDir()
	if err != nil {
		return err
	}
	justRefreshed := false
	var refreshErr error
	if refresh {
		justRefreshed, refreshErr = refreshRoster(s)
	}
	version, err := s.RosterVersion()
	if err != nil {
		return err
	}
	devices, err := s.Roster()
	if err != nil {
		return err
	}
	st, stErr := readSyncStatus(dir)
	if stErr != nil {
		fmt.Printf("warning: %v\n", stErr)
	}
	fmt.Printf("roster version %d — %d device(s)\n", version, len(devices))
	fmt.Println(freshnessLine(st, justRefreshed, isManagingDevice(s)))
	if rec, err := s.Manager(); err == nil {
		fmt.Printf("manager: %s\n", hex.EncodeToString(rec.Peer[:])[:8])
	}
	if len(devices) == 0 {
		fmt.Println("no devices yet: create a network first (nexus join <code> or init as manager)")
	} else {
		fmt.Printf("%-20s %-10s %-7s %-8s %-30s %s\n", "NAME", "PEERID", "ONLINE", "VERSION", "CAPS", "MACHINE")
		for _, d := range devices {
			online := "no"
			if d.Online {
				online = "yes"
			}
			fmt.Printf("%-20s %-10s %-7s %-8s %-30s %s\n",
				truncateName(string(d.Name), 20),
				hex.EncodeToString(d.PeerID[:])[:8],
				online,
				d.Version,
				strings.Join(enabledCaps(d.Caps), ","),
				shortMachineID(d.MachineID))
		}
		printSameMachineGroups(devices)
	}
	// The refresh failure is reported after the listing: the stale
	// roster is still useful to see, but the command must fail so a
	// caller cannot mistake it for a fresh one. A refresh that
	// succeeded but found the roster already current is not a failure.
	if refreshErr != nil {
		return fmt.Errorf("refresh failed (keeping last known roster version %d): %w", version, refreshErr)
	}
	return nil
}

// refreshRoster runs one roster pull in this process (the CLI has no IPC
// to the daemon yet; the M3 control plane is I2 Phase 2). It reports
// whether the pull happened; the caller still lists the local roster on
// failure. The sync status file is updated on success so the freshness
// line reflects this pull.
func refreshRoster(s *identity.FileStore) (bool, error) {
	// The managing device has no manager to pull from: its roster
	// is authoritative. Refreshing it is a no-op, not a failure —
	// before this fix it failed with "no manager recorded" and the
	// daemon's syncer logged the same failure every 5 minutes
	// (legacy 21).
	if isManagingDevice(s) {
		fmt.Println("this device is the manager; the local roster is authoritative (no sync needed)")
		return false, nil
	}
	self, _ := s.Self()
	deviceName := deviceNameFromRoster(s, self)
	tr, err := transport.New(transport.Options{
		Credentials: s.Credentials(),
		DeviceName:  deviceName,
	})
	if err != nil {
		return false, fmt.Errorf("build transport: %w", err)
	}
	defer tr.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	adapted := relay.AdaptTransport(tr)
	res, err := relay.RefreshOnce(ctx, adapted, s, relay.NewPool(adapted, s, self), self)
	if err != nil {
		return false, err
	}
	dir, err := identity.DefaultDir()
	if err == nil {
		st := relay.SyncStatus{Version: res.Version, LastSyncUnix: time.Now().Unix()}
		if rec, rerr := s.Manager(); rerr == nil {
			st.ManagerHex = hex.EncodeToString(rec.Peer[:])
		}
		_ = writeSyncStatus(dir, st)
	}
	if res.Current {
		fmt.Printf("roster already current at version %d\n", res.Version)
	} else {
		fmt.Printf("refreshed roster to version %d (%d devices)\n", res.Version, res.Devices)
	}
	if res.UnsignedResponse {
		fmt.Println("warning: manager sent an unsigned roster; accepted per the legacy trust model (upgrade the manager to a build that signs responses)")
	}
	return true, nil
}

func truncateName(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 3 {
		return s[:n]
	}
	return s[:n-3] + "..."
}

// enabledCaps lists the capability labels a device actually supports
// (R148): a cap with value "0" is explicitly unsupported (files=0
// on every I5 daemon — the protocol is not in the tree yet) and is
// not listed; an absent cap is a downgrade, also not listed. The
// result is sorted, so the column is stable run to run.
func enabledCaps(caps core.CapabilitySet) []string {
	out := make([]string, 0, len(caps))
	for name, v := range caps {
		if v != "" && v != "0" {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// shortMachineID renders the machine id the way the PEERID column
// renders the peer id: the first 8 characters, "-" when the device
// never reported one (admitted by an older binary, or the platform
// could not provide one).
func shortMachineID(id string) string {
	if id == "" {
		return "-"
	}
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// printSameMachineGroups notes the devices that share one machine
// (R148): two roster entries with the same MachineID are nodes on
// the same physical/virtual machine — e.g. a daemon and a second
// node on one laptop. Entries with no machine id are never grouped:
// "unknown" is not an identity.
func printSameMachineGroups(devices []core.Device) {
	groups := map[string][]string{}
	order := []string{}
	for _, d := range devices {
		if d.MachineID == "" {
			continue
		}
		if _, ok := groups[d.MachineID]; !ok {
			order = append(order, d.MachineID)
		}
		groups[d.MachineID] = append(groups[d.MachineID], string(d.Name))
	}
	for _, id := range order {
		names := groups[id]
		if len(names) < 2 {
			continue
		}
		fmt.Printf("same machine: %s share machine %s\n", strings.Join(names, ", "), shortMachineID(id))
	}
}

// hasHelpFlag reports whether args ask for help; shared by the
// identity commands (each must be usable from --help alone, R21).
func hasHelpFlag(args []string) bool {
	for _, a := range args {
		if a == "--help" || a == "-h" {
			return true
		}
	}
	return false
}
