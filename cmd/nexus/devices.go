package main

import (
	"encoding/hex"
	"fmt"

	"github.com/medivhc/nexus-go/internal/identity"
)

func init() { Register("devices", cmdDevices) }

func cmdDevices(args []string) error {
	for _, a := range args {
		if a == "--help" || a == "-h" {
			fmt.Println("usage: nexus devices")
			fmt.Println()
			fmt.Println("List the devices in this network's roster: name, PeerID")
			fmt.Println("(first 8 hex characters), online status, and software")
			fmt.Println("version. The roster version is shown on the first line.")
			fmt.Println()
			fmt.Println("The roster is the list of who is in the network (R129);")
			fmt.Println("inside the network every member is fully trusted, so")
			fmt.Println("there are no roles or approvals to show here.")
			return nil
		}
	}
	if len(args) != 0 {
		return fmt.Errorf("usage: nexus devices [--help]")
	}
	s, err := identity.DefaultStore()
	if err != nil {
		return err
	}
	version, err := s.RosterVersion()
	if err != nil {
		return err
	}
	devices, err := s.Roster()
	if err != nil {
		return err
	}
	fmt.Printf("roster version %d — %d device(s)\n", version, len(devices))
	if len(devices) == 0 {
		fmt.Println("no devices yet: create a network first (nexus join <code> or init as manager)")
		return nil
	}
	fmt.Printf("%-20s %-10s %-7s %s\n", "NAME", "PEERID", "ONLINE", "VERSION")
	for _, d := range devices {
		online := "no"
		if d.Online {
			online = "yes"
		}
		fmt.Printf("%-20s %-10s %-7s %s\n",
			truncateName(string(d.Name), 20),
			hex.EncodeToString(d.PeerID[:])[:8],
			online,
			d.Version)
	}
	return nil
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
