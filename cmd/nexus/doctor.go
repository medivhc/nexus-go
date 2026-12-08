// Command doctor: one-click health check (DESIGN M11, SCOPE R94, R149).
//
//	nexus doctor [--json]
//
// Runs the local checks in internal/doctor and prints one line per check
// as it completes: ✓ pass, ! warn, ✗ fail. Failing checks print a second
// line with the next step in plain language — never a bare error code.
//
//	--json   print a machine-readable report instead:
//	         {"checks":[{"name","status","detail","hint"}], "checked_at",
//	          "summary","passed","warned","failed"}
//
// Exit code: 0 when every check passes, 1 when any check fails. Warnings
// do not affect the exit code.
//
// Environment: NEXUS_HOME overrides the state directory (default ~/.nexus).
// The checks read local state (identity store) and dial roster peers
// through the M1 QUIC transport.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/doctor"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/transport"
)

func init() { Register("doctor", runDoctor) }

const doctorHelp = `nexus doctor — one-click health check (R94)

Usage:
  nexus doctor [--json]

Runs local health checks and prints one line per check as it completes:

  ✓ state-dir     state directory exists and is writable
  ✓ identity      local identity key exists and parses
  ✓ roster        roster readable (empty roster is a warning: not joined yet)
  ✓ root-key      root public key present; notes managing vs non-managing device
  ✓ listener      daemon listening (via daemon.json + port probe)
  ✓ peer-dial/... each online roster peer dialled (3s timeout per peer)
  ✓ clock         roster LastSeen sanity vs local clock

A failing check prints a second line with the next step in plain language.

Flags:
  --json   print a machine-readable JSON report instead of the human lines

Exit code: 0 when every check passes, 1 when any check fails.
Warnings do not affect the exit code.

Environment:
  NEXUS_HOME   state directory (default ~/.nexus)
`

func runDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // usage is printed by us, not by flag
	jsonOut := fs.Bool("json", false, "print a machine-readable JSON report")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			fmt.Print(doctorHelp)
			return nil
		}
		fmt.Fprint(os.Stderr, doctorHelp)
		return err
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected argument: %s\n", fs.Arg(0))
		fmt.Fprint(os.Stderr, doctorHelp)
		return fmt.Errorf("unexpected argument: %s", fs.Arg(0))
	}

	homeDir, err := doctor.ResolveHomeDir()
	if err != nil {
		return err
	}
	// Open the real identity store — but never create state as a side
	// effect of a read-only diagnostic: when no identity key exists
	// yet, run the checks against an empty reader so state-dir and
	// identity report fail instead of silently initialising.
	var store doctor.IdentityReader
	var tr transport.Transport
	if _, err := os.Stat(filepath.Join(homeDir, "identity.key")); err == nil {
		s, err := identity.DefaultStore()
		if err != nil {
			return err
		}
		store = s
		if t, err := transport.New(transport.Options{
			Credentials: s.Credentials(),
		}); err == nil {
			tr = t
			defer tr.Close()
		}
	} else {
		store = missingStore{}
	}
	runner, err := doctor.NewRunner(doctor.Options{
		HomeDir:   homeDir,
		Store:     store,
		Transport: tr,
	})
	if err != nil {
		return err
	}

	if *jsonOut {
		report := runner.Run(context.Background(), nil)
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
		return exitForReport(report)
	}

	report := runner.Run(context.Background(), func(c doctor.Check) {
		printCheck(os.Stdout, c)
	})
	fmt.Printf("doctor: %s\n", report.Summary)
	return exitForReport(report)
}

// printCheck renders one check as a human line, plus a hint line when the
// check did not pass.
func printCheck(w io.Writer, c doctor.Check) {
	var mark string
	switch c.Status {
	case doctor.StatusPass:
		mark = "✓"
	case doctor.StatusWarn:
		mark = "!"
	case doctor.StatusFail:
		mark = "✗"
	}
	fmt.Fprintf(w, "%s %-18s %s\n", mark, c.Name, c.Detail)
	if c.Status != doctor.StatusPass && c.Hint != "" {
		fmt.Fprintf(w, "  → %s\n", c.Hint)
	}
}

// exitForReport maps a report to the CLI exit contract: fail => error
// (main exits 1), anything else => nil (main exits 0).
func exitForReport(report doctor.Report) error {
	if report.HasFailure() {
		return fmt.Errorf("%s", report.Summary)
	}
	return nil
}

// missingStore is the IdentityReader used when no state directory exists
// yet: every read reports absence, so the checks fail honestly instead
// of the diagnostic creating state as a side effect.
type missingStore struct{}

func (missingStore) Self() (core.PeerID, ed25519.PrivateKey) { return core.PeerID{}, nil }
func (missingStore) Root() (identity.RootKey, error) {
	return identity.RootKey{}, identity.ErrNoRoot
}
func (missingStore) RootPublic() (ed25519.PublicKey, error) {
	return nil, identity.ErrNoRoot
}
func (missingStore) Roster() ([]core.Device, error) {
	return nil, errors.New("no state directory")
}
