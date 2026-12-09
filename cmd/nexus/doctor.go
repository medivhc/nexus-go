// Command doctor: one-click health check (DESIGN M11, SCOPE R94, R149).
//
//	nexus doctor [--json] [--include-remote] [--device <name>]
//
// The checks run in the daemon, behind the DoctorService control-plane
// API (proto/nexus/v1/doctor.proto): the CLI streams RunChecks and
// prints one line per check as it completes — ✓ pass, ! warn, ✗ fail.
// Failing checks print a second line with the next step in plain
// language — never a bare error code.
//
//	--device <name>     run the checks on a roster device instead
//	                    (remote diagnosis, P4): the local daemon
//	                    dials the peer and streams its checks back;
//	                    the peer is named by roster name or peer id
//
//	--json            print a machine-readable report instead:
//	                  {"checks":[{"name","status","detail","hint"}], "checked_at",
//	                   "summary","passed","warned","failed"}
//	--include-remote  include the peer-dial checks (default true);
//	                  --include-remote=false skips dialling peers
//
// The CLI never runs the checks itself: internal/doctor is the
// server's implementation, and this command only talks to it through
// control.DialLocal(). If the daemon is not running, or it predates
// DoctorService (I3 M3 work), the command fails with the cause and
// the next step instead of printing a fake report.
//
// Exit code: 0 when every check passes, 1 when any check fails.
// Warnings do not affect the exit code.
//
// Environment: NEXUS_HOME overrides the state directory (default ~/.nexus).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"connectrpc.com/connect"
	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/control"
	"github.com/medivhc/nexus-go/internal/doctor"
)

func init() { Register("doctor", runDoctor) }

const doctorHelp = `nexus doctor — one-click health check (R94)

Usage:
  nexus doctor [--json] [--include-remote] [--device <name>]

Runs the daemon's health checks (DoctorService) and prints one line
per check as it completes:

  ✓ state-dir     state directory exists and is writable
  ✓ identity      local identity key exists and parses
  ✓ roster        roster readable (empty roster is a warning: not joined yet)
  ✓ root-key      root public key present; notes managing vs non-managing device
  ✓ listener      daemon listening (via daemon.json + port probe)
  ✓ peer-dial/... each online roster peer dialled (3s timeout per peer)
  ✓ clock         roster LastSeen sanity vs local clock

A failing check prints a second line with the next step in plain language.

Flags:
  --json              print a machine-readable JSON report instead of the human lines
  --include-remote    include the peer-dial checks (default true);
                      --include-remote=false skips dialling peers
  --device <name>     remote diagnosis (P4): run the checks on a roster
                      device (name or peer id) instead of this one; the
                      local daemon dials the peer and streams its checks
                      back. A peer that cannot be reached reports one
                      fail "remote-dial" check with the next step.

The daemon must be running (start it with nexus daemon). If it
predates DoctorService the command fails honestly and says to restart
with a newer build — it never prints a local substitute report.

Exit code: 0 when every check passes, 1 when any check fails.
Warnings do not affect the exit code.

Environment:
  NEXUS_HOME   state directory (default ~/.nexus)
`

func runDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // usage is printed by us, not by flag
	jsonOut := fs.Bool("json", false, "print a machine-readable JSON report")
	includeRemote := fs.Bool("include-remote", true, "include peer-dial checks")
	device := fs.String("device", "", "run the checks on a roster device (remote diagnosis)")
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

	// The checks run in the daemon: one streaming RPC, no local
	// substitute. DialLocal fails plainly when the daemon is not
	// running (no daemon.json / no control_addr). --device runs the
	// remote variant (P4): the local daemon dials the peer and
	// streams its checks back; the rest of the flow is identical.
	c, err := control.DialLocal()
	if err != nil {
		return err
	}
	checks := make([]doctor.Check, 0, 8)
	if *device != "" {
		stream, err := c.Doctor.RunRemoteChecks(context.Background(), connect.NewRequest(&nexusv1.RunRemoteChecksRequest{
			Peer:          *device,
			IncludeRemote: *includeRemote,
		}))
		if err != nil {
			return doctorServiceError(err)
		}
		for stream.Receive() {
			ev := stream.Msg().GetCheck()
			if ev == nil {
				continue
			}
			check := eventToCheck(ev)
			checks = append(checks, check)
			if !*jsonOut {
				printCheck(os.Stdout, check)
			}
		}
		if err := stream.Err(); err != nil {
			return doctorServiceError(err)
		}
	} else {
		stream, err := c.Doctor.RunChecks(context.Background(), connect.NewRequest(&nexusv1.RunChecksRequest{
			IncludeRemote: *includeRemote,
		}))
		if err != nil {
			return doctorServiceError(err)
		}
		for stream.Receive() {
			ev := stream.Msg().GetCheck()
			if ev == nil {
				continue
			}
			check := eventToCheck(ev)
			checks = append(checks, check)
			if !*jsonOut {
				printCheck(os.Stdout, check)
			}
		}
		if err := stream.Err(); err != nil {
			return doctorServiceError(err)
		}
	}

	report := buildDoctorReport(checks)
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
		return exitForReport(report)
	}
	fmt.Printf("doctor: %s\n", report.Summary)
	return exitForReport(report)
}

// eventToCheck translates a proto CheckEvent into the local Check
// vocabulary. An unknown status is a failure, not a silent pass: the
// daemon sent something this CLI does not understand, and the hint
// says to upgrade.
func eventToCheck(ev *nexusv1.CheckEvent) doctor.Check {
	check := doctor.Check{
		Name:   ev.GetName(),
		Detail: ev.GetDetail(),
		Hint:   ev.GetHint(),
	}
	switch ev.GetStatus() {
	case "pass":
		check.Status = doctor.StatusPass
	case "warn":
		check.Status = doctor.StatusWarn
	case "fail":
		check.Status = doctor.StatusFail
	default:
		check.Status = doctor.StatusFail
		if check.Hint == "" {
			check.Hint = "the daemon returned a check status this nexus does not understand; upgrade nexus and re-run `nexus doctor`"
		}
	}
	return check
}

// buildDoctorReport assembles the summary line and counts for a set
// of streamed checks, in the same shape the local runner used to
// produce (the --json output is unchanged by the move to the
// service).
func buildDoctorReport(checks []doctor.Check) doctor.Report {
	report := doctor.Report{
		Checks:    checks,
		CheckedAt: time.Now(),
	}
	for _, c := range checks {
		switch c.Status {
		case doctor.StatusPass:
			report.Passed++
		case doctor.StatusWarn:
			report.Warned++
		case doctor.StatusFail:
			report.Failed++
		}
	}
	report.Summary = fmt.Sprintf("%d passed, %d warning, %d failed", report.Passed, report.Warned, report.Failed)
	return report
}

// doctorServiceError turns a DoctorService failure into a plain
// sentence with a next step. The important case is a daemon that
// predates the service: its mux has no DoctorService path, so the
// call answers Unimplemented (or 404/NotFound) — that is an honest
// "restart with a newer daemon", not a health result, and it must
// never be rendered as a passing or failing check.
func doctorServiceError(err error) error {
	var cerr *connect.Error
	if errors.As(err, &cerr) {
		switch cerr.Code() {
		case connect.CodeUnimplemented, connect.CodeNotFound:
			return fmt.Errorf("this daemon does not serve DoctorService yet (the daemon predates the I3 control-plane completion); restart it with a newer nexus build (`nexus daemon`), then re-run `nexus doctor`")
		case connect.CodeUnavailable:
			return fmt.Errorf("cannot reach the daemon's control plane: %v; start it with `nexus daemon` and re-run `nexus doctor`", err)
		}
	}
	return fmt.Errorf("doctor service failed: %v; re-run `nexus doctor`, and if it persists restart the daemon with `nexus daemon`", err)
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
