package main

import (
	"errors"
	"fmt"
	"os"
	"sort"
)

// version is the binary version, overridable at build time with
// -ldflags "-X main.version=<ver>". The upgrade flow (R67) builds
// the target binary with its version baked in this way and verifies
// the staged binary by running `<staged> version` before swapping
// it in, so this must stay a var, not a const.
var version = "0.1.0"

// Command is a CLI subcommand. Modules register their commands from their
// own files (e.g. cmd/nexus/doctor.go) via init functions; main.go itself
// is frozen after Step 0 so parallel modules never conflict on it —
// except by coordinator decision: the I2 integration added the
// exit-code mapping below (a command may return an error carrying an
// ExitCode, e.g. nexus run propagating the remote command's code),
// because no parallel module owns that behaviour.
// Every command must accept --help and be usable from --help alone (R21).
type Command func(args []string) error

var commands = map[string]Command{}

// Register adds a subcommand. Called from init functions in command files.
func Register(name string, cmd Command) { commands[name] = cmd }

func printUsage() {
	fmt.Println("nexus — personal distributed workspace network")
	fmt.Println("usage: nexus <command> ...")
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Println("  ", n)
	}
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	// Top-level help (B3, R21): `nexus --help`, `nexus -h` and
	// `nexus help` print the usage and exit 0, like every
	// subcommand's --help. Before this they fell through to
	// "unknown command".
	if os.Args[1] == "--help" || os.Args[1] == "-h" || os.Args[1] == "help" {
		printUsage()
		return
	}
	if os.Args[1] == "version" {
		fmt.Println("nexus", version)
		return
	}
	cmd, ok := commands[os.Args[1]]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		os.Exit(2)
	}
	if err := cmd(os.Args[2:]); err != nil {
		fmt.Fprintf(os.Stderr, "nexus %s: %v\n", os.Args[1], err)
		// A command may carry a remote exit code (nexus run): exit
		// with it instead of collapsing every failure to 1.
		var ec interface{ ExitCode() int }
		if errors.As(err, &ec) {
			os.Exit(ec.ExitCode())
		}
		os.Exit(1)
	}
}
