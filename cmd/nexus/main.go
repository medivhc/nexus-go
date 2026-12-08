package main

import (
	"fmt"
	"os"
	"sort"
)

const version = "0.1.0"

// Command is a CLI subcommand. Modules register their commands from their
// own files (e.g. cmd/nexus/doctor.go) via init functions; main.go itself
// is frozen after Step 0 so parallel modules never conflict on it.
// Every command must accept --help and be usable from --help alone (R21).
type Command func(args []string) error

var commands = map[string]Command{}

// Register adds a subcommand. Called from init functions in command files.
func Register(name string, cmd Command) { commands[name] = cmd }

func main() {
	if len(os.Args) < 2 {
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
		os.Exit(2)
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
		os.Exit(1)
	}
}
