package main

import (
	"fmt"

	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/platform"
)

func init() { Register("service", cmdService) }

const serviceUsage = `usage: nexus service <install|uninstall|start|stop|status>

Install the daemon as a system service (R146), so it starts at boot,
restarts on crash, and outlives the session that started it.

  install    install the service (starts automatically at boot)
  uninstall  stop (if running) and remove the service
  start      start the installed service
  stop       stop the running service
  status     report the service state (running/stopped/not-installed)

Windows only in this round: a daemon started from an SSH session dies
with the session (M-W1, I5 wave B), a service does not. The service
runs "nexus daemon" with no arguments, using the state directory
of the user who installed it (pinned via the service environment);
the daemon listens on the address configured at init/join time (or
the last --listen it was started with) — a custom --listen is
inherited by the service, not reset to the :4433 default.
"nexus doctor" and the other CLI commands keep working against
that same directory. Installing, starting and stopping need
administrator rights.
`

func cmdService(args []string) error {
	if hasHelp(args) || len(args) == 0 {
		fmt.Print(serviceUsage)
		return nil
	}
	switch args[0] {
	case "install", "uninstall", "start", "stop", "status":
	default:
		return fmt.Errorf("unknown service subcommand %q (want install|uninstall|start|stop|status)", args[0])
	}
	inst, err := platform.NewServiceInstaller()
	if err != nil {
		return err
	}
	switch args[0] {
	case "install":
		if err := inst.Install(); err != nil {
			return err
		}
		dir, dirErr := identity.DefaultDir()
		if dirErr != nil {
			fmt.Println("nexus service installed (starts automatically at boot)")
			return nil
		}
		fmt.Printf("nexus service installed (state: %s; starts automatically at boot)\n", dir)
		return nil
	case "uninstall":
		if err := inst.Uninstall(); err != nil {
			return err
		}
		fmt.Println("nexus service uninstalled")
		return nil
	case "start":
		if err := inst.Start(); err != nil {
			return err
		}
		fmt.Println("nexus service started")
		return nil
	case "stop":
		if err := inst.Stop(); err != nil {
			return err
		}
		fmt.Println("nexus service stopped")
		return nil
	case "status":
		st, err := inst.Status()
		if err != nil {
			return err
		}
		fmt.Printf("nexus service: %s\n", st)
		return nil
	}
	return nil
}
