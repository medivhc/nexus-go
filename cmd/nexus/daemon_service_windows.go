//go:build windows

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/platform"
	"golang.org/x/sys/windows/svc"
)

// runDaemonService runs the daemon as a Windows service (R146, I5
// wave B fix): the Service Control Manager owns the lifecycle, so
// the daemon starts without a login session and survives its end —
// the M-W1 failure was a daemon started from an SSH session dying
// with the session. The daemon itself runs through runDaemonCore
// with a stop channel instead of console signals (there is no
// console under the SCM).
func runDaemonService(opts daemonOpts) error {
	return svc.Run(platform.ServiceName, &daemonService{opts: opts})
}

type daemonService struct {
	opts daemonOpts
}

func (d *daemonService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}
	stopCh := make(chan struct{})
	errCh := make(chan error, 1)
	go func() { errCh <- runDaemonCore(d.opts, stopCh) }()

	// Wait until the daemon reports listening (daemon.json with
	// our pid) or dies, so a start failure is visible instead of
	// a service that claims to run.
	readyDeadline := time.After(60 * time.Second)
	readyTick := time.NewTicker(500 * time.Millisecond)
	defer readyTick.Stop()
	for {
		select {
		case err := <-errCh:
			if err != nil {
				return false, 1
			}
			return false, 0
		case <-readyDeadline:
			return false, 1
		case <-readyTick.C:
			if daemonReady() {
				goto running
			}
		}
	}
running:
	changes <- svc.Status{State: svc.Running, Accepts: accepted}
	for {
		select {
		case err := <-errCh:
			// The daemon died on its own: report stopped. A
			// non-zero exit lets the SCM recovery actions
			// (restart on crash) apply.
			if err != nil {
				return false, 1
			}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- svc.Status{State: svc.Running, Accepts: accepted}
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				close(stopCh)
				select {
				case <-errCh:
					return false, 0
				case <-time.After(30 * time.Second):
					return false, 1
				}
			}
		}
	}
}

// daemonReady reports whether this process's daemon has written its
// status file (written after the QUIC listener is up, before
// Serve starts accepting).
func daemonReady() bool {
	dir, err := identity.DefaultDir()
	if err != nil {
		return false
	}
	b, err := os.ReadFile(filepath.Join(dir, "daemon.json"))
	if err != nil {
		return false
	}
	var st struct {
		PID int `json:"pid"`
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return false
	}
	return st.PID == os.Getpid()
}
