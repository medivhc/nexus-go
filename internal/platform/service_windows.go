//go:build windows

package platform

import (
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// NewServiceInstaller returns the Windows ServiceInstaller for the
// "nexus" service (R146, I5 wave B fix). Installing, starting and
// stopping a service needs administrator rights; without them the
// SCM calls fail and Install/Start return the SCM error.
func NewServiceInstaller() (ServiceInstaller, error) {
	return &windowsInstaller{}, nil
}

// IsServiceProcess reports whether this process was started by the
// Windows Service Control Manager (parent is services.exe in
// session 0). The daemon checks this before its normal foreground
// startup: under the SCM it must run the service main loop instead.
func IsServiceProcess() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

type windowsInstaller struct{}

// serviceStateTimeout is how long Start/Stop/Uninstall wait for the
// SCM to report the target state.
const serviceStateTimeout = 60 * time.Second

func (w *windowsInstaller) Install() error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("platform: locate nexus binary: %w", err)
	}
	home, err := serviceHomeDir()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("platform: connect to service manager: %w", err)
	}
	defer m.Disconnect()
	if _, err := m.OpenService(ServiceName); err == nil {
		return fmt.Errorf("platform: service %q is already installed (run `nexus service uninstall` first)", ServiceName)
	}
	s, err := m.CreateService(ServiceName, exe, mgr.Config{
		DisplayName: ServiceDisplayName,
		Description: ServiceDescription,
		StartType:   mgr.StartAutomatic,
	}, "daemon")
	if err != nil {
		return fmt.Errorf("platform: create service %q: %w (installing a service needs administrator rights)", ServiceName, err)
	}
	defer s.Close()
	// The service runs as LocalSystem, whose home is not the
	// user's: pin the user's state directory into the service
	// environment so the daemon uses the same identity, roster
	// and daemon.json as the CLI.
	if err := setServiceEnv(ServiceName, serviceEnvEntry(home)); err != nil {
		_ = s.Delete()
		return err
	}
	// R146 keep-alive: restart the daemon on crash (twice, a
	// minute apart), resetting the failure count after a day
	// without failures.
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: time.Minute},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}, 86400); err != nil {
		_ = s.Delete()
		return fmt.Errorf("platform: set service recovery actions: %w", err)
	}
	return nil
}

func (w *windowsInstaller) Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("platform: connect to service manager: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return fmt.Errorf("platform: service %q is not installed", ServiceName)
		}
		return fmt.Errorf("platform: open service %q: %w", ServiceName, err)
	}
	defer s.Close()
	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err != nil {
			return fmt.Errorf("platform: stop service %q for uninstall: %w", ServiceName, err)
		}
		if err := waitServiceState(s, svc.Stopped, serviceStateTimeout); err != nil {
			return fmt.Errorf("platform: service %q did not stop for uninstall: %w", ServiceName, err)
		}
	}
	if err := s.Delete(); err != nil {
		return fmt.Errorf("platform: delete service %q: %w", ServiceName, err)
	}
	return nil
}

func (w *windowsInstaller) Start() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("platform: connect to service manager: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return fmt.Errorf("platform: service %q is not installed (run `nexus service install` first)", ServiceName)
		}
		return fmt.Errorf("platform: open service %q: %w", ServiceName, err)
	}
	defer s.Close()
	if err := s.Start(); err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return nil
		}
		return fmt.Errorf("platform: start service %q: %w", ServiceName, err)
	}
	if err := waitServiceState(s, svc.Running, serviceStateTimeout); err != nil {
		return fmt.Errorf("platform: service %q did not reach running: %w", ServiceName, err)
	}
	return nil
}

func (w *windowsInstaller) Stop() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("platform: connect to service manager: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return fmt.Errorf("platform: service %q is not installed", ServiceName)
		}
		return fmt.Errorf("platform: open service %q: %w", ServiceName, err)
	}
	defer s.Close()
	if _, err := s.Control(svc.Stop); err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return nil
		}
		return fmt.Errorf("platform: stop service %q: %w", ServiceName, err)
	}
	if err := waitServiceState(s, svc.Stopped, serviceStateTimeout); err != nil {
		return fmt.Errorf("platform: service %q did not stop: %w", ServiceName, err)
	}
	return nil
}

// Restart stops the service (when running) and starts it again
// (R67: the upgrade flow restarts the daemon after swapping in a
// new binary).
func (w *windowsInstaller) Restart() error {
	if err := w.Stop(); err != nil {
		return err
	}
	return w.Start()
}

func (w *windowsInstaller) Status() (ServiceState, error) {
	m, err := mgr.Connect()
	if err != nil {
		return ServiceUnknown, fmt.Errorf("platform: connect to service manager: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return ServiceNotInstalled, nil
		}
		return ServiceUnknown, fmt.Errorf("platform: open service %q: %w", ServiceName, err)
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return ServiceUnknown, fmt.Errorf("platform: query service %q: %w", ServiceName, err)
	}
	switch st.State {
	case svc.Running:
		return ServiceRunning, nil
	case svc.Stopped:
		return ServiceStopped, nil
	default:
		// StartPending / StopPending / Paused: transitional,
		// report unknown rather than a wrong steady state.
		return ServiceUnknown, nil
	}
}

// waitServiceState polls the SCM until the service reports state
// or timeout elapses.
func waitServiceState(s *mgr.Service, state svc.State, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == state {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("still %s after %s", stateName(st.State), timeout)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func stateName(state svc.State) string {
	switch state {
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "start-pending"
	case svc.StopPending:
		return "stop-pending"
	case svc.Running:
		return "running"
	case svc.ContinuePending:
		return "continue-pending"
	case svc.PausePending:
		return "pause-pending"
	case svc.Paused:
		return "paused"
	default:
		return fmt.Sprintf("state %d", int(state))
	}
}

// setServiceEnv writes one REG_MULTI_SZ "Environment" value under
// the service's registry key (HKLM\SYSTEM\CurrentControlSet\
// Services\<name>). The SCM passes these entries to the service
// process at start, so the daemon finds the user's state dir.
func setServiceEnv(name, entry string) error {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Services\`+name, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("platform: open service registry key: %w", err)
	}
	defer key.Close()
	if err := key.SetStringsValue("Environment", []string{entry}); err != nil {
		return fmt.Errorf("platform: set service environment: %w", err)
	}
	return nil
}
