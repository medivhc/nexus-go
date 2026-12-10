package platform

import (
	"errors"
	"os"
)

// ErrServiceNotSupported reports that system-service installation is
// not available on this build.
//
// R146 (daemon system-level keep-alive installation: systemd unit,
// launchd plist, Windows service) is implemented on Linux (systemd),
// macOS (launchd) and Windows (Service Control Manager) since I5
// wave C3 (Linux/macOS) and wave B (Windows). Other platforms still
// return this error.
var ErrServiceNotSupported = errors.New("platform: system service installation not implemented on this platform (SCOPE R146)")

// ServiceState is the lifecycle state reported by a ServiceInstaller.
type ServiceState string

const (
	ServiceUnknown      ServiceState = "unknown"
	ServiceInstalled    ServiceState = "installed"
	ServiceNotInstalled ServiceState = "not-installed"
	ServiceRunning      ServiceState = "running"
	ServiceStopped      ServiceState = "stopped"
)

// ServiceInstaller installs the daemon as a system service
// (systemd/launchd/Windows Service, R146) so it starts at boot,
// restarts on crash, and — on Windows — outlives the login session
// that started it (I5 wave B, M-W1: a daemon started from an SSH
// session died with the session; a service does not).
type ServiceInstaller interface {
	Install() error
	Uninstall() error
	Start() error
	Stop() error
	// Restart stops and starts the installed service (R67: the
	// upgrade flow restarts the daemon after swapping in a new
	// binary). A service that is not running is started.
	Restart() error
	Status() (ServiceState, error)
}

// ServiceName is the system service name on every platform that
// implements R146.
const ServiceName = "nexus"

// ServiceDisplayName is the human-readable service name.
const ServiceDisplayName = "Nexus Daemon"

// ServiceDescription is the service description shown by the OS
// service manager.
const ServiceDescription = "Nexus personal distributed workspace daemon (QUIC mesh node)"

// serviceHomeDir resolves the state directory the service's daemon
// must use: $NEXUS_HOME when set, else the platform default. The
// service runs as LocalSystem (Windows) or root, whose own home is
// not the user's, so the installer pins the user's home into the
// service environment instead of letting the daemon resolve it
// under the service account.
func serviceHomeDir() (string, error) {
	if dir := os.Getenv("NEXUS_HOME"); dir != "" {
		return dir, nil
	}
	return DaemonHomeDir()
}

// serviceEnvEntry renders the single environment entry the service
// carries so its daemon finds the user's state directory.
func serviceEnvEntry(home string) string {
	return "NEXUS_HOME=" + home
}
