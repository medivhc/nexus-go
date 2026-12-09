package platform

import "errors"

// ErrServiceNotSupported reports that system-service installation is
// not available on this build.
//
// R146 (daemon system-level keep-alive installation: systemd unit,
// launchd plist, Windows service) is wave C3, not this track: this
// package only reserves the interface position. NewServiceInstaller
// returns this error on every platform until C3 lands.
var ErrServiceNotSupported = errors.New("platform: system service installation not implemented (SCOPE R146, wave C3)")

// ServiceState is the lifecycle state reported by a ServiceInstaller.
type ServiceState string

const (
	ServiceUnknown      ServiceState = "unknown"
	ServiceInstalled    ServiceState = "installed"
	ServiceNotInstalled ServiceState = "not-installed"
	ServiceRunning      ServiceState = "running"
	ServiceStopped      ServiceState = "stopped"
)

// ServiceInstaller is the reserved hook point for R146: installing the
// daemon as a system service (systemd/launchd/Windows Service) so it
// starts at boot and restarts on crash. Interface only — no
// implementation exists yet; NewServiceInstaller always fails until
// wave C3.
type ServiceInstaller interface {
	Install() error
	Uninstall() error
	Start() error
	Stop() error
	Status() (ServiceState, error)
}

// NewServiceInstaller returns the ServiceInstaller for this platform,
// or ErrServiceNotSupported until R146 (wave C3) is implemented.
func NewServiceInstaller() (ServiceInstaller, error) {
	return nil, ErrServiceNotSupported
}
