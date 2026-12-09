//go:build !windows

package platform

// NewServiceInstaller returns the ServiceInstaller for this
// platform. On Windows it manages the "nexus" service (R146, I5
// wave B); on other platforms it returns ErrServiceNotSupported.
func NewServiceInstaller() (ServiceInstaller, error) {
	return nil, ErrServiceNotSupported
}

// IsServiceProcess reports whether this process was started by a
// service manager. Always false on non-Windows builds.
func IsServiceProcess() bool {
	return false
}
