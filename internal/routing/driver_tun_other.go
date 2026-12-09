//go:build !linux

package routing

import (
	"github.com/medivhc/nexus-go/internal/platform/tun"
)

// Non-Linux TUN driver for the routing engine (DESIGN §2: drivers
// only appear in internal/platform and in driver_*.go files). There
// is no TUN device to open here: macOS needs a Network Extension,
// Windows needs a wintun driver install (both R146 system-install
// work, wave C3). The manager surfaces the error and the daemon
// keeps serving QUIC without TUN.

// openTUNDevice always fails: TUN is not implemented on this
// platform in this track.
func openTUNDevice(cfg tun.Config) (tun.Device, error) {
	return nil, tun.ErrUnsupported
}

// TUNSupported reports whether this build can open a TUN device.
func TUNSupported() bool { return false }
