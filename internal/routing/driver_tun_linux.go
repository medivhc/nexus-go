package routing

import (
	"github.com/medivhc/nexus-go/internal/platform/tun"
)

// Linux TUN driver for the routing engine (DESIGN §2: drivers only
// appear in internal/platform and in driver_*.go files; core never
// imports them). This file is the engine side of the TUN device:
// it opens the platform device the manager pumps packets through.
// The real work (device creation, address, link-up) is in
// internal/platform/tun; this file only adapts its error shape to
// the engine's caller.

// openTUNDevice opens the TUN device for the manager.
func openTUNDevice(cfg tun.Config) (tun.Device, error) {
	return tun.Open(cfg)
}

// TUNSupported reports whether this build can open a TUN device.
// Linux can (given privilege); other platforms return
// tun.ErrUnsupported from Open instead.
func TUNSupported() bool { return true }
