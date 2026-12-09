// Package tun owns the TUN virtual network device of a full node
// (DESIGN M5, SCOPE R43).
//
// A full node brings up one TUN interface (Linux: "nexus0"). The
// kernel routes the nexus TUN network (100.64.0.0/10, see
// internal/routing.TUNNetwork) through it, so local applications can
// address any peer by its TUN address and the packets arrive here,
// as raw IP packets, for the routing layer to forward (R91). The
// device itself knows nothing about peers, forwarding, or the mesh:
// it only opens the device, configures the address, and moves raw IP
// packets.
//
// Platform matrix (I5-B3): Linux is implemented, hand-written in
// pure Go on golang.org/x/sys/unix — no CGO, no new dependency, so
// CGO_ENABLED=0 static builds are unaffected. macOS and Windows
// return ErrUnsupported: utun needs a Network Extension / system
// extension and wintun needs a signed driver install, both of which
// are system-install work (R146, wave C3), not the minimal system
// operations this track owns. Android's VpnService is B1's, not this
// package's.
package tun

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
)

// ErrUnsupported means TUN devices cannot be created on this
// platform by this build. Callers treat it as "this node is not a
// full node" (the daemon keeps serving QUIC without TUN), never as a
// fatal start error.
var ErrUnsupported = errors.New("tun: TUN devices are not supported on this platform")

// ErrPermission means the OS refused to create the TUN device:
// the process lacks CAP_NET_ADMIN (Linux) or the equivalent
// privilege. On the sandbox this is the normal outcome (the
// capability was revoked there); on a real machine run as root or
// with the capability.
var ErrPermission = errors.New("tun: permission denied creating the TUN device (needs CAP_NET_ADMIN / root)")

// DefaultMTU is the TUN MTU (routing.TUNMTU mirrors it): 1280 keeps
// a QUIC-encapsulated packet well under a 1500-byte path MTU and is
// the IPv6 minimum, which leaves room for a future IPv6 leg.
const DefaultMTU = 1280

// Config describes one TUN device.
type Config struct {
	// Name is the interface name ("nexus0"). Empty means the
	// platform default; on Linux an empty name lets the kernel
	// pick (tun0, tun1, ...), which callers should not rely on.
	Name string
	// MTU is the interface MTU in bytes. <= 0 means DefaultMTU.
	MTU int
	// Address is the interface address with its prefix, e.g.
	// 100.64.x.y/10. The prefix is what installs the connected
	// route for the TUN network: a /10 address makes the kernel
	// route the whole TUN network through this device, so no
	// separate route operation is needed.
	Address netip.Prefix
}

// Device is one open TUN device: raw IP packets, no packet-info
// header (Linux IFF_NO_PI). Read returns one IP packet per call;
// Write sends one IP packet to the kernel as if it arrived on the
// interface. Close destroys the device (the kernel removes a TUN
// interface when its last file descriptor closes) and unblocks any
// Read in progress with an error.
type Device interface {
	io.ReadWriter
	io.Closer
	// Name is the interface name the kernel assigned.
	Name() string
	// MTU is the interface MTU in bytes.
	MTU() int
	// Address is the configured interface address with prefix.
	Address() netip.Prefix
}

// validate checks the config before any syscall runs, so a bad
// config fails the same way on every platform.
func (c Config) validate() error {
	if c.Name != "" && len(c.Name) >= 16 {
		return fmt.Errorf("tun: interface name %q is too long (max 15 bytes)", c.Name)
	}
	if !c.Address.IsValid() || !c.Address.Addr().Is4() {
		return fmt.Errorf("tun: address %q must be a valid IPv4 prefix", c.Address)
	}
	if c.Address.Addr().IsLoopback() || c.Address.Addr().IsUnspecified() {
		return fmt.Errorf("tun: address %q is not usable as a TUN address", c.Address)
	}
	return nil
}

// mtu returns the effective MTU.
func (c Config) mtu() int {
	if c.MTU > 0 {
		return c.MTU
	}
	return DefaultMTU
}
