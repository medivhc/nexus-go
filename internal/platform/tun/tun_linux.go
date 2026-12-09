package tun

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Linux TUN driver (R43): /dev/net/tun + TUNSETIFF, then netlink
// for link-up and address assignment. Pure Go, no CGO, no exec of
// `ip`: every operation is a syscall through golang.org/x/sys/unix,
// so the driver works in a CGO_ENABLED=0 static binary and does not
// depend on userspace tools being installed.

const (
	iffTUN    = 0x0001 // TUN device (no Ethernet headers)
	iffNoPI   = 0x1000 // no 4-byte packet-information header
	ifreqSize = 40     // struct ifreq is 40 bytes on Linux
)

// linuxDevice is a TUN device on Linux.
type linuxDevice struct {
	file    *os.File
	name    string
	mtu     int
	address netip.Prefix
}

func (d *linuxDevice) Read(p []byte) (int, error)  { return d.file.Read(p) }
func (d *linuxDevice) Write(p []byte) (int, error) { return d.file.Write(p) }
func (d *linuxDevice) Close() error                { return d.file.Close() }
func (d *linuxDevice) Name() string                { return d.name }
func (d *linuxDevice) MTU() int                    { return d.mtu }
func (d *linuxDevice) Address() netip.Prefix       { return d.address }

// Open creates a TUN device, assigns cfg.Address, and brings the
// link up. The address prefix installs the connected route for the
// TUN network, so no explicit route step exists. On EPERM the
// error wraps ErrPermission: the sandbox (no CAP_NET_ADMIN) hits
// this, and the caller must surface it as "TUN unavailable here",
// not as a crash.
//
// The device is opened O_NONBLOCK: Go's os.File then drives it
// through the runtime poller (TUN supports poll), so Read blocks
// until a packet arrives and SetReadDeadline works. A blocking
// open gives a File whose Read fails with "not pollable" — the
// poller is only engaged for non-blocking fds.
//
// Ordering matters: the os.File is created only AFTER TUNSETIFF
// and link-up. A TUN fd reports EPOLLERR while unattached (and
// while the interface is down), and the runtime latches that as a
// sticky eventErr — any Read after that fails with "not pollable"
// even once the device is up and has packets. Creating the File
// last means epoll first sees an attached, up device.
func Open(cfg Config) (Device, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, mapOpenError(err)
	}
	name, err := tunSetIFF(fd, cfg.Name)
	if err != nil {
		unix.Close(fd)
		return nil, mapOpenError(err)
	}
	if err := configureDevice(name, cfg.Address, cfg.mtu()); err != nil {
		unix.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "/dev/net/tun")
	if f == nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tun: open /dev/net/tun: bad file descriptor")
	}
	return &linuxDevice{file: f, name: name, mtu: cfg.mtu(), address: cfg.Address}, nil
}

// mapOpenError turns a device-open failure into the sentinel the
// caller branches on. EPERM/EACCES mean "no privilege here"
// (sandbox, unprivileged container); anything else passes through
// with context.
func mapOpenError(err error) error {
	if errors.Is(err, os.ErrPermission) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		return fmt.Errorf("%w: %v", ErrPermission, err)
	}
	return fmt.Errorf("tun: open /dev/net/tun: %w", err)
}

// tunSetIFF issues TUNSETIFF for a TUN device without packet-info
// headers and returns the interface name the kernel assigned.
// ifreq layout (Linux, all arches): 16 bytes name, then the flags
// as a 16-bit value at offset 16; the rest is padding.
func tunSetIFF(fd int, name string) (string, error) {
	var req [ifreqSize]byte
	copy(req[:16], name)
	// Flags are a uint16 at offset 16 (little-endian on every
	// Linux arch we build for; the value is < 256 either way).
	flags := uint16(iffTUN | iffNoPI)
	req[16] = byte(flags)
	req[17] = byte(flags >> 8)
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&req[0])))
	if errno != 0 {
		return "", errno
	}
	// The kernel NUL-terminates the name it assigned.
	n := 0
	for n < 16 && req[n] != 0 {
		n++
	}
	return string(req[:n]), nil
}

// configureDevice brings the link up, sets the MTU and assigns
// the address via netlink. It runs after TUNSETIFF, while the
// device still has no address — and before the os.File is created
// (see Open).
func configureDevice(name string, address netip.Prefix, mtu int) error {
	nl, err := newNetlink()
	if err != nil {
		return fmt.Errorf("tun: netlink: %w", err)
	}
	defer nl.Close()
	ifindex, err := nl.linkIndex(name)
	if err != nil {
		return fmt.Errorf("tun: find interface %s: %w", name, err)
	}
	if err := nl.linkSetUp(ifindex, name); err != nil {
		return fmt.Errorf("tun: bring %s up: %w", name, err)
	}
	if err := nl.linkSetMTU(ifindex, uint32(mtu)); err != nil {
		return fmt.Errorf("tun: set MTU %d on %s: %w", mtu, name, err)
	}
	if err := nl.addrAdd(ifindex, address); err != nil {
		return fmt.Errorf("tun: assign %s to %s: %w", address, name, err)
	}
	return nil
}
