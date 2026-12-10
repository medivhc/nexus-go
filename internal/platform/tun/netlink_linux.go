package tun

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Minimal netlink client (Linux, NETLINK_ROUTE), just enough for the
// TUN driver: look a link up by name, bring it up, assign an IPv4
// address. It speaks raw netlink rather than shelling out to `ip`
// and rather than pulling in a netlink library: three requests, one
// reply shape each.
//
// Netlink framing (native byte order; every Linux target we build
// for is little-endian): a 16-byte header (length, type, flags,
// sequence, pid) followed by the request body and 4-byte-aligned
// attributes. ACK requests get exactly one NLMSG_ERROR (error 0 =
// success); GETLINK by name gets exactly one link record and no
// terminator.

const (
	iflaIfname  = unix.IFLA_IFNAME // interface name attribute (3; not 1 — 1 is IFLA_ADDRESS)
	ifaAddress  = unix.IFA_ADDRESS // interface address attribute
	ifaLocal    = unix.IFA_LOCAL   // local address attribute
	nlAlign     = 4
	readTimeout = 5 * time.Second
)

type netlinkConn struct {
	fd  int
	seq uint32
}

func newNetlink() (*netlinkConn, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	tv := unix.NsecToTimeval(readTimeout.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &netlinkConn{fd: fd}, nil
}

func (n *netlinkConn) Close() error { return unix.Close(n.fd) }

// rtAttr is one netlink attribute: type + raw value bytes.
type rtAttr struct {
	typ uint16
	val []byte
}

func (a rtAttr) encode() []byte {
	// Length covers the 4-byte attribute header + value, padded
	// to a 4-byte boundary.
	l := 4 + len(a.val)
	padded := (l + nlAlign - 1) &^ (nlAlign - 1)
	out := make([]byte, padded)
	binary.LittleEndian.PutUint16(out[0:2], uint16(l))
	binary.LittleEndian.PutUint16(out[2:4], a.typ)
	copy(out[4:], a.val)
	return out
}

// nlMessage is one parsed netlink reply: its type and payload.
type nlMessage struct {
	Type uint16
	Data []byte
}

// parseNetlinkMessages splits raw bytes from one recv into
// messages. A message length covers its 16-byte header; messages
// are 4-byte aligned.
func parseNetlinkMessages(b []byte) ([]nlMessage, error) {
	var out []nlMessage
	for len(b) >= unix.NLMSG_HDRLEN {
		l := int(binary.LittleEndian.Uint32(b[0:4]))
		if l < unix.NLMSG_HDRLEN || l > len(b) {
			return nil, fmt.Errorf("netlink: bad message length %d in %d bytes", l, len(b))
		}
		typ := binary.LittleEndian.Uint16(b[4:6])
		out = append(out, nlMessage{Type: typ, Data: b[unix.NLMSG_HDRLEN:l]})
		// Advance to the next 4-byte-aligned message.
		b = b[(l+nlAlign-1)&^(nlAlign-1):]
	}
	if len(b) != 0 {
		return nil, fmt.Errorf("netlink: %d trailing bytes", len(b))
	}
	return out, nil
}

// request sends one message and returns the reply messages. body is
// the request-specific struct bytes (IfInfomsg / IfAddrmsg).
//
// Reply shape depends on the flags: an ACK request gets exactly
// one NLMSG_ERROR (error 0 = success); a DUMP request gets a
// stream terminated by NLMSG_DONE; a plain request (GETLINK by
// name) gets exactly one data message and no terminator, so the
// loop must not wait for NLMSG_DONE — a single-link GETLINK has
// no terminator at all, and waiting for one hangs until the read
// timeout.
func (n *netlinkConn) request(msgType, flags uint16, body []byte, attrs ...rtAttr) ([]nlMessage, error) {
	n.seq++
	total := unix.NLMSG_HDRLEN + len(body)
	for _, a := range attrs {
		total += len(a.encode())
	}
	msg := make([]byte, total)
	binary.LittleEndian.PutUint32(msg[0:4], uint32(total))
	binary.LittleEndian.PutUint16(msg[4:6], msgType)
	binary.LittleEndian.PutUint16(msg[6:8], flags)
	binary.LittleEndian.PutUint32(msg[8:12], n.seq)
	// pid (12:16) stays 0: the kernel fills it in.
	copy(msg[unix.NLMSG_HDRLEN:], body)
	off := unix.NLMSG_HDRLEN + len(body)
	for _, a := range attrs {
		enc := a.encode()
		copy(msg[off:], enc)
		off += len(enc)
	}
	if err := unix.Send(n.fd, msg, 0); err != nil {
		return nil, fmt.Errorf("netlink send: %w", err)
	}
	dump := flags&unix.NLM_F_DUMP != 0
	var replies []nlMessage
	for {
		buf := make([]byte, 8192)
		nr, err := unix.Read(n.fd, buf)
		if err != nil {
			return nil, fmt.Errorf("netlink read: %w", err)
		}
		msgs, err := parseNetlinkMessages(buf[:nr])
		if err != nil {
			return nil, fmt.Errorf("netlink parse: %w", err)
		}
		for _, m := range msgs {
			switch m.Type {
			case unix.NLMSG_DONE:
				return replies, nil
			case unix.NLMSG_ERROR:
				if len(m.Data) < 4 {
					return nil, fmt.Errorf("netlink: short error reply")
				}
				errno := int32(binary.LittleEndian.Uint32(m.Data[0:4]))
				if errno != 0 {
					return nil, unix.Errno(-errno)
				}
				return replies, nil
			default:
				replies = append(replies, m)
			}
		}
		if !dump {
			// A plain request's reply is one datagram with no
			// terminator; anything else would be an error,
			// already handled above.
			return replies, nil
		}
	}
}

// linkIndex returns the interface index of the named link.
func (n *netlinkConn) linkIndex(name string) (int, error) {
	body := make([]byte, 16) // sizeof(IfInfomsg)
	body[0] = unix.AF_UNSPEC
	msgs, err := n.request(unix.RTM_GETLINK, unix.NLM_F_REQUEST, body,
		rtAttr{typ: iflaIfname, val: append([]byte(name), 0)})
	if err != nil {
		return 0, err
	}
	if len(msgs) == 0 {
		return 0, fmt.Errorf("no such interface %q", name)
	}
	if len(msgs[0].Data) < 16 {
		return 0, fmt.Errorf("short link reply for %q", name)
	}
	infomsg := *(*unix.IfInfomsg)(unsafe.Pointer(&msgs[0].Data[0]))
	return int(infomsg.Index), nil
}

// linkSetUp sets IFF_UP on the link (Change mask: only the UP bit).
func (n *netlinkConn) linkSetUp(ifindex int, name string) error {
	infomsg := unix.IfInfomsg{
		Family: unix.AF_UNSPEC,
		Index:  int32(ifindex),
		Flags:  unix.IFF_UP,
		Change: unix.IFF_UP,
	}
	body := (*(*[16]byte)(unsafe.Pointer(&infomsg)))[:]
	_, err := n.request(unix.RTM_NEWLINK, unix.NLM_F_REQUEST|unix.NLM_F_ACK, body)
	return err
}

// linkSetMTU sets the link MTU (RTM_NEWLINK + IFLA_MTU). Without
// this the interface keeps the kernel default (1500) while the
// daemon claims 1280 — the design MTU must be set on the live
// device, not just recorded in the config.
func (n *netlinkConn) linkSetMTU(ifindex int, mtu uint32) error {
	infomsg := unix.IfInfomsg{
		Family: unix.AF_UNSPEC,
		Index:  int32(ifindex),
	}
	body := (*(*[16]byte)(unsafe.Pointer(&infomsg)))[:]
	var v [4]byte
	binary.LittleEndian.PutUint32(v[:], mtu)
	_, err := n.request(unix.RTM_NEWLINK, unix.NLM_F_REQUEST|unix.NLM_F_ACK, body,
		rtAttr{typ: unix.IFLA_MTU, val: v[:]})
	return err
}

// addrAdd assigns prefix to the link (create or replace).
func (n *netlinkConn) addrAdd(ifindex int, prefix netip.Prefix) error {
	addr := prefix.Addr()
	if !addr.Is4() {
		return fmt.Errorf("netlink: only IPv4 addresses are supported, got %s", addr)
	}
	bits := prefix.Bits()
	addrmsg := unix.IfAddrmsg{
		Family:    unix.AF_INET,
		Prefixlen: uint8(bits),
		Index:     uint32(ifindex),
	}
	body := (*(*[8]byte)(unsafe.Pointer(&addrmsg)))[:]
	b := addr.As4()
	_, err := n.request(unix.RTM_NEWADDR,
		unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_REPLACE,
		body,
		rtAttr{typ: ifaLocal, val: b[:]},
		rtAttr{typ: ifaAddress, val: b[:]})
	return err
}
