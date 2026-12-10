package routing

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/platform/tun"
	"github.com/medivhc/nexus-go/internal/relay"
)

// TUN (R43/R91) — the full node's virtual network card and the UDP
// forwarding that rides it.
//
// Design (decided in I5-B3; see also DESIGN.md M5 and the B3 report):
//
//   - TUN network: 100.64.0.0/10 (CGNAT). A device's TUN address is
//     derived deterministically from its PeerID (TUNAddressFor), so
//     no allocation protocol and no proto change are needed. The
//     interface address carries the /10 prefix, so the kernel
//     routes the whole TUN network through the device.
//   - Interface: "nexus0", MTU 1280.
//   - Two forwarding legs, both UDP-only (V1), both entered through
//     the TUN device — that ingress is what distinguishes R91 from
//     R102/R111 (same egress, SOCKS5 entry instead of TUN):
//     mesh leg: dst in the TUN network -> QUIC datagram (RFC 9221)
//     to the owning peer, framed (frame codec below); the peer
//     injects it into its own TUN device, or exits it to the
//     public internet when it is the addressed exit. Direct
//     connections only: a relayed connection cannot carry
//     datagrams (relay.Conn says so), and the failure is counted,
//     not hidden.
//     egress leg: dst public -> direct UDP dial from this node,
//     through a NAT session table; replies come back into the
//     TUN device (local sender) or as a datagram to the peer
//     that sent the packet (remote sender: this node as exit).
//   - Admission: datagrams are only honoured from roster members
//     that are not revoked (the same posture as the 0x03 service
//     dispatcher). Inside the network there are no gates beyond
//     that (SCOPE §2): no per-packet source validation, no
//     approvals.
//   - Limits, stated plainly: IPv4 UDP only (non-UDP / IPv6 /
//     fragmented packets are dropped and counted); mesh-leg UDP
//     payloads are capped at 1188 bytes (the datagram must fit one
//     UDP packet); no transit — a datagram addressed to a third
//     peer's TUN address is dropped, not re-forwarded; TCP over
//     TUN is not in V1.

// TUNNetwork is the nexus TUN network (CGNAT, RFC 6598). It is
// disjoint from the EasyTier mesh (10.144.144.0/24), the .internal
// DNS allocation range (198.18.0.0/15), loopback, and common LANs.
var TUNNetwork = netip.MustParsePrefix("100.64.0.0/10")

// TUNInterfaceName is the TUN interface name on Linux.
const TUNInterfaceName = "nexus0"

// TUNMTU is the TUN MTU in bytes.
const TUNMTU = 1280

// maxMeshDatagram caps one mesh-leg datagram frame (header +
// payload): a QUIC datagram must fit in a single UDP packet, so
// the frame stays at or under 1200 bytes. maxMeshPayload is the
// UDP payload that fits in it.
const (
	maxMeshDatagram = 1200
	maxMeshPayload  = maxMeshDatagram - tunFrameLen
)

// TUNAddressFor derives a device's TUN address from its PeerID:
// 100.64.0.0/10 with the low 22 bits from SHA-256(peerID)[0:3].
// Deterministic, so every node computes the same address for a
// peer without any allocation traffic; collisions are a birthday
// bound on 22 bits (~0.03% at 50 nodes, ~0.12% at 100) and a
// future manager-assigned allocation can replace the derivation
// without changing the wire format.
func TUNAddressFor(peer core.PeerID) netip.Addr {
	h := sha256.Sum256(peer[:])
	off := (uint32(h[0])<<16 | uint32(h[1])<<8 | uint32(h[2])) & 0x3FFFFF
	return netip.AddrFrom4([4]byte{100, 64 + byte(off>>16), byte(off >> 8), byte(off)})
}

// --- mesh datagram frame ---
//
//	[0]    magic 'N' (0x4E)
//	[1]    version 1
//	[2:6]  source IPv4 address
//	[6:8]  source port (big-endian)
//	[8:12] destination IPv4 address
//	[12:14] destination port (big-endian)
//	[14:]  UDP payload
//
// The frame rides a QUIC datagram (RFC 9221) on a direct
// connection. It is not a proto change: datagrams are already in
// the frozen transport/relay Conn interfaces, and the frame is
// M5-internal — no stream kind, no Connect RPC, no .proto edit.

const (
	tunFrameMagic   = 0x4E
	tunFrameVersion = 1
	tunFrameLen     = 14
)

func encodeTUNFrame(src, dst netip.AddrPort, payload []byte) []byte {
	out := make([]byte, tunFrameLen+len(payload))
	out[0] = tunFrameMagic
	out[1] = tunFrameVersion
	sa := src.Addr().As4()
	da := dst.Addr().As4()
	copy(out[2:6], sa[:])
	binary.BigEndian.PutUint16(out[6:8], src.Port())
	copy(out[8:12], da[:])
	binary.BigEndian.PutUint16(out[12:14], dst.Port())
	copy(out[14:], payload)
	return out
}

func decodeTUNFrame(b []byte) (src, dst netip.AddrPort, payload []byte, err error) {
	if len(b) < tunFrameLen {
		return src, dst, nil, fmt.Errorf("tun: datagram frame too short (%d bytes)", len(b))
	}
	if b[0] != tunFrameMagic || b[1] != tunFrameVersion {
		return src, dst, nil, fmt.Errorf("tun: datagram frame has bad magic/version (%02x/%d)", b[0], b[1])
	}
	src = netip.AddrPortFrom(netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), binary.BigEndian.Uint16(b[6:8]))
	dst = netip.AddrPortFrom(netip.AddrFrom4([4]byte{b[8], b[9], b[10], b[11]}), binary.BigEndian.Uint16(b[12:14]))
	return src, dst, b[tunFrameLen:], nil
}

// --- IPv4/UDP packet codec ---
//
// The TUN device moves raw IP packets. parseIPv4UDP extracts the
// UDP payload of an unfragmented IPv4 UDP packet; buildIPv4UDP
// constructs one (for replies and for injection into the local
// TUN device). Checksums are computed properly — the IPv4 header
// checksum is required, and a zero UDP checksum, while legal for
// IPv4, would hide corruption from the receiving stack.

// parse errors are sentinels so the drop counter can classify
// them with errors.Is instead of string matching.
var (
	errParseShort       = errors.New("tun: packet too short")
	errParseNonIPv4     = errors.New("tun: not an IPv4 packet")
	errParseNonUDP      = errors.New("tun: not a UDP packet")
	errParseFragment    = errors.New("tun: fragmented IPv4 packet (no reassembly in V1)")
	errParseBadChecksum = errors.New("tun: IPv4 header checksum mismatch")
)

func parseIPv4UDP(pkt []byte) (src, dst netip.AddrPort, payload []byte, err error) {
	if len(pkt) < 20 {
		return src, dst, nil, errParseShort
	}
	if pkt[0]>>4 != 4 {
		return src, dst, nil, errParseNonIPv4
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return src, dst, nil, errParseShort
	}
	total := int(binary.BigEndian.Uint16(pkt[2:4]))
	if total > len(pkt) {
		return src, dst, nil, errParseShort
	}
	pkt = pkt[:total]
	if ipv4Checksum(pkt[:ihl]) != 0 {
		return src, dst, nil, errParseBadChecksum
	}
	// Fragmented packets need reassembly; V1 drops them (counted).
	if pkt[6]&0x3f != 0 || pkt[7] != 0 {
		return src, dst, nil, errParseFragment
	}
	if pkt[9] != 17 {
		return src, dst, nil, errParseNonUDP
	}
	udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6]))
	if udpLen < 8 || ihl+udpLen > len(pkt) {
		return src, dst, nil, errParseShort
	}
	src = netip.AddrPortFrom(netip.AddrFrom4([4]byte{pkt[12], pkt[13], pkt[14], pkt[15]}), binary.BigEndian.Uint16(pkt[ihl:ihl+2]))
	dst = netip.AddrPortFrom(netip.AddrFrom4([4]byte{pkt[16], pkt[17], pkt[18], pkt[19]}), binary.BigEndian.Uint16(pkt[ihl+2:ihl+4]))
	return src, dst, pkt[ihl+8 : ihl+udpLen], nil
}

// parse errors are sentinels so the drop counter can classify
// them with errors.Is instead of string matching.
var ipv4IDCounter atomic.Uint32

func buildIPv4UDP(src, dst netip.AddrPort, payload []byte) []byte {
	total := 20 + 8 + len(payload)
	out := make([]byte, total)
	out[0] = 0x45 // version 4, IHL 5
	binary.BigEndian.PutUint16(out[2:4], uint16(total))
	binary.BigEndian.PutUint16(out[4:6], uint16(ipv4IDCounter.Add(1)))
	out[6] = 0x40 // DF, no fragmentation
	out[8] = 64   // TTL
	out[9] = 17   // UDP
	sa := src.Addr().As4()
	da := dst.Addr().As4()
	copy(out[12:16], sa[:])
	copy(out[16:20], da[:])
	binary.BigEndian.PutUint16(out[10:12], ipv4Checksum(out[:20]))
	binary.BigEndian.PutUint16(out[20:22], src.Port())
	binary.BigEndian.PutUint16(out[22:24], dst.Port())
	binary.BigEndian.PutUint16(out[24:26], uint16(8+len(payload)))
	copy(out[28:], payload)
	binary.BigEndian.PutUint16(out[26:28], udpChecksum(src.Addr(), dst.Addr(), out[20:]))
	return out
}

func ipv4Checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return uint16(^sum)
}

func udpChecksum(src, dst netip.Addr, udp []byte) uint16 {
	// Pseudo-header: src + dst + zero + protocol + UDP length.
	var sum uint32
	for _, a := range []netip.Addr{src, dst} {
		b := a.As4()
		sum += uint32(binary.BigEndian.Uint16(b[0:2]))
		sum += uint32(binary.BigEndian.Uint16(b[2:4]))
	}
	sum += 17
	sum += uint32(len(udp))
	for i := 0; i+1 < len(udp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udp[i : i+2]))
	}
	if len(udp)%2 == 1 {
		sum += uint32(udp[len(udp)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	if sum == 0xffff {
		// A computed checksum of 0 is transmitted as 0xffff: 0
		// means "no checksum" on the wire.
		return 0xffff
	}
	return uint16(^sum)
}

// --- TUN manager ---

// TUNStats is a snapshot of the manager's counters. Every counter
// is a packet count; drops are split by reason so a "forwarding
// does not work" report can say which leg refused the packet.
type TUNStats struct {
	PacketsRead     uint64
	PacketsInjected uint64
	ForwardedMesh   uint64
	ForwardedEgress uint64
	DatagramsSent   uint64
	DatagramsRecv   uint64
	DropShort       uint64
	DropNonIPv4     uint64
	DropNonUDP      uint64
	DropFragment    uint64
	DropBadChecksum uint64
	DropOversize    uint64
	DropNoPeer      uint64
	DropNoTransit   uint64
	DropNotMember   uint64
	DropBadFrame    uint64
	DropSendError   uint64
}

// tunStats holds the live atomic counters.
type tunStats struct {
	packetsRead     atomic.Uint64
	packetsInjected atomic.Uint64
	forwardedMesh   atomic.Uint64
	forwardedEgress atomic.Uint64
	datagramsSent   atomic.Uint64
	datagramsRecv   atomic.Uint64
	dropShort       atomic.Uint64
	dropNonIPv4     atomic.Uint64
	dropNonUDP      atomic.Uint64
	dropFragment    atomic.Uint64
	dropBadChecksum atomic.Uint64
	dropOversize    atomic.Uint64
	dropNoPeer      atomic.Uint64
	dropNoTransit   atomic.Uint64
	dropNotMember   atomic.Uint64
	dropBadFrame    atomic.Uint64
	dropSendError   atomic.Uint64
}

func (s *tunStats) snapshot() TUNStats {
	return TUNStats{
		PacketsRead: s.packetsRead.Load(), PacketsInjected: s.packetsInjected.Load(),
		ForwardedMesh: s.forwardedMesh.Load(), ForwardedEgress: s.forwardedEgress.Load(),
		DatagramsSent: s.datagramsSent.Load(), DatagramsRecv: s.datagramsRecv.Load(),
		DropShort: s.dropShort.Load(), DropNonIPv4: s.dropNonIPv4.Load(),
		DropNonUDP: s.dropNonUDP.Load(), DropFragment: s.dropFragment.Load(),
		DropBadChecksum: s.dropBadChecksum.Load(), DropOversize: s.dropOversize.Load(),
		DropNoPeer: s.dropNoPeer.Load(), DropNoTransit: s.dropNoTransit.Load(),
		DropNotMember: s.dropNotMember.Load(), DropBadFrame: s.dropBadFrame.Load(),
		DropSendError: s.dropSendError.Load(),
	}
}

// TUNConfig tunes a TUNManager. Zero values mean the defaults.
type TUNConfig struct {
	// Name is the interface name; "" means nexus0.
	Name string
	// MTU is the interface MTU; <= 0 means 1280.
	MTU int
	// DialTimeout bounds one mesh-leg dial; default 5s.
	DialTimeout time.Duration
	// SessionIdleTimeout reaps NAT sessions idle longer than
	// this; default 60s.
	SessionIdleTimeout time.Duration
	// Logger, if non-nil, receives one line per start/stop and
	// per dropped-packet class (rate-limited by the caller: the
	// manager logs only the first drop of each class per run...
	// no: it logs nothing per packet; drops are only counters).
	Logger interface {
		Printf(format string, args ...any)
	}
}

// natKey identifies one egress NAT session: the original sender
// (a TUN address) and the public destination.
type natKey struct {
	src netip.AddrPort
	dst netip.AddrPort
}

// natSession is one egress UDP flow. Replies come back on conn and
// go either into the local TUN device (replyPeer zero: the sender
// was a local application) or as a datagram to the peer that sent
// the packet (this node as exit). close is idempotent: the pump,
// the reaper, and Stop can all retire the same session.
type natSession struct {
	conn      *net.UDPConn
	replyPeer core.PeerID  // zero = reply into the local TUN device
	lastUsed  atomic.Int64 // UnixNano of the last packet either way
	done      chan struct{}
	closeOnce sync.Once
}

func (s *natSession) touch() { s.lastUsed.Store(time.Now().UnixNano()) }

func (s *natSession) close() {
	s.closeOnce.Do(func() {
		close(s.done)
		s.conn.Close()
	})
}

// TUNManager owns one TUN device and its forwarding loop. It is
// created by the daemon (full node) and stopped on shutdown. A
// nil Dialer means "no mesh leg": mesh-bound packets are dropped
// and counted (the daemon still forwards egress UDP).
type TUNManager struct {
	engine *Engine
	name   string
	mtu    int
	dialTO time.Duration
	idleTO time.Duration
	logger interface {
		Printf(format string, args ...any)
	}

	mu        sync.Mutex
	dev       tun.Device
	self      netip.Addr
	sessions  map[natKey]*natSession
	conns     map[core.PeerID]relay.Conn
	peerMap   map[netip.Addr]core.PeerID
	peerMapAt time.Time
	// admitCache remembers the HandleDatagram admission verdict
	// (roster member && not revoked) per peer, rebuilt at most
	// every 10s — the same TTL as peerMap. Without it every
	// inbound datagram pays two roster file reads (Roster for
	// membership + IsRevoked), one JSON parse each (m-1, I5 wave
	// B review). A revoked peer's datagrams can slip through for
	// up to one TTL after revocation, the same staleness the
	// peerMap already accepts for forwarding decisions.
	admitCache map[core.PeerID]admitEntry
	done       chan struct{}
	wg         sync.WaitGroup
	stats      tunStats
	// open creates the TUN device; openTUNDevice by default,
	// replaced by tests with a fake device so the forwarding
	// legs can be exercised without privilege.
	open func(tun.Config) (tun.Device, error)
}

// NewTUNManager builds a manager for engine. It opens nothing:
// Start does that, so a construction failure (no store, no self)
// is distinct from a device failure (no privilege, unsupported
// platform).
func NewTUNManager(engine *Engine, cfg TUNConfig) *TUNManager {
	name := cfg.Name
	if name == "" {
		name = TUNInterfaceName
	}
	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = TUNMTU
	}
	dialTO := cfg.DialTimeout
	if dialTO <= 0 {
		dialTO = 5 * time.Second
	}
	idleTO := cfg.SessionIdleTimeout
	if idleTO <= 0 {
		idleTO = 60 * time.Second
	}
	return &TUNManager{
		engine: engine, name: name, mtu: mtu, dialTO: dialTO, idleTO: idleTO,
		logger:   cfg.Logger,
		sessions: make(map[natKey]*natSession),
		conns:    make(map[core.PeerID]relay.Conn),
		open:     openTUNDevice,
	}
}

func (m *TUNManager) logf(format string, args ...any) {
	if m.logger != nil {
		m.logger.Printf(format, args...)
	}
}

// SelfAddr is this node's TUN address (zero before Start).
func (m *TUNManager) SelfAddr() netip.Addr { return m.selfAddr() }

// selfAddr reads the address under the mutex: Start writes it
// while the datagram handler may already be wired.
func (m *TUNManager) selfAddr() netip.Addr {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.self
}

// InterfaceName is the TUN interface name.
func (m *TUNManager) InterfaceName() string { return m.name }

// Stats returns a snapshot of the forwarding counters.
func (m *TUNManager) Stats() TUNStats { return m.stats.snapshot() }

// Start opens the TUN device (address = this node's derived TUN
// address with the /10 prefix, so the kernel routes the TUN
// network through it) and starts the packet loop. The device open
// is the only privileged step; a failure (ErrPermission on the
// sandbox, ErrUnsupported off Linux) is returned and the caller
// keeps the daemon running without TUN.
func (m *TUNManager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dev != nil {
		return errors.New("tun: manager already started")
	}
	addr := TUNAddressFor(m.engine.Self)
	dev, err := m.open(tun.Config{
		Name:    m.name,
		MTU:     m.mtu,
		Address: netip.PrefixFrom(addr, TUNNetwork.Bits()),
	})
	if err != nil {
		return err
	}
	m.dev = dev
	m.self = addr
	m.done = make(chan struct{})
	m.wg.Add(2)
	go m.readLoop()
	go m.reaper()
	m.logf("tun: interface %s up (%s, mtu %d)", m.name, addr, m.mtu)
	return nil
}

// Stop closes the device (the kernel removes the interface), all
// NAT sessions, and all cached mesh connections, then waits for
// the loops to exit. It is safe to call on a manager that never
// started.
func (m *TUNManager) Stop() error {
	m.mu.Lock()
	if m.dev == nil {
		m.mu.Unlock()
		return nil
	}
	close(m.done)
	dev := m.dev
	m.dev = nil
	sessions := m.sessions
	m.sessions = make(map[natKey]*natSession)
	conns := m.conns
	m.conns = make(map[core.PeerID]relay.Conn)
	m.mu.Unlock()

	_ = dev.Close()
	for _, s := range sessions {
		s.close()
	}
	for _, c := range conns {
		c.Close()
	}
	m.wg.Wait()
	m.logf("tun: interface %s down", m.name)
	return nil
}

// readLoop is the TUN ingress: one raw IP packet per Read, parsed
// and forwarded. Non-UDP / malformed packets are dropped and
// counted, never answered — a TUN device is not a service.
func (m *TUNManager) readLoop() {
	defer m.wg.Done()
	buf := make([]byte, 2048)
	for {
		m.mu.Lock()
		dev := m.dev
		done := m.done
		m.mu.Unlock()
		if dev == nil {
			return
		}
		n, err := dev.Read(buf)
		if err != nil {
			select {
			case <-done:
				return // Stop closed the device.
			default:
				// A read error means the device is gone (or
				// wedged): log it and stop the loop rather than
				// spinning on a dead fd. It is not a packet drop.
				m.logf("tun: read error: %v", err)
				return
			}
		}
		m.stats.packetsRead.Add(1)
		src, dst, payload, err := parseIPv4UDP(buf[:n])
		if err != nil {
			m.countParseDrop(err)
			continue
		}
		m.forwardPacket(src, dst, payload)
	}
}

// countParseDrop files a parse failure under the counter its
// sentinel names.
func (m *TUNManager) countParseDrop(err error) {
	switch {
	case errors.Is(err, errParseShort):
		m.stats.dropShort.Add(1)
	case errors.Is(err, errParseNonIPv4):
		m.stats.dropNonIPv4.Add(1)
	case errors.Is(err, errParseNonUDP):
		m.stats.dropNonUDP.Add(1)
	case errors.Is(err, errParseFragment):
		m.stats.dropFragment.Add(1)
	case errors.Is(err, errParseBadChecksum):
		m.stats.dropBadChecksum.Add(1)
	default:
		m.stats.dropShort.Add(1)
	}
}

// forwardPacket routes one UDP payload by its destination: our own
// TUN address is injected back (defensive: the kernel normally
// delivers it locally and it never reaches the TUN read side);
// the TUN network goes to the owning peer over a QUIC datagram;
// anything else goes out this node's egress (NAT).
func (m *TUNManager) forwardPacket(src, dst netip.AddrPort, payload []byte) {
	if dst.Addr() == m.selfAddr() {
		m.injectPacket(src, dst, payload)
		return
	}
	if TUNNetwork.Contains(dst.Addr()) {
		m.forwardMesh(src, dst, payload)
		return
	}
	m.forwardEgress(src, dst, payload, core.PeerID{}, src)
}

// forwardMesh sends one UDP payload to the peer that owns the
// destination TUN address, over a QUIC datagram. The connection
// is cached per peer and re-dialled once on a send failure.
func (m *TUNManager) forwardMesh(src, dst netip.AddrPort, payload []byte) {
	peer, ok := m.peerForAddr(dst.Addr())
	if !ok {
		m.stats.dropNoPeer.Add(1)
		return
	}
	if len(payload) > maxMeshPayload {
		m.stats.dropOversize.Add(1)
		return
	}
	frame := encodeTUNFrame(src, dst, payload)
	if err := m.sendDatagram(peer, frame); err != nil {
		m.stats.dropSendError.Add(1)
		return
	}
	m.stats.forwardedMesh.Add(1)
	m.stats.datagramsSent.Add(1)
}

// admitEntry is one cached HandleDatagram admission verdict.
type admitEntry struct {
	admitted bool
	at       time.Time
}

// isAdmitted reports whether peer may send inbound datagrams:
// roster member and not revoked. The verdict is cached per peer
// for 10s (same TTL as peerForAddr) so the per-datagram path does
// not re-read roster.json twice. Caller must not hold m.mu.
func (m *TUNManager) isAdmitted(peer core.PeerID) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.admitCache[peer]; ok && time.Since(e.at) <= 10*time.Second {
		return e.admitted
	}
	admitted := m.engine.isMember(peer) && !m.engine.isRevoked(peer)
	if m.admitCache == nil {
		m.admitCache = make(map[core.PeerID]admitEntry)
	}
	if len(m.admitCache) >= 256 {
		// Bound the map: drop verdicts older than the TTL.
		now := time.Now()
		for p, e := range m.admitCache {
			if now.Sub(e.at) > 10*time.Second {
				delete(m.admitCache, p)
			}
		}
	}
	m.admitCache[peer] = admitEntry{admitted: admitted, at: time.Now()}
	return admitted
}

// peerForAddr maps a TUN address to its roster device, through a
// cache rebuilt at most every 10s (the roster is a file read;
// rebuilding per packet would be a read per packet).
func (m *TUNManager) peerForAddr(addr netip.Addr) (core.PeerID, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.peerMap == nil || time.Since(m.peerMapAt) > 10*time.Second {
		m.peerMap = make(map[netip.Addr]core.PeerID)
		if roster, err := m.engine.Store.Roster(); err == nil {
			for _, d := range roster {
				m.peerMap[TUNAddressFor(d.PeerID)] = d.PeerID
			}
		}
		m.peerMapAt = time.Now()
	}
	peer, ok := m.peerMap[addr]
	return peer, ok
}

// sendDatagram sends one frame to peer on a cached direct
// connection, dialling (once) when there is none and re-dialling
// once when the cached one fails to send. A nil Dialer, a
// relayed connection (datagrams unavailable over relay), and a
// failed re-dial all surface as errors the caller counts.
func (m *TUNManager) sendDatagram(peer core.PeerID, frame []byte) error {
	if m.engine.Dialer == nil {
		return errors.New("tun: no dialer configured, cannot send a mesh datagram")
	}
	m.mu.Lock()
	conn, ok := m.conns[peer]
	m.mu.Unlock()
	if ok {
		if err := conn.SendDatagram(frame); err == nil {
			return nil
		}
		conn.Close()
		m.mu.Lock()
		delete(m.conns, peer)
		m.mu.Unlock()
	}
	dev, found := m.deviceByPeer(peer)
	if !found {
		return fmt.Errorf("tun: peer %x is not in the roster", peer[:4])
	}
	ctx, cancel := context.WithTimeout(context.Background(), m.dialTO)
	defer cancel()
	conn, err := m.engine.Dialer.Dial(ctx, peer, dev.Addrs)
	if err != nil {
		return fmt.Errorf("tun: dial %x: %w", peer[:4], err)
	}
	if err := conn.SendDatagram(frame); err != nil {
		conn.Close()
		return fmt.Errorf("tun: send datagram to %x: %w", peer[:4], err)
	}
	m.mu.Lock()
	m.conns[peer] = conn
	m.mu.Unlock()
	return nil
}

func (m *TUNManager) deviceByPeer(peer core.PeerID) (core.Device, bool) {
	roster, err := m.engine.Store.Roster()
	if err != nil {
		return core.Device{}, false
	}
	for _, d := range roster {
		if d.PeerID == peer {
			return d, true
		}
	}
	return core.Device{}, false
}

// forwardEgress sends one UDP payload to a public destination
// through a NAT session: the payload goes out on a socket dialled
// to dst, and the reply comes back to the original sender — into
// the local TUN device (replyPeer zero) or as a datagram to the
// peer that sent the packet (this node as exit).
func (m *TUNManager) forwardEgress(src, dst netip.AddrPort, payload []byte, replyPeer core.PeerID, replySrc netip.AddrPort) {
	key := natKey{src: src, dst: dst}
	m.mu.Lock()
	sess, ok := m.sessions[key]
	if !ok {
		conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(dst))
		if err != nil {
			m.mu.Unlock()
			m.stats.dropSendError.Add(1)
			return
		}
		sess = &natSession{conn: conn, replyPeer: replyPeer, done: make(chan struct{})}
		sess.touch()
		m.sessions[key] = sess
		m.wg.Add(1)
		go m.sessionPump(key, sess, src, dst)
	}
	sess.touch()
	m.mu.Unlock()
	if _, err := sess.conn.Write(payload); err != nil {
		m.stats.dropSendError.Add(1)
		return
	}
	m.stats.forwardedEgress.Add(1)
}

// sessionPump reads replies for one NAT session and routes each
// back to its sender.
func (m *TUNManager) sessionPump(key natKey, sess *natSession, src, dst netip.AddrPort) {
	defer m.wg.Done()
	buf := make([]byte, 2048)
	for {
		_ = sess.conn.SetReadDeadline(time.Now().Add(m.idleTO))
		n, err := sess.conn.Read(buf)
		if err != nil {
			select {
			case <-sess.done:
				return
			default:
			}
			// Idle timeout (or a dead socket): retire the session.
			// The reaper and Stop may retire it too; close is
			// idempotent.
			m.mu.Lock()
			if cur, ok := m.sessions[key]; ok && cur == sess {
				delete(m.sessions, key)
			}
			m.mu.Unlock()
			sess.close()
			return
		}
		sess.touch()
		payload := append([]byte(nil), buf[:n]...)
		if sess.replyPeer == (core.PeerID{}) {
			m.injectPacket(dst, src, payload)
		} else {
			frame := encodeTUNFrame(dst, src, payload)
			if err := m.sendDatagram(sess.replyPeer, frame); err != nil {
				m.stats.dropSendError.Add(1)
				continue
			}
			m.stats.datagramsSent.Add(1)
		}
	}
}

// injectPacket writes one UDP payload as an IP packet into the
// local TUN device (the kernel delivers it to the socket bound on
// the destination address).
func (m *TUNManager) injectPacket(src, dst netip.AddrPort, payload []byte) {
	m.mu.Lock()
	dev := m.dev
	m.mu.Unlock()
	if dev == nil {
		m.stats.dropSendError.Add(1)
		return
	}
	if _, err := dev.Write(buildIPv4UDP(src, dst, payload)); err != nil {
		m.stats.dropSendError.Add(1)
		return
	}
	m.stats.packetsInjected.Add(1)
}

// reaper closes NAT sessions idle longer than the idle timeout.
func (m *TUNManager) reaper() {
	defer m.wg.Done()
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-m.done:
			return
		case <-tick.C:
			now := time.Now()
			m.mu.Lock()
			for key, sess := range m.sessions {
				if now.Sub(time.Unix(0, sess.lastUsed.Load())) > m.idleTO {
					delete(m.sessions, key)
					sess.close()
				}
			}
			m.mu.Unlock()
		}
	}
}

// HandleDatagram is the relay.Server.DatagramHandler: one framed
// UDP payload arrived from peer over a QUIC datagram. Admission
// is roster membership + non-revocation (the service dispatcher's
// posture); anything else is dropped and counted. The frame's
// destination decides the leg: our own TUN address is injected
// into the local TUN device, a public address exits through this
// node (R91: this node as exit), a third peer's TUN address is
// dropped — no transit in V1.
func (m *TUNManager) HandleDatagram(ctx context.Context, peer core.PeerID, payload []byte) {
	_ = ctx
	m.stats.datagramsRecv.Add(1)
	if !m.isAdmitted(peer) {
		m.stats.dropNotMember.Add(1)
		return
	}
	src, dst, body, err := decodeTUNFrame(payload)
	if err != nil {
		m.stats.dropBadFrame.Add(1)
		return
	}
	if dst.Addr() == m.selfAddr() {
		m.injectPacket(src, dst, body)
		return
	}
	if TUNNetwork.Contains(dst.Addr()) {
		m.stats.dropNoTransit.Add(1)
		return
	}
	m.forwardEgress(src, dst, body, peer, src)
}

// deviceByTUNAddr finds the roster device holding a TUN address.
// It is the Explain helper: route explain names the device a TUN
// address belongs to instead of guessing.
func (e *Engine) deviceByTUNAddr(addr netip.Addr) (core.Device, bool) {
	// Normalize 4-in-6 literals (m-2): ::ffff:100.64.x.y is the
	// same address as 100.64.x.y, but == would miss it.
	addr = addr.Unmap()
	roster, err := e.Store.Roster()
	if err != nil {
		return core.Device{}, false
	}
	for _, d := range roster {
		if TUNAddressFor(d.PeerID) == addr {
			return d, true
		}
	}
	return core.Device{}, false
}
