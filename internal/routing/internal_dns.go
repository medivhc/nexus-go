package routing

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
)

// internalDNS is a minimal authoritative DNS server for the
// .internal namespace, answering from 127.0.0.1 only. It exists
// because mihomo's UDP path is IP-only: before a UDP datagram
// reaches a proxy, mihomo resolves its domain target to an IP
// (Base.ResolveUDP / processPacket.ResolveUDP), and the SOCKS5
// outbound then addresses the datagram to that IP — the domain
// never reaches the nexus-internal SOCKS5 server. A .internal
// name has no public DNS answer, so without this authority every
// UDP .internal packet died at "can't resolve ip" after falling
// through to MATCH,DIRECT (the DOMAIN-SUFFIX rule also needed
// `udp: true` on the proxy — see renderEntryYAML).
//
// The authority allocates one stable address per .internal name
// from 198.18.0.0/15 (CGNAT/benchmarking space: unroutable, so a
// leaked address goes nowhere) and records the mapping, so the
// SOCKS5 layer can reverse an allocated address back to the
// service name it stands for. mihomo is pointed at it with a
// nameserver-policy for +.internal; public names never reach it
// (REFUSED), and .internal names never reach public DNS (R105).
type internalDNS struct {
	mu     sync.Mutex
	byName map[string]netip.Addr
	byIP   map[netip.Addr]string
	next   uint32 // next suffix to allocate (1-based)
	udp    *net.UDPConn
	tcp    net.Listener
	done   chan struct{}
	once   sync.Once
}

// internalDNSRange is the allocation range, for the reverse-lookup
// gate (only addresses this authority could have handed out are
// ever reversed).
var internalDNSRange = netip.MustParsePrefix("198.18.0.0/15")

// internalDNSTTL is the TTL on allocated answers: short, because
// the mapping is per-daemon-lifetime and must not outlive it.
const internalDNSTTL = 60

// internalDNSBindAttempts bounds the bind retry in newInternalDNS.
// One attempt is the normal path (a fresh UDP :0 port whose TCP number
// is free); retries only happen when the TCP number is already held
// or falls in an excluded range, which is rare per attempt but real
// under socket churn (see below).
const internalDNSBindAttempts = 8

// newInternalDNS starts the .internal DNS authority on one ephemeral
// port shared by UDP and TCP.
//
// The bind is NOT atomic: the kernel hands UDP :0 a free UDP port P,
// but UDP and TCP port spaces are independent, so P's TCP number may
// already be held — by an unrelated listener, or by an established
// connection whose local (ephemeral) port is P. On a busy machine
// that is a ~1-2% chance per Start under test churn (xc probe:
// 30/2000 collisions with 300 held loopback connections, 2/2000 bare;
// the occupant was identified in /proc/net/tcp as a LISTEN socket in
// one case and an ESTABLISHED connection's local port in the other).
// A single attempt therefore flakes Entry.Start with
// "bind: address already in use" about once per fifty Starts —
// exactly the failure the coordinator caught in merged -count=10
// runs (127.0.0.1:50780). On Windows the same shape fails with
// WSAEACCES instead ("forbidden by its access permissions") when
// the drawn port falls in an excluded range — three occurrences on
// SH-YF (ports 63381, 55031, 59243) — and the pre-C4 predicate
// (errors.Is EADDRINUSE) never matched the raw Winsock errno there
// at all (see bind_retryable_windows.go). So a retryable TCP
// failure closes the UDP socket and retries with a fresh ephemeral
// port; any other error returns immediately. The first-attempt
// success path is byte-identical to the old behaviour (same ports,
// same listeners, same error strings).
func newInternalDNS() (*internalDNS, error) {
	var lastErr error
	for attempt := 0; attempt < internalDNSBindAttempts; attempt++ {
		d, err := bindInternalDNS()
		if err == nil {
			return d, nil
		}
		lastErr = err
		if !isBindRetryable(err) {
			return nil, err
		}
		// Retryable: drop the UDP socket and try a fresh
		// ephemeral port (the TCP number of the next draw is
		// independent of this one).
	}
	return nil, fmt.Errorf("%w (after %d attempts)", lastErr, internalDNSBindAttempts)
}

// bindInternalDNS is one bind attempt: UDP :0, then TCP on the same
// number. On TCP failure the UDP socket is closed, so a retry starts
// from a clean slate.
func bindInternalDNS() (*internalDNS, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	udp, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("routing: internal DNS listen udp: %w", err)
	}
	// TCP must share the UDP port: resolvers dial one address
	// for both transports.
	port := udp.LocalAddr().(*net.UDPAddr).Port
	tcp, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		udp.Close()
		return nil, fmt.Errorf("routing: internal DNS listen tcp: %w", err)
	}
	d := &internalDNS{
		byName: map[string]netip.Addr{},
		byIP:   map[netip.Addr]string{},
		udp:    udp,
		tcp:    tcp,
		done:   make(chan struct{}),
	}
	go d.serveUDP()
	go d.serveTCP()
	return d, nil
}

// Port is the (ephemeral) port the authority listens on. The Entry
// renders it into mihomo's nameserver-policy at Start.
func (d *internalDNS) Port() int {
	return d.udp.LocalAddr().(*net.UDPAddr).Port
}

// Lookup reverses an allocated address to the .internal name it was
// handed out for. Addresses outside the allocation range, or never
// allocated, report false.
func (d *internalDNS) Lookup(ip netip.Addr) (string, bool) {
	if !internalDNSRange.Contains(ip) {
		return "", false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	name, ok := d.byIP[ip]
	return name, ok
}

// allocate returns the stable address for name, allocating a fresh
// one on first sight. Names are lower-cased (DNS is case-insensitive).
func (d *internalDNS) allocate(name string) netip.Addr {
	name = strings.ToLower(name)
	d.mu.Lock()
	defer d.mu.Unlock()
	if ip, ok := d.byName[name]; ok {
		return ip
	}
	d.next++
	if d.next > 131071 {
		// The range is effectively inexhaustible for a daemon
		// lifetime (131k names); wrapping would risk handing the
		// same address to two names, so fail loudly instead.
		// The caller maps this to SERVFAIL via a zero address.
		return netip.Addr{}
	}
	suffix := d.next
	// Suffix n in [1, 131071] allocates 198.18.(n>>8).(n&0xff)
	// for n < 65536 and 198.19.x.x above it (range /15).
	ip := netip.AddrFrom4([4]byte{198, 18 + byte(suffix>>16), byte(suffix >> 8), byte(suffix)})
	d.byName[name] = ip
	d.byIP[ip] = name
	return ip
}

func (d *internalDNS) Close() error {
	var err error
	d.once.Do(func() {
		close(d.done)
		err = d.udp.Close()
		if terr := d.tcp.Close(); terr != nil && err == nil {
			err = terr
		}
	})
	return err
}

func (d *internalDNS) serveUDP() {
	buf := make([]byte, 4096)
	for {
		n, addr, err := d.udp.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if resp := d.handleQuery(buf[:n]); resp != nil {
			_, _ = d.udp.WriteToUDP(resp, addr)
		}
	}
}

func (d *internalDNS) serveTCP() {
	for {
		c, err := d.tcp.Accept()
		if err != nil {
			return
		}
		go d.handleTCP(c)
	}
}

func (d *internalDNS) handleTCP(c net.Conn) {
	defer c.Close()
	var lb [2]byte
	if _, err := c.Read(lb[:]); err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	if n <= 0 || n > 4096 {
		return
	}
	q := make([]byte, n)
	if _, err := readFull(c, q); err != nil {
		return
	}
	resp := d.handleQuery(q)
	if resp == nil {
		return
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(resp)))
	_, _ = c.Write(hdr[:])
	_, _ = c.Write(resp)
}

func readFull(c net.Conn, b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := c.Read(b[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// DNS header/rcodes.
const (
	dnsFlagQR = 0x8000
	dnsFlagAA = 0x0400
	dnsFlagRD = 0x0100
	dnsFlagRA = 0x0080

	dnsRcodeNoError  = 0
	dnsRcodeFormErr  = 1
	dnsRcodeServFail = 2
	dnsRcodeNXDomain = 3
	dnsRcodeNotImp   = 4
	dnsRcodeRefused  = 5

	dnsTypeA    = 1
	dnsTypeAAAA = 28
	dnsClassIN  = 1
)

// handleQuery answers one DNS query in wire format, or nil to drop
// it (malformed). Only the first question is answered; EDNS and
// additional sections are ignored.
func (d *internalDNS) handleQuery(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	id := binary.BigEndian.Uint16(q[0:2])
	flags := binary.BigEndian.Uint16(q[2:4])
	qdcount := binary.BigEndian.Uint16(q[4:6])
	if qdcount != 1 || flags&0xf800 != 0 { // one question, a query (not a response), opcode 0
		return nil
	}
	off := 12
	name, next, ok := parseDNSQueryName(q, off)
	if !ok {
		return nil
	}
	off = next
	if off+4 > len(q) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(q[off : off+2])
	qclass := binary.BigEndian.Uint16(q[off+2 : off+4])
	questionEnd := off + 4
	if qclass != dnsClassIN {
		return d.buildResponse(id, flags, q[:questionEnd], dnsRcodeNotImp, nil)
	}
	if !strings.HasSuffix(strings.ToLower(name), ".internal") {
		// Not our namespace: refuse, never forward. mihomo only
		// sends +.internal here by policy; anything else is a bug.
		return d.buildResponse(id, flags, q[:questionEnd], dnsRcodeRefused, nil)
	}
	switch qtype {
	case dnsTypeA:
		ip := d.allocate(name)
		if !ip.IsValid() {
			return d.buildResponse(id, flags, q[:questionEnd], dnsRcodeServFail, nil)
		}
		return d.buildResponse(id, flags, q[:questionEnd], dnsRcodeNoError, ip.AsSlice())
	case dnsTypeAAAA:
		// No IPv6 .internal addresses: NOERROR with no records,
		// so the resolver does not fall back to public DNS.
		return d.buildResponse(id, flags, q[:questionEnd], dnsRcodeNoError, nil)
	default:
		return d.buildResponse(id, flags, q[:questionEnd], dnsRcodeNotImp, nil)
	}
}

// parseDNSQueryName reads one uncompressed domain name at off and returns
// it in dotted form plus the offset just past it. Pointers are not
// expected in questions; a compressed label bails out.
func parseDNSQueryName(q []byte, off int) (string, int, bool) {
	var labels []string
	for {
		if off >= len(q) {
			return "", 0, false
		}
		l := int(q[off])
		if l == 0 {
			off++
			break
		}
		if l&0xc0 != 0 {
			return "", 0, false
		}
		off++
		if off+l > len(q) {
			return "", 0, false
		}
		labels = append(labels, string(q[off:off+l]))
		off += l
	}
	return strings.Join(labels, "."), off, true
}

// buildResponse assembles a response for the question section
// (header + question, verbatim) with rcode and, for A answers, one
// A record whose owner name repeats the question name.
func (d *internalDNS) buildResponse(id, qflags uint16, question []byte, rcode int, answerIP []byte) []byte {
	resp := make([]byte, 0, len(question)+32)
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], id)
	flags := dnsFlagQR | dnsFlagAA | dnsFlagRA | uint16(rcode)
	if qflags&dnsFlagRD != 0 {
		flags |= dnsFlagRD
	}
	binary.BigEndian.PutUint16(hdr[2:4], flags)
	binary.BigEndian.PutUint16(hdr[4:6], 1) // QDCOUNT
	ancount := uint16(0)
	if answerIP != nil {
		ancount = 1
	}
	binary.BigEndian.PutUint16(hdr[6:8], ancount)
	resp = append(resp, hdr...)
	resp = append(resp, question[12:]...)
	if answerIP != nil {
		// Owner name: the question's QNAME, verbatim.
		qnameLen := len(question) - 12 - 4
		resp = append(resp, question[12:12+qnameLen]...)
		var rr [10]byte
		binary.BigEndian.PutUint16(rr[0:2], dnsTypeA)
		binary.BigEndian.PutUint16(rr[2:4], dnsClassIN)
		binary.BigEndian.PutUint32(rr[4:8], internalDNSTTL)
		binary.BigEndian.PutUint16(rr[8:10], uint16(len(answerIP)))
		resp = append(resp, rr[:]...)
		resp = append(resp, answerIP...)
	}
	return resp
}
