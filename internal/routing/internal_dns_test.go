package routing

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// buildDNSQuery builds one standard query (ID 0x1234, RD set) for
// name/qtype, wire format, no compression.
func buildDNSQuery(name string, qtype uint16) []byte {
	var q []byte
	q = append(q, 0x12, 0x34) // ID
	q = append(q, 0x01, 0x00) // flags: RD
	q = append(q, 0x00, 0x01) // QDCOUNT=1
	q = append(q, 0x00, 0x00) // ANCOUNT
	q = append(q, 0x00, 0x00) // NSCOUNT
	q = append(q, 0x00, 0x00) // ARCOUNT
	for _, label := range strings.Split(name, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0x00)
	q = append(q, byte(qtype>>8), byte(qtype))
	q = append(q, 0x00, 0x01) // QCLASS IN
	return q
}

// parseDNSResponse extracts the rcode and the first A-record address
// from a response. It assumes the server repeats the question name
// uncompressed (as internalDNS does).
func parseDNSResponse(t *testing.T, resp []byte) (int, netip.Addr) {
	t.Helper()
	if len(resp) < 12 || binary.BigEndian.Uint16(resp[0:2]) != 0x1234 {
		t.Fatalf("short/bad dns reply: %d bytes", len(resp))
	}
	rcode := int(resp[3] & 0x0f)
	ancount := int(binary.BigEndian.Uint16(resp[6:8]))
	if ancount == 0 {
		return rcode, netip.Addr{}
	}
	off := 12
	for {
		if off >= len(resp) {
			t.Fatalf("dns reply ends inside question")
		}
		l := int(resp[off])
		if l == 0 {
			off++
			break
		}
		off += 1 + l
	}
	off += 4 // QTYPE + QCLASS
	if off+10 > len(resp) {
		t.Fatalf("dns reply ends inside answer header")
	}
	for {
		if off >= len(resp) {
			t.Fatalf("dns reply ends inside answer name")
		}
		l := int(resp[off])
		if l == 0 {
			off++
			break
		}
		off += 1 + l
	}
	off += 8 // TYPE + CLASS + TTL
	rdlen := int(binary.BigEndian.Uint16(resp[off : off+2]))
	off += 2
	if off+rdlen > len(resp) || rdlen != 4 {
		t.Fatalf("dns reply answer rdlen = %d, want 4", rdlen)
	}
	ip, _ := netip.AddrFromSlice(resp[off : off+4])
	return rcode, ip
}

// udpLoopbackOK probes whether this machine can pass a UDP datagram
// over loopback in BOTH directions. The sandbox blocks UDP (even
// loopback — see transport/quic_test.go): outbound datagrams arrive
// but replies come back EPERM ("sendto: operation not permitted")
// or vanish, so a probe that only tests one direction would pass
// and then the real test would time out. Three full round-trips
// are required; the tests skip when they fail.
func udpLoopbackOK() bool {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return false
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 16)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	c, err := net.DialTimeout("udp", "127.0.0.1:"+strconv.Itoa(port), time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 16)
	for i := 0; i < 3; i++ {
		if _, err := c.Write([]byte("ping")); err != nil {
			return false
		}
		n, err := c.Read(buf)
		if err != nil || n != 4 || string(buf[:n]) != "ping" {
			return false
		}
	}
	return true
}

// TestInternalDNSAllocatesAndReverses exercises the authority's
// wire logic directly (handleQuery, no sockets): allocation is
// stable per name, case-insensitive, distinct per name, reversible,
// AAAA is empty NOERROR, and non-.internal names are refused.
func TestInternalDNSAllocatesAndReverses(t *testing.T) {
	d, err := newInternalDNS()
	if err != nil {
		t.Fatalf("newInternalDNS: %v", err)
	}
	defer d.Close()

	query := func(name string, qtype uint16) (int, netip.Addr) {
		t.Helper()
		resp := d.handleQuery(buildDNSQuery(name, qtype))
		if resp == nil {
			t.Fatalf("handleQuery(%s) returned nil", name)
		}
		return parseDNSResponse(t, resp)
	}

	rcode, ip := query("udpecho.xc-pc-linux.internal", 1)
	if rcode != 0 {
		t.Fatalf("A query rcode = %d, want 0", rcode)
	}
	if !ip.IsValid() || !internalDNSRange.Contains(ip) {
		t.Fatalf("allocated ip = %v, want a valid address in %s", ip, internalDNSRange)
	}
	_, ip2 := query("udpecho.xc-pc-linux.internal", 1)
	if ip2 != ip {
		t.Fatalf("second query for the same name gave %v, want %v", ip2, ip)
	}
	_, ip3 := query("UDPECHO.XC-PC-LINUX.INTERNAL", 1)
	if ip3 != ip {
		t.Fatalf("upper-case query gave %v, want %v", ip3, ip)
	}
	_, ip4 := query("tcpecho.xc-pc-linux.internal", 1)
	if !ip4.IsValid() || ip4 == ip {
		t.Fatalf("different name gave %v, want a distinct valid address", ip4)
	}
	if name, ok := d.Lookup(ip); !ok || name != "udpecho.xc-pc-linux.internal" {
		t.Fatalf("Lookup(%v) = (%q, %v), want (udpecho.xc-pc-linux.internal, true)", ip, name, ok)
	}
	if _, ok := d.Lookup(netip.MustParseAddr("8.8.8.8")); ok {
		t.Fatalf("Lookup(8.8.8.8) succeeded, want false (outside the range)")
	}
	rcode, _ = query("udpecho.xc-pc-linux.internal", 28)
	if rcode != 0 {
		t.Fatalf("AAAA query rcode = %d, want 0", rcode)
	}
	rcode, _ = query("example.com", 1)
	if rcode != 5 {
		t.Fatalf("public name rcode = %d, want 5 (REFUSED)", rcode)
	}
}

// TestInternalDNSServesTCP hits the real server over TCP loopback
// (TCP works in the sandbox; UDP does not).
func TestInternalDNSServesTCP(t *testing.T) {
	d, err := newInternalDNS()
	if err != nil {
		t.Fatalf("newInternalDNS: %v", err)
	}
	defer d.Close()
	c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(d.Port()), 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp dns: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	q := buildDNSQuery("udpecho.xc-pc-linux.internal", 1)
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(q)))
	if _, err := c.Write(hdr[:]); err != nil {
		t.Fatalf("write tcp length: %v", err)
	}
	if _, err := c.Write(q); err != nil {
		t.Fatalf("write tcp query: %v", err)
	}
	if _, err := c.Read(hdr[:]); err != nil {
		t.Fatalf("read tcp length: %v", err)
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	resp := make([]byte, n)
	if _, err := readFull(c, resp); err != nil {
		t.Fatalf("read tcp reply: %v", err)
	}
	rcode, ip := parseDNSResponse(t, resp)
	if rcode != 0 || !internalDNSRange.Contains(ip) {
		t.Fatalf("TCP query rcode = %d ip = %v, want 0 and an address in %s", rcode, ip, internalDNSRange)
	}
	if name, ok := d.Lookup(ip); !ok || name != "udpecho.xc-pc-linux.internal" {
		t.Fatalf("Lookup(%v) = (%q, %v), want (udpecho.xc-pc-linux.internal, true)", ip, name, ok)
	}
}

// TestInternalDNSRetriesUnderPortPressure covers the non-atomic bind
// in newInternalDNS (fix-i4-dns-retry): UDP :0 picks a free UDP port,
// but the same number's TCP side may already be held by an unrelated
// socket, so a single attempt flakes Entry.Start with EADDRINUSE
// about once per fifty Starts under churn. The test pins a slice of
// the ephemeral range first — 2000 held loopback connections, each
// holding one ephemeral local TCP port (~7% of the ~28k range, so a
// single bind attempt collides ~7% of the time) — then creates and
// closes 100 authorities. Against the pre-fix single attempt that
// fails with probability 1-(1-0.07)^100 ≈ 99.9%; with the bounded
// retry (5 attempts) the per-create failure probability is ~0.07^5,
// so the test passes unless the machine is far more loaded than this.
// It needs only TCP loopback and socket binds, so it runs in the
// sandbox too (no UDP traffic is sent).
func TestInternalDNSRetriesUnderPortPressure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	var mu sync.Mutex
	var servers []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			servers = append(servers, c)
			mu.Unlock()
		}
	}()
	const held = 2000
	clients := make([]net.Conn, 0, held)
	for i := 0; i < held; i++ {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		clients = append(clients, c)
	}
	t.Cleanup(func() {
		for _, c := range clients {
			c.Close()
		}
		mu.Lock()
		defer mu.Unlock()
		for _, c := range servers {
			c.Close()
		}
	})
	for i := 0; i < 100; i++ {
		d, err := newInternalDNS()
		if err != nil {
			t.Fatalf("newInternalDNS #%d under port pressure: %v", i, err)
		}
		if err := d.Close(); err != nil {
			t.Fatalf("Close #%d: %v", i, err)
		}
	}
}

// TestInternalDNSServesUDP hits the real server over UDP loopback.
// Skipped where the environment blocks UDP loopback (the sandbox);
// the TCP test above covers the same wire logic there.
func TestInternalDNSServesUDP(t *testing.T) {
	if !udpLoopbackOK() {
		t.Skip("UDP loopback unavailable in this environment (sandbox blocks UDP)")
	}
	d, err := newInternalDNS()
	if err != nil {
		t.Fatalf("newInternalDNS: %v", err)
	}
	defer d.Close()
	c, err := net.DialTimeout("udp", "127.0.0.1:"+strconv.Itoa(d.Port()), 2*time.Second)
	if err != nil {
		t.Fatalf("dial udp dns: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(buildDNSQuery("udpecho.xc-pc-linux.internal", 1)); err != nil {
		t.Fatalf("write udp query: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("read udp reply: %v", err)
	}
	rcode, ip := parseDNSResponse(t, buf[:n])
	if rcode != 0 || !internalDNSRange.Contains(ip) {
		t.Fatalf("UDP query rcode = %d ip = %v, want 0 and an address in %s", rcode, ip, internalDNSRange)
	}
}
