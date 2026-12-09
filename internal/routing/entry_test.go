package routing

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// Entry tests exercise the real embedded mihomo (SPK-3) — they are
// slow (mihomo startup) and must run sequentially in this package:
// hub.Parse holds process-global state, so two Entries must never
// run concurrently. Do not add t.Parallel to any test in this file.

// skipUnderRace skips mihomo-starting Entry tests when the test binary
// was built with -race. See race_test.go: mihomo v1.19.34 has an
// upstream data race in adapter/inbound globals that the detector
// flags intermittently with no nexus-go code on any stack. The tests
// still run in plain `go test ./...`.
func skipUnderRace(t *testing.T) {
	t.Helper()
	if raceDetectorEnabled {
		t.Skip("skipped under -race: upstream mihomo v1.19.34 data race in adapter/inbound globals (I4 debt: mihomo upgrade)")
	}
}

const (
	testMixedPort     = 18280
	testHTTPPort      = 18281
	testInternalSOCKS = 18283
	testDNSPort       = 18284
	// Entry tests must not share ports: mihomo's listeners from one
	// test can linger past its Stop, and the B7 pre-flight bind
	// check (correctly) refuses to start over them. Each Start test
	// below gets its own triple.
	testMixedPort2     = 18290
	testHTTPPort2      = 18291
	testInternalSOCKS2 = 18293
	testMixedPort3     = 18300
	testHTTPPort3      = 18301
	testInternalSOCKS3 = 18303
	testMixedPort4     = 18310
	testHTTPPort4      = 18311
	testInternalSOCKS4 = 18313
	// Port set 5: UDP .internal test (mixed-port UDP ASSOCIATE).
	testMixedPort5     = 18320
	testHTTPPort5      = 18321
	testInternalSOCKS5 = 18323
)

// recordingDNS is a minimal DNS server over TCP that records every
// question name it sees and answers every A query with 127.0.0.1.
// It exists to prove the .internal property at the mihomo layer: a
// name that reaches this server was sent to (a) public DNS.
type recordingDNS struct {
	ln      net.Listener
	mu      sync.Mutex
	queries []string
}

func startRecordingDNS(t *testing.T) *recordingDNS {
	t.Helper()
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", testDNSPort))
	if err != nil {
		t.Fatalf("listen recording DNS: %v", err)
	}
	d := &recordingDNS{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go d.serve()
	return d
}

func (d *recordingDNS) serve() {
	for {
		c, err := d.ln.Accept()
		if err != nil {
			return
		}
		go d.handle(c)
	}
}

func (d *recordingDNS) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	for {
		var lb [2]byte
		if _, err := io.ReadFull(r, lb[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(lb[:]))
		if n <= 0 || n > 4096 {
			return
		}
		q := make([]byte, n)
		if _, err := io.ReadFull(r, q); err != nil {
			return
		}
		name := parseDNSName(q)
		d.mu.Lock()
		d.queries = append(d.queries, name)
		d.mu.Unlock()
		resp := buildDNSResponse(q)
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], uint16(len(resp)))
		_, _ = c.Write(hdr[:])
		_, _ = c.Write(resp)
	}
}

func (d *recordingDNS) saw(suffix string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, q := range d.queries {
		if strings.HasSuffix(q, suffix) {
			return true
		}
	}
	return false
}

func (d *recordingDNS) sawAny() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.queries) > 0
}

// parseDNSName extracts the question name from a DNS query message
// (labels after the 12-byte header, lower-cased, trailing dot kept
// off).
func parseDNSName(msg []byte) string {
	if len(msg) < 13 {
		return ""
	}
	var parts []string
	i := 12
	for i < len(msg) {
		l := int(msg[i])
		if l == 0 {
			break
		}
		i++
		if i+l > len(msg) {
			return ""
		}
		parts = append(parts, strings.ToLower(string(msg[i:i+l])))
		i += l
	}
	return strings.Join(parts, ".")
}

// buildDNSResponse answers a query with one A record (127.0.0.1):
// the header with the query's ID, flags 0x8180, QDCOUNT 1, ANCOUNT 1,
// the question copied verbatim, and a compressed-name answer.
func buildDNSResponse(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	resp := make([]byte, 0, len(q)+16)
	resp = append(resp, q[0], q[1])             // ID
	resp = append(resp, 0x81, 0x80)             // flags: response, no error
	resp = append(resp, 0x00, 0x01)             // QDCOUNT 1
	resp = append(resp, 0x00, 0x01)             // ANCOUNT 1
	resp = append(resp, 0x00, 0x00)             // NSCOUNT 0
	resp = append(resp, 0x00, 0x00)             // ARCOUNT 0
	resp = append(resp, q[12:]...)              // question
	resp = append(resp, 0xc0, 0x0c)             // name: pointer to question
	resp = append(resp, 0x00, 0x01)             // TYPE A
	resp = append(resp, 0x00, 0x01)             // CLASS IN
	resp = append(resp, 0x00, 0x00, 0x00, 0x3c) // TTL 60
	resp = append(resp, 0x00, 0x04)             // RDLENGTH 4
	resp = append(resp, 127, 0, 0, 1)           // 127.0.0.1
	return resp
}

// startHTTPTarget starts a loopback HTTP server answering body on
// every request, and returns its port.
func startHTTPTarget(t *testing.T, body string) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen http target: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(c)
				// Read the request head (until blank line).
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" || line == "\n" {
						break
					}
				}
				fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// waitTCP waits until addr accepts a TCP connection (or the test
// times out).
func waitTCP(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond); err == nil {
			c.Close()
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for TCP %s", addr)
}

// socks5Get fetches http://host:port/ through a SOCKS5 proxy at
// proxyAddr and returns the body. It is a hand-rolled SOCKS5 client
// (no external dependency, no proxy env consulted).
func socks5Get(t *testing.T, proxyAddr, host string, port int) (string, error) {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return "", fmt.Errorf("dial socks proxy: %w", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return "", err
	}
	var sel [2]byte
	if _, err := io.ReadFull(c, sel[:]); err != nil {
		return "", fmt.Errorf("socks greeting reply: %w", err)
	}
	if sel != [2]byte{0x05, 0x00} {
		return "", fmt.Errorf("socks greeting reply = %v, want [5 0]", sel)
	}
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		return "", err
	}
	var rep [4]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return "", fmt.Errorf("socks connect reply: %w", err)
	}
	if rep[1] != 0x00 {
		return "", fmt.Errorf("socks connect failed, rep=0x%02x", rep[1])
	}
	// Read the rest of the reply (bound address by type).
	switch rep[3] {
	case 0x01:
		var b [6]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return "", err
		}
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return "", err
		}
		b := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(c, b); err != nil {
			return "", err
		}
	case 0x04:
		var b [18]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("socks reply address type 0x%02x", rep[3])
	}
	fmt.Fprintf(c, "GET / HTTP/1.0\r\nHost: %s\r\n\r\n", host)
	body, err := io.ReadAll(c)
	if err != nil {
		return "", fmt.Errorf("read through socks: %w", err)
	}
	return string(body), nil
}

// startUDPEchoTarget starts a UDP echo server on 127.0.0.1 and
// returns its port.
func startUDPEchoTarget(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp echo target: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

// socks5UDPEcho sends one UDP datagram to host:port through a
// SOCKS5 proxy's UDP ASSOCIATE at proxyAddr and returns the payload
// echoed back. Hand-rolled, mirroring socks5Get (no external
// dependency, no proxy env consulted).
func socks5UDPEcho(t *testing.T, proxyAddr, host string, port int, payload []byte) ([]byte, error) {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial socks proxy: %w", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return nil, err
	}
	var sel [2]byte
	if _, err := io.ReadFull(c, sel[:]); err != nil {
		return nil, fmt.Errorf("socks greeting reply: %w", err)
	}
	if sel != [2]byte{0x05, 0x00} {
		return nil, fmt.Errorf("socks greeting reply = %v, want [5 0]", sel)
	}
	// UDP ASSOCIATE with 0.0.0.0:0; the relay address comes back.
	if _, err := c.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return nil, err
	}
	var rep [4]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return nil, fmt.Errorf("socks associate reply: %w", err)
	}
	if rep[1] != 0x00 {
		return nil, fmt.Errorf("socks associate failed, rep=0x%02x", rep[1])
	}
	var relay string
	switch rep[3] {
	case 0x01:
		var b [6]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return nil, err
		}
		relay = net.JoinHostPort(net.IP(b[:4]).String(), fmt.Sprint(int(b[4])<<8|int(b[5])))
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return nil, err
		}
		b := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(c, b); err != nil {
			return nil, err
		}
		relay = net.JoinHostPort(string(b[:len(b)-2]), fmt.Sprint(int(b[len(b)-2])<<8|int(b[len(b)-1])))
	default:
		return nil, fmt.Errorf("socks associate reply address type 0x%02x", rep[3])
	}
	uc, err := net.DialTimeout("udp", relay, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial udp relay %s: %w", relay, err)
	}
	defer uc.Close()
	_ = uc.SetDeadline(time.Now().Add(10 * time.Second))
	pkt := []byte{0x00, 0x00, 0x00, 0x03, byte(len(host))}
	pkt = append(pkt, host...)
	pkt = append(pkt, byte(port>>8), byte(port))
	pkt = append(pkt, payload...)
	if _, err := uc.Write(pkt); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := uc.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("read udp echo reply: %w", err)
	}
	if n < 4+1+len(host)+2 {
		return nil, fmt.Errorf("udp echo reply too short: %d bytes", n)
	}
	// Strip the SOCKS5 UDP header (RSV 2, FRAG 1, ATYP + addr + port).
	off := 3
	switch buf[3] {
	case 0x01:
		off += 4 + 2
	case 0x03:
		off += 1 + int(buf[4]) + 2
	case 0x04:
		off += 16 + 2
	default:
		return nil, fmt.Errorf("udp echo reply address type 0x%02x", buf[3])
	}
	if off > n {
		return nil, fmt.Errorf("udp echo reply header overruns packet: %d > %d", off, n)
	}
	return buf[off:n], nil
}

// httpProxyGet fetches url through an HTTP proxy at proxyAddr, with
// a correct Host header (a real client sends the target host; a
// bogus Host makes the proxy resolve the wrong name).
func httpProxyGet(t *testing.T, proxyAddr, url, host string) (string, error) {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return "", fmt.Errorf("dial http proxy: %w", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", url, host)
	body, err := io.ReadAll(c)
	if err != nil {
		return "", fmt.Errorf("read through http proxy: %w", err)
	}
	return string(body), nil
}

func TestRenderEntryYAML(t *testing.T) {
	yaml := renderEntryYAML(DefaultEntryConfig(), nil)
	for _, want := range []string{
		"bind-address: 127.0.0.1",
		"mixed-port: 1080",
		"port: 8080",
		"DOMAIN-SUFFIX,internal,nexus-internal,no-resolve",
		"MATCH,DIRECT",
		"port: 18081",
		"external-controller: 127.0.0.1:9090",
	} {
		if !strings.Contains(yaml, want) {
			t.Errorf("rendered YAML missing %q:\n%s", yaml, yaml)
		}
	}
	// The nexus-internal SOCKS5 proxy must declare UDP support:
	// mihomo skips UDP-unsupported proxies at rule-match time, so
	// without `udp: true` every UDP .internal packet falls through
	// to MATCH,DIRECT (live catch 2026-12-09). With no user rules
	// there is exactly one socks5 proxy, so exactly one `udp: true`.
	if n := strings.Count(yaml, "udp: true"); n != 1 {
		t.Errorf("rendered YAML has %d 'udp: true' lines, want 1 (nexus-internal):\n%s", n, yaml)
	}
	if strings.Index(yaml, "name: nexus-internal") > strings.Index(yaml, "udp: true") {
		t.Errorf("'udp: true' must come with the nexus-internal proxy, before the rules:\n%s", yaml)
	}
	// Without a DNS authority started, no nameserver-policy line.
	if strings.Contains(yaml, "nameserver-policy") {
		t.Errorf("rendered YAML without an internal DNS port must not mention nameserver-policy:\n%s", yaml)
	}
	// With the authority's port, .internal resolves locally.
	cfg := DefaultEntryConfig()
	cfg.InternalDNS = 53535
	yaml = renderEntryYAML(cfg, nil)
	if !strings.Contains(yaml, `"+.internal": "127.0.0.1:53535"`) {
		t.Errorf("rendered YAML missing the +.internal nameserver-policy:\n%s", yaml)
	}
}

func TestRenderEntryYAMLWithRules(t *testing.T) {
	rules := []Rule{
		{Domain: "example.com", Action: ActionBlock, Priority: 10},
		{Domain: "exact.example.com", Exact: true, Action: ActionDirect, Priority: 10},
		{Domain: "via.example.com", Action: ActionVia, ViaTarget: "socks5://127.0.0.1:11080", Priority: 10},
		{Domain: "device.example.com", Action: ActionVia, ViaTarget: "exit:xc-pc-linux", Priority: 10},
		{CIDR: "10.0.0.0/8", Action: ActionBlock, Priority: 5},
	}
	yaml := renderEntryYAML(DefaultEntryConfig(), rules)
	for _, want := range []string{
		"DOMAIN-SUFFIX,example.com,REJECT,no-resolve",
		"DOMAIN,exact.example.com,DIRECT,no-resolve",
		"nexus-via-1",
		"DOMAIN-SUFFIX,via.example.com,nexus-via-1,no-resolve",
		// A device exit has no exit-forward protocol in I4: it must
		// render REJECT, never silently DIRECT.
		"DOMAIN-SUFFIX,device.example.com,REJECT,no-resolve",
		"IP-CIDR,10.0.0.0/8,REJECT,no-resolve",
	} {
		if !strings.Contains(yaml, want) {
			t.Errorf("rendered YAML missing %q:\n%s", want, yaml)
		}
	}
	// The .internal rule stays first, ahead of any user rule.
	if strings.Index(yaml, "DOMAIN-SUFFIX,internal,") > strings.Index(yaml, "DOMAIN-SUFFIX,example.com,") {
		t.Errorf(".internal rule must render before user rules:\n%s", yaml)
	}
	// One socks5 via proxy (nexus-via-1) plus nexus-internal: both
	// must declare UDP support, or via rules silently lose UDP.
	if n := strings.Count(yaml, "udp: true"); n != 2 {
		t.Errorf("rendered YAML has %d 'udp: true' lines, want 2 (nexus-internal + nexus-via-1):\n%s", n, yaml)
	}
}

func TestEntryServesInternalOverSOCKS5AndHTTP(t *testing.T) {
	skipUnderRace(t)
	// mihomo writes a cache file under $HOME/.config/mihomo: keep
	// it in a temp HOME so tests never touch the real one.
	t.Setenv("HOME", t.TempDir())
	dns := startRecordingDNS(t)
	targetPort := startHTTPTarget(t, "entry-ok")

	s, self, _ := testStore(t, "svc-box")
	e := NewEngine(s.Dir(), s, self, nil)
	if err := e.Publish(core.Service{Name: "web.svc-box.internal", Device: "svc-box", Proto: "tcp", Port: targetPort}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	entry := NewEntry(e, EntryConfig{
		MixedPort:     testMixedPort,
		HTTPPort:      testHTTPPort,
		InternalSOCKS: testInternalSOCKS,
		DNS:           []string{fmt.Sprintf("tcp://127.0.0.1:%d", testDNSPort)},
	})
	if err := entry.Start(); err != nil {
		t.Fatalf("Entry.Start: %v", err)
	}
	defer entry.Stop()
	waitTCP(t, fmt.Sprintf("127.0.0.1:%d", testMixedPort))
	waitTCP(t, fmt.Sprintf("127.0.0.1:%d", testHTTPPort))

	// 1. SOCKS5 :1080 to web.svc-box.internal reaches the local
	// target through mihomo + the internal SOCKS5 hand-off.
	body, err := socks5Get(t, fmt.Sprintf("127.0.0.1:%d", testMixedPort), "web.svc-box.internal", targetPort)
	if err != nil {
		t.Fatalf("SOCKS5 to .internal: %v", err)
	}
	if !strings.Contains(body, "entry-ok") {
		t.Fatalf("SOCKS5 body = %q, want it to contain entry-ok", body)
	}

	// 2. HTTP proxy :8080 to the same name reaches the same target.
	body, err = httpProxyGet(t, fmt.Sprintf("127.0.0.1:%d", testHTTPPort), fmt.Sprintf("http://web.svc-box.internal:%d/", targetPort), fmt.Sprintf("web.svc-box.internal:%d", targetPort))
	if err != nil {
		t.Fatalf("HTTP proxy to .internal: %v (dns queries so far: %v)", err, dns.queries)
	}
	if !strings.Contains(body, "entry-ok") {
		t.Fatalf("HTTP proxy body = %q, want it to contain entry-ok (dns queries so far: %v)", body, dns.queries)
	}

	// 3. .internal NEVER reached the (recording) public DNS: the
	// resolver-level property, proven at the mihomo layer. Give
	// mihomo a moment to have issued any query it was going to.
	time.Sleep(500 * time.Millisecond)
	if dns.saw(".internal") {
		t.Fatalf(".internal leaked to public DNS: recorded queries = %v", dns.queries)
	}
	if dns.saw("svc-box.internal") {
		t.Fatalf(".internal leaked to public DNS (svc-box.internal seen)")
	}

	// 4. Control: a public name DOES reach the same DNS server, so
	// the absence in (3) is the rule working, not a broken recorder.
	_, _ = socks5Get(t, fmt.Sprintf("127.0.0.1:%d", testMixedPort), "public.test", 80)
	time.Sleep(500 * time.Millisecond)
	if !dns.saw("public.test") {
		t.Fatalf("recording DNS saw no query for public.test (queries=%v); the recorder may be broken, voiding test 3", dns.queries)
	}
}

// TestEntryServesInternalUDPOverSOCKS5: UDP .internal through the
// mixed port's SOCKS5 UDP ASSOCIATE must reach the published UDP
// service — and .internal must still never reach public DNS.
// Regression test for the live catch 2026-12-09: UDP .internal via
// the mixed port timed out (mihomo fell through to MATCH,DIRECT
// and failed resolving .internal) while TCP worked, because the
// generated nexus-internal SOCKS5 proxy lacked `udp: true` and
// mihomo skips UDP-unsupported proxies at rule-match time.
func TestEntryServesInternalUDPOverSOCKS5(t *testing.T) {
	skipUnderRace(t)
	// The sandbox blocks UDP loopback (see udpLoopbackOK): the
	// datagrams never arrive, so the test would time out on the
	// environment, not the code. It runs on CI and real machines;
	// the live verify-part2.sh run is the sandbox-side proof.
	if !udpLoopbackOK() {
		t.Skip("UDP loopback unavailable in this environment (sandbox blocks UDP)")
	}
	t.Setenv("HOME", t.TempDir())
	dns := startRecordingDNS(t)
	targetPort := startUDPEchoTarget(t)

	s, self, _ := testStore(t, "svc-box")
	e := NewEngine(s.Dir(), s, self, nil)
	if err := e.Publish(core.Service{Name: "echo.svc-box.internal", Device: "svc-box", Proto: "udp", Port: targetPort}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	entry := NewEntry(e, EntryConfig{
		MixedPort:     testMixedPort5,
		HTTPPort:      testHTTPPort5,
		InternalSOCKS: testInternalSOCKS5,
		DNS:           []string{fmt.Sprintf("tcp://127.0.0.1:%d", testDNSPort)},
	})
	if err := entry.Start(); err != nil {
		t.Fatalf("Entry.Start: %v", err)
	}
	defer entry.Stop()
	waitTCP(t, fmt.Sprintf("127.0.0.1:%d", testMixedPort5))

	got, err := socks5UDPEcho(t, fmt.Sprintf("127.0.0.1:%d", testMixedPort5), "echo.svc-box.internal", targetPort, []byte("hello-m5-udp"))
	if err != nil {
		t.Fatalf("SOCKS5 UDP to .internal: %v", err)
	}
	if string(got) != "hello-m5-udp" {
		t.Fatalf("UDP echo = %q, want %q", got, "hello-m5-udp")
	}

	// .internal NEVER reached the (recording) public DNS.
	time.Sleep(500 * time.Millisecond)
	if dns.saw(".internal") {
		t.Fatalf(".internal leaked to public DNS: recorded queries = %v", dns.queries)
	}
}

func TestEntryInternalSOCKSRefusesPublic(t *testing.T) {
	skipUnderRace(t)
	t.Setenv("HOME", t.TempDir())
	s, self, _ := testStore(t, "svc-box")
	e := NewEngine(s.Dir(), s, self, nil)
	entry := NewEntry(e, EntryConfig{
		MixedPort:     testMixedPort2,
		HTTPPort:      testHTTPPort2,
		InternalSOCKS: testInternalSOCKS2,
		DNS:           []string{fmt.Sprintf("tcp://127.0.0.1:%d", testDNSPort)},
	})
	if err := entry.Start(); err != nil {
		t.Fatalf("Entry.Start: %v", err)
	}
	defer entry.Stop()
	waitTCP(t, fmt.Sprintf("127.0.0.1:%d", testInternalSOCKS2))

	// The internal SOCKS5 server is not a general exit: a public
	// name through it must be refused (rep 0x04 host unreachable —
	// no rule serves it), never dialed.
	_, err := socks5Get(t, fmt.Sprintf("127.0.0.1:%d", testInternalSOCKS2), "example.com", 80)
	if err == nil {
		t.Fatal("internal SOCKS5 served a public name, want a refusal")
	}
	if !strings.Contains(err.Error(), "rep=0x04") {
		t.Fatalf("internal SOCKS5 refusal = %v, want rep=0x04 (host unreachable)", err)
	}
}

// TestEntryStartRefusesOccupiedPort (B7): if another process already
// holds one of the entry ports, Start must fail naming that port —
// never report success while the daemon claims to listen on it.
func TestEntryStartRefusesOccupiedPort(t *testing.T) {
	skipUnderRace(t)
	t.Setenv("HOME", t.TempDir())
	squatter, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", testMixedPort3))
	if err != nil {
		t.Fatalf("listen squatter: %v", err)
	}
	defer squatter.Close()

	s, self, _ := testStore(t, "svc-box")
	e := NewEngine(s.Dir(), s, self, nil)
	entry := NewEntry(e, EntryConfig{
		MixedPort:     testMixedPort3,
		HTTPPort:      testHTTPPort3,
		InternalSOCKS: testInternalSOCKS3,
		DNS:           []string{fmt.Sprintf("tcp://127.0.0.1:%d", testDNSPort)},
	})
	err = entry.Start()
	if err == nil {
		_ = entry.Stop()
		t.Fatalf("Entry.Start with port %d occupied succeeded, want an error naming that port", testMixedPort3)
	}
	if !strings.Contains(err.Error(), fmt.Sprint(testMixedPort3)) {
		t.Fatalf("Entry.Start error = %v, want it to name the occupied port %d", err, testMixedPort3)
	}
	// C2: the "QUIC service access still works" suffix must appear
	// exactly once — the daemon used to append it again when logging
	// this error, printing it twice.
	if n := strings.Count(err.Error(), "QUIC service access still works"); n != 1 {
		t.Fatalf("Entry.Start error = %v, want the suffix exactly once, got %d", err, n)
	}
}

// TestEntryStartRefusesOccupiedInternalSOCKS (B7): the same refusal
// for the internal hand-off port — its bind is done by the daemon
// itself, so the error must surface directly from Start.
func TestEntryStartRefusesOccupiedInternalSOCKS(t *testing.T) {
	skipUnderRace(t)
	t.Setenv("HOME", t.TempDir())
	squatter, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", testInternalSOCKS4))
	if err != nil {
		t.Fatalf("listen squatter: %v", err)
	}
	defer squatter.Close()

	s, self, _ := testStore(t, "svc-box")
	e := NewEngine(s.Dir(), s, self, nil)
	entry := NewEntry(e, EntryConfig{
		MixedPort:     testMixedPort4,
		HTTPPort:      testHTTPPort4,
		InternalSOCKS: testInternalSOCKS4,
		DNS:           []string{fmt.Sprintf("tcp://127.0.0.1:%d", testDNSPort)},
	})
	err = entry.Start()
	if err == nil {
		_ = entry.Stop()
		t.Fatalf("Entry.Start with internal SOCKS port %d occupied succeeded, want an error", testInternalSOCKS4)
	}
	if !strings.Contains(err.Error(), fmt.Sprint(testInternalSOCKS4)) {
		t.Fatalf("Entry.Start error = %v, want it to name the occupied port %d", err, testInternalSOCKS4)
	}
}
