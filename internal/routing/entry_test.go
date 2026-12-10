package routing

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/metacubex/mihomo/component/process"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/rules"
	RC "github.com/metacubex/mihomo/rules/common"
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
	// Port set 6: app-rule enforcement test (PROCESS-NAME / AND).
	// Sets 5/6 are NOT fixed consts: nextEntryPorts hands out a
	// fresh triple per invocation (see below).
)

// nextEntryPorts hands out a fresh port triple per Entry test
// invocation. mihomo's listeners survive Entry.Stop in-process —
// executor.Shutdown only closes the TUN listener, and ReCreate*
// reuses a same-address listener instead of closing it — so a
// repeated Start on the same fixed ports fails the B7 pre-flight
// bind check (every -count=N repeat after the first). The file's
// "each Start test gets its own triple" rule therefore applies per
// invocation, not per test: the two tests that must survive -count
// repeats (UDP .internal, app-rule enforcement) allocate here.
// The shared recording-DNS port stays fixed: that listener is ours
// and closes with the test (t.Cleanup), so it rebinds cleanly.
var entryPortSeq atomic.Int32

func nextEntryPorts() (mixed, http, internal int) {
	n := int(entryPortSeq.Add(1)) - 1
	base := 18400 + n*10
	return base, base + 1, base + 3
}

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
	if n < 4 {
		return nil, fmt.Errorf("udp echo reply too short: %d bytes", n)
	}
	// Strip the SOCKS5 UDP header (RSV 2, FRAG 1, ATYP + addr + port).
	// The reply address need not mirror the request: mihomo answers
	// with its UDP relay's IPv4 address (ATYP=1, a 10-byte header),
	// so no minimum length is assumed from the requested host — the
	// old pre-check (4+1+len(host)+2) demanded a domain-form reply
	// and rejected the valid 22-byte IPv4-form echo (10-byte header
	// + 12-byte "hello-m5-udp"). The strip below is the real check.
	// off starts at 4 (RSV 2 + FRAG 1 + ATYP 1); the old code started
	// at 3, dropping the ATYP byte, so an IPv4-form reply was
	// stripped one byte short (the relay port's low byte leaked into
	// the payload as "\xf8hello-m5-udp").
	off := 4
	switch buf[3] {
	case 0x01:
		off += 4 + 2
	case 0x03:
		if n < 5 {
			return nil, fmt.Errorf("udp echo reply header overruns packet: %d > %d", 5, n)
		}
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

// TestRenderEntryYAMLWithAppRules (review M1, fix-i4-review1): R150
// L1/L2 rules must render as mihomo PROCESS-NAME / AND lines —
// never as a bare domain line (which would apply to every app) and
// never as a comment. App-scoped lines render before the .internal
// catch-all (they win for their app, as MatchRule orders them);
// plain rules stay after it.
func TestRenderEntryYAMLWithAppRules(t *testing.T) {
	rules := []Rule{
		{App: "chrome", Domain: "example.com", Action: ActionBlock, Priority: 10},
		{App: "chrome", Domain: "exact.example.com", Exact: true, Action: ActionDirect, Priority: 10},
		{App: "chrome", CIDR: "10.0.0.0/8", Action: ActionBlock, Priority: 10},
		{App: "firefox", Action: ActionBlock, Priority: 10},
		// N1: a dual-selector app rule must render BOTH halves — one
		// AND line per selector — never just the domain line.
		{App: "chrome", Domain: "dual.example.com", CIDR: "192.168.0.0/16", Action: ActionBlock, Priority: 10},
		{Domain: "plain.example.com", Action: ActionBlock, Priority: 10},
	}
	yaml := renderEntryYAML(DefaultEntryConfig(), rules)
	for _, want := range []string{
		"AND,((PROCESS-NAME,chrome),(DOMAIN-SUFFIX,example.com,no-resolve)),REJECT",
		"AND,((PROCESS-NAME,chrome),(DOMAIN,exact.example.com,no-resolve)),DIRECT",
		"AND,((PROCESS-NAME,chrome),(IP-CIDR,10.0.0.0/8,no-resolve)),REJECT",
		"PROCESS-NAME,firefox,REJECT",
		"AND,((PROCESS-NAME,chrome),(DOMAIN-SUFFIX,dual.example.com,no-resolve)),REJECT",
		"AND,((PROCESS-NAME,chrome),(IP-CIDR,192.168.0.0/16,no-resolve)),REJECT",
		"DOMAIN-SUFFIX,plain.example.com,REJECT,no-resolve",
	} {
		if !strings.Contains(yaml, want) {
			t.Errorf("rendered YAML missing %q:\n%s", want, yaml)
		}
	}
	if strings.Contains(yaml, "app-only rule") {
		t.Errorf("rendered YAML still carries the diagnostic-only app-rule comment:\n%s", yaml)
	}
	// No bare domain line for an app-scoped domain: that was the M1
	// over-broad rendering (all apps blocked instead of one).
	if strings.Contains(yaml, "DOMAIN-SUFFIX,example.com,REJECT") {
		t.Errorf("app-scoped domain rendered as a bare domain line (applies to all apps):\n%s", yaml)
	}
	// App lines before .internal; plain rules after it.
	if strings.Index(yaml, "PROCESS-NAME,chrome") > strings.Index(yaml, "DOMAIN-SUFFIX,internal,") {
		t.Errorf("app-scoped rules must render before the .internal catch-all:\n%s", yaml)
	}
	if strings.Index(yaml, "DOMAIN-SUFFIX,internal,") > strings.Index(yaml, "DOMAIN-SUFFIX,plain.example.com,") {
		t.Errorf(".internal rule must render before plain user rules:\n%s", yaml)
	}
}

// TestRenderedAppRulesParseInMihomo parses every app-rule line the
// render emits with mihomo v1.19.34's own rule parser and checks the
// match semantics against a metadata carrying the process name —
// the render is only correct if mihomo itself accepts and honours
// it. No mihomo instance is started, so this runs under -race too.
func TestRenderedAppRulesParseInMihomo(t *testing.T) {
	parse := func(t *testing.T, line string) C.Rule {
		t.Helper()
		tp, payload, target, params := RC.ParseRulePayload(line, true)
		r, err := rules.ParseRule(tp, payload, target, params, nil)
		if err != nil {
			t.Fatalf("mihomo failed to parse rendered line %q: %v", line, err)
		}
		return r
	}
	match := func(t *testing.T, line, process, host string) (bool, string) {
		t.Helper()
		r := parse(t, line)
		// The helper's FindProcess is nil: Match reads the process
		// name straight from the metadata, as the tunnel does after
		// its own lookup filled it in.
		return r.Match(&C.Metadata{NetWork: C.TCP, Host: host, Process: process}, C.RuleMatchHelper{})
	}
	l1 := "AND,((PROCESS-NAME,chrome),(DOMAIN-SUFFIX,example.com,no-resolve)),REJECT"
	if ok, adapter := match(t, l1, "chrome", "www.example.com"); !ok || adapter != "REJECT" {
		t.Errorf("L1 line: chrome x www.example.com: match=%v adapter=%q, want true/REJECT", ok, adapter)
	}
	if ok, _ := match(t, l1, "firefox", "www.example.com"); ok {
		t.Errorf("L1 line: firefox x www.example.com matched, want no match (app-scoped)")
	}
	if ok, _ := match(t, l1, "chrome", "other.com"); ok {
		t.Errorf("L1 line: chrome x other.com matched, want no match (domain-scoped)")
	}
	l2 := "PROCESS-NAME,firefox,REJECT"
	if ok, adapter := match(t, l2, "firefox", "anything.example"); !ok || adapter != "REJECT" {
		t.Errorf("L2 line: firefox x anything: match=%v adapter=%q, want true/REJECT", ok, adapter)
	}
	if ok, _ := match(t, l2, "chrome", "anything.example"); ok {
		t.Errorf("L2 line: chrome matched, want no match (app-scoped)")
	}
	// Case-insensitive process names, as on both sides (engine
	// Matches uses EqualFold; mihomo uses EqualFold).
	if ok, _ := match(t, l2, "Firefox", "anything.example"); !ok {
		t.Errorf("L2 line: Firefox (capitalised) did not match, want case-insensitive match")
	}
	// N1: the two lines a dual-selector app rule renders must each
	// parse and match their own half — the domain line for the app's
	// hostnames, the CIDR line for the app's IPs — and neither may
	// match another app.
	dualDomain := "AND,((PROCESS-NAME,chrome),(DOMAIN-SUFFIX,dual.example.com,no-resolve)),REJECT"
	if ok, adapter := match(t, dualDomain, "chrome", "www.dual.example.com"); !ok || adapter != "REJECT" {
		t.Errorf("dual domain line: chrome x www.dual.example.com: match=%v adapter=%q, want true/REJECT", ok, adapter)
	}
	if ok, _ := match(t, dualDomain, "chrome", "10.1.2.3"); ok {
		t.Errorf("dual domain line: chrome x 10.1.2.3 matched, want no match (domain line must not cover IPs)")
	}
	dualCIDR := "AND,((PROCESS-NAME,chrome),(IP-CIDR,192.168.0.0/16,no-resolve)),REJECT"
	matchIP := func(t *testing.T, line, process, ip string) (bool, string) {
		t.Helper()
		r := parse(t, line)
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			t.Fatalf("bad test IP %q: %v", ip, err)
		}
		// IP-CIDR matches on DstIP, not Host (rules/common/ipcidr.go).
		return r.Match(&C.Metadata{NetWork: C.TCP, DstIP: addr, Process: process}, C.RuleMatchHelper{})
	}
	if ok, adapter := matchIP(t, dualCIDR, "chrome", "192.168.1.2"); !ok || adapter != "REJECT" {
		t.Errorf("dual CIDR line: chrome x 192.168.1.2: match=%v adapter=%q, want true/REJECT", ok, adapter)
	}
	if ok, _ := matchIP(t, dualCIDR, "firefox", "192.168.1.2"); ok {
		t.Errorf("dual CIDR line: firefox x 192.168.1.2 matched, want no match (app-scoped)")
	}
	if ok, _ := matchIP(t, dualCIDR, "chrome", "10.1.2.3"); ok {
		t.Errorf("dual CIDR line: chrome x 10.1.2.3 matched, want no match (outside the CIDR)")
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
	mixedPort, httpPort, internalSOCKS := nextEntryPorts()

	s, self, _ := testStore(t, "svc-box")
	e := NewEngine(s.Dir(), s, self, nil)
	if err := e.Publish(core.Service{Name: "echo.svc-box.internal", Device: "svc-box", Proto: "udp", Port: targetPort}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	entry := NewEntry(e, EntryConfig{
		MixedPort:     mixedPort,
		HTTPPort:      httpPort,
		InternalSOCKS: internalSOCKS,
		DNS:           []string{fmt.Sprintf("tcp://127.0.0.1:%d", testDNSPort)},
	})
	if err := entry.Start(); err != nil {
		t.Fatalf("Entry.Start: %v", err)
	}
	defer entry.Stop()
	waitTCP(t, fmt.Sprintf("127.0.0.1:%d", mixedPort))

	got, err := socks5UDPEcho(t, fmt.Sprintf("127.0.0.1:%d", mixedPort), "echo.svc-box.internal", targetPort, []byte("hello-m5-udp"))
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

// nextControllerPort hands out a fresh external-controller port per
// invocation, for the same reason as nextEntryPorts: mihomo's
// listeners survive Entry.Stop in-process, so a repeated Start on
// the same controller port would trip the pre-flight held check.
// The range (18600+) clears the fixed triples, the nextEntryPorts
// range (18400+), and the recording-DNS port.
var controllerPortSeq atomic.Int32

func nextControllerPort() int {
	return 18600 + int(controllerPortSeq.Add(1)) - 1
}

// TestEntryControllerOKWhenFree (I5-D6, M7 note): with the
// controller port free, Start records controller_ok=true — the
// controller answered /version after Parse.
func TestEntryControllerOKWhenFree(t *testing.T) {
	skipUnderRace(t)
	t.Setenv("HOME", t.TempDir())
	mixedPort, httpPort, internalSOCKS := nextEntryPorts()
	controllerPort := nextControllerPort()

	s, self, _ := testStore(t, "svc-box")
	e := NewEngine(s.Dir(), s, self, nil)
	entry := NewEntry(e, EntryConfig{
		MixedPort:          mixedPort,
		HTTPPort:           httpPort,
		InternalSOCKS:      internalSOCKS,
		ExternalController: fmt.Sprintf("127.0.0.1:%d", controllerPort),
		DNS:                []string{fmt.Sprintf("tcp://127.0.0.1:%d", testDNSPort)},
	})
	if err := entry.Start(); err != nil {
		t.Fatalf("Entry.Start: %v", err)
	}
	defer entry.Stop()
	ok, errStr := entry.ControllerStatus()
	if ok == nil || !*ok {
		t.Fatalf("ControllerStatus = (%v, %q), want (true, \"\")", ok, errStr)
	}
}

// TestEntryControllerDownWhenPortHeld (I5-D6, M7 regression): the M7
// incident — another process holds 9090, mihomo logs "External
// controller listen error", and the daemon used to have nowhere to
// record it. Start must still succeed (the entry is SOCKS5+HTTP
// only; entry_ok is untouched) and ControllerStatus must report
// false naming the held port.
func TestEntryControllerDownWhenPortHeld(t *testing.T) {
	skipUnderRace(t)
	t.Setenv("HOME", t.TempDir())
	mixedPort, httpPort, internalSOCKS := nextEntryPorts()
	controllerPort := nextControllerPort()
	squatter, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", controllerPort))
	if err != nil {
		t.Fatalf("listen squatter: %v", err)
	}
	defer squatter.Close()

	s, self, _ := testStore(t, "svc-box")
	e := NewEngine(s.Dir(), s, self, nil)
	entry := NewEntry(e, EntryConfig{
		MixedPort:          mixedPort,
		HTTPPort:           httpPort,
		InternalSOCKS:      internalSOCKS,
		ExternalController: fmt.Sprintf("127.0.0.1:%d", controllerPort),
		DNS:                []string{fmt.Sprintf("tcp://127.0.0.1:%d", testDNSPort)},
	})
	if err := entry.Start(); err != nil {
		t.Fatalf("Entry.Start with the controller port held must still succeed (entry_ok is SOCKS5+HTTP only), got: %v", err)
	}
	defer entry.Stop()
	// The entry itself came up: the held controller did not take
	// it down.
	waitTCP(t, fmt.Sprintf("127.0.0.1:%d", mixedPort))
	ok, errStr := entry.ControllerStatus()
	if ok == nil || *ok {
		t.Fatalf("ControllerStatus = (%v, %q), want (false, reason naming %d)", ok, errStr, controllerPort)
	}
	if !strings.Contains(errStr, fmt.Sprint(controllerPort)) {
		t.Fatalf("ControllerStatus error = %q, want it to name the held port %d", errStr, controllerPort)
	}
}

// startCountingHTTPTarget is startHTTPTarget with an accept counter,
// so a test can prove a blocked connection never reached the target
// (not just that the client saw an error).
func startCountingHTTPTarget(t *testing.T, body string) (int, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen http target: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	var count atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			count.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(c)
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
	return ln.Addr().(*net.TCPAddr).Port, &count
}

// processLookupOK probes whether this environment can resolve a
// TCP connection's owning process (mihomo's PROCESS-NAME lookup:
// Linux netlink INET_DIAG + /proc). The sandbox cannot — its
// netlink receive fails ("no such file or directory") — so the live
// app-rule test skips there, exactly like the UDP test skips when
// UDP loopback is unavailable. It runs on CI and real machines;
// the sandbox-side proof is the live check on xc (see the fix
// report I4-fix-review1.md).
// processLookupOK probes whether this environment can resolve a
// TCP connection's owning process (see processLookupOnce). One
// attempt flakes ~1% of the time on xc (probe: 7/500), in two shapes:
// (a) "lstat /proc/<pid>: no such file or directory" — a pid dir
// vanishing mid-scan, transient; (b) "process of uid(0),inode(0) not
// found" — the lookup matches a lingering TIME_WAIT socket sharing
// the fresh connection's local port (mihomo's netlink dump keeps the
// first port+IP match, and a TIME_WAIT entry carries uid/inode 0);
// retrying the lookup on the SAME connection does not rescue (b),
// a FRESH connection does (probe: 3/300 initial fails, all rescued
// by a fresh retry, 0 unrescued). So retry the whole probe, fresh
// connection each time, up to 3 attempts. The residual flake rate is
// ~1e-6 per call; a failure then only skips the app-rule test once,
// it never fails it.
func processLookupOK() bool {
	for attempt := 0; attempt < 3; attempt++ {
		if processLookupOnce() {
			return true
		}
	}
	return false
}

func processLookupOnce() bool {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return false
	}
	defer ln.Close()
	accepted := make(chan struct{})
	go func() {
		defer close(accepted)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 1)
		_, _ = c.Read(buf)
	}()
	c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	la, ok := c.LocalAddr().(*net.TCPAddr)
	if !ok {
		return false
	}
	_, _, err = process.FindProcessName("tcp", netip.AddrFrom4([4]byte{127, 0, 0, 1}), la.Port)
	return err == nil
}

// TestEntryAppRuleEnforcedOverSOCKS5 (review M1, fix-i4-review1):
// an app-scoped block rule must actually block that app's traffic
// through the mixed-port entry — and only that app's. The app is
// this test binary itself: it connects to the entry's SOCKS5 port,
// so mihomo's PROCESS-NAME lookup resolves the test binary's own
// executable basename (Linux /proc/<pid>/exe). Four phases on one
// entry, reloaded between phases (the Reload path SetRule uses).
// A blocked phase is judged on two consecutive fresh connections:
// one served fetch is a transient PROCESS-NAME lookup miss (~1%,
// documented fail-open), two in a row means the rule is not
// enforced — see the comment inside blocked().
//
//  1. L2 block for this binary -> target.test is refused, the
//     target sees no connection at all.
//  2. L1 block for this binary x target.test -> still refused.
//  3. L1 block for this binary x other.test -> target.test is
//     served (the rule is domain-scoped, not a blanket block).
//  4. L2 block for a process name that is not this binary ->
//     target.test is served (the rule is app-scoped).
func TestEntryAppRuleEnforcedOverSOCKS5(t *testing.T) {
	skipUnderRace(t)
	// The sandbox cannot resolve a connection's owning process
	// (netlink INET_DIAG unavailable): PROCESS-NAME can never
	// match there, so the test would fail on the environment, not
	// the code. It runs on CI and real machines.
	if !processLookupOK() {
		t.Skip("process lookup unavailable in this environment (sandbox netlink INET_DIAG blocked)")
	}
	t.Setenv("HOME", t.TempDir())
	dns := startRecordingDNS(t)
	targetPort, accepts := startCountingHTTPTarget(t, "entry-ok")
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	selfApp := filepath.Base(exe)

	s, self, _ := testStore(t, "svc-box")
	e := NewEngine(s.Dir(), s, self, nil)
	// Phase 1 starts from the engine (SetRule before Start, as the
	// daemon does); later phases Reload directly.
	if _, err := e.SetRule(Rule{App: selfApp, Action: ActionBlock}); err != nil {
		t.Fatalf("SetRule L2 block: %v", err)
	}
	mixedPort, httpPort, internalSOCKS := nextEntryPorts()
	entry := NewEntry(e, EntryConfig{
		MixedPort:     mixedPort,
		HTTPPort:      httpPort,
		InternalSOCKS: internalSOCKS,
		DNS:           []string{fmt.Sprintf("tcp://127.0.0.1:%d", testDNSPort)},
	})
	if err := entry.Start(); err != nil {
		t.Fatalf("Entry.Start: %v", err)
	}
	defer entry.Stop()
	waitTCP(t, fmt.Sprintf("127.0.0.1:%d", mixedPort))
	proxy := fmt.Sprintf("127.0.0.1:%d", mixedPort)

	// Transient-miss accounting for blocked(): a blocked phase may
	// let exactly one fetch through when mihomo's PROCESS-NAME
	// lookup misses once (see the comment inside blocked); each such
	// leaked fetch reaches the target once, so the final accepts
	// check expects 2 (one per allowed phase) + transientMisses.
	transientMisses := 0

	blocked := func(what string) {
		t.Helper()
		before := accepts.Load()
		// mihomo's SOCKS5 handshake replies success before the
		// outbound dial, so a REJECT surfaces as err==nil with an
		// EMPTY body, not as an error: "served" means the entry-ok
		// body came back. A bare err==nil check mistakes an enforced
		// block for a successful fetch (the phase-1 CI failure: the
		// rule was enforced — no dial, no DNS query, target
		// untouched — but the test reported success).
		//
		// "Served" is judged on TWO consecutive fresh connections,
		// not one. A single served fetch is NOT proof the rule is
		// broken: mihomo's PROCESS-NAME lookup misses ~1% of single
		// attempts on xc (measured: 5/400 blocked fetches served in
		// fix-i4-dns-retry's 20-round run, ~1.25%; independent probe
		// of FindProcessName on the same machine: ~1.4%), and a miss
		// fails the rule open — the connection falls through to the
		// next rule and is served. The mechanism is upstream
		// (mihomo v1.19.34 component/process/process_linux.go:
		// resolveSocketByNetlink requests States=0xffffffff, sets
		// uid/inode/err=nil for EVERY dump response before checking
		// the port+IP match, and breaks on the FIRST match — so a
		// lingering TIME_WAIT socket sharing the fresh connection's
		// local port matches first with uid/inode 0, and the
		// /proc scan then fails with "process of uid(0),inode(0)
		// not found"; a pid dir vanishing mid-scan is the rarer
		// second shape). This is the documented fail-open behaviour
		// of the product (review-2 / mihomo.go:58-80): the rule
		// cannot promise every single fetch is blocked, only that a
		// working rule blocks persistently. So the correct assertion
		// is persistent allow: two consecutive fresh connections
		// both served means the rule is not enforced (a broken rule
		// serves deterministically, every time); a single served
		// fetch followed by a refusal is one transient lookup miss
		// (probability of two consecutive misses ~0.01% per phase).
		// This does NOT revive fix-round-3's rejected "retry
		// blocked() until it blocks": that would tolerate a rule
		// that applies late and hide a broken rule behind retries.
		// Here the second fetch is an independent sample, not a
		// wait-for-apply loop — if the rule is absent or wrong,
		// both fetches serve and the test still fails, which the
		// broken-rule control experiment in I4-fix-lookup-flake.md
		// verifies. A transiently served fetch does reach the
		// target once, so it is counted (transientMisses) and the
		// final accepts check expects 2 + transientMisses.
		served := 0
		for attempt := 0; attempt < 2; attempt++ {
			body, err := socks5Get(t, proxy, "target.test", targetPort)
			if err == nil && strings.Contains(body, "entry-ok") {
				served++
				continue
			}
			break // refused (or errored before dialing): rule held.
		}
		if served == 2 {
			t.Fatalf("%s: SOCKS5 to target.test served entry-ok on 2 consecutive fresh connections, want a refusal (app rule persistently not enforced)", what)
		}
		if served == 1 {
			transientMisses++
			t.Logf("%s: one fetch transiently served (lookup miss), refused on retry — counted, not a failure", what)
		}
		// A refused connection must never have reached the target;
		// a transiently served one reached it exactly once.
		time.Sleep(200 * time.Millisecond)
		if got := accepts.Load(); got != before+int32(served) {
			t.Fatalf("%s: target accepted %d connection(s), want %d (block evaded at the dial)", what, got, before+int32(served))
		}
	}
	allowed := func(what string) {
		t.Helper()
		// Reload applies async inside mihomo; retry the fetch
		// briefly so a slow apply cannot flake the allowed leg.
		deadline := time.Now().Add(5 * time.Second)
		for {
			body, err := socks5Get(t, proxy, "target.test", targetPort)
			if err == nil && strings.Contains(body, "entry-ok") {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: SOCKS5 to target.test never served (last err %v, dns queries %v)", what, err, dns.queries)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	reload := func(rules []Rule) {
		t.Helper()
		if err := entry.Reload(rules); err != nil {
			t.Fatalf("Entry.Reload %v: %v", rules, err)
		}
		time.Sleep(500 * time.Millisecond)
	}

	// 1. L2 block for this binary: refused, target untouched.
	blocked("phase 1 (L2 block, this binary)")
	// 2. L1 block for this binary x target.test: still refused.
	reload([]Rule{{App: selfApp, Domain: "target.test", Action: ActionBlock}})
	blocked("phase 2 (L1 block, this binary x target.test)")
	// 3. Same app, other domain: target.test is served.
	reload([]Rule{{App: selfApp, Domain: "other.test", Action: ActionBlock}})
	allowed("phase 3 (L1 block, this binary x other.test)")
	// 4. Same domain shape, other app: target.test is served.
	reload([]Rule{{App: "no-such-process-name", Action: ActionBlock}})
	allowed("phase 4 (L2 block, another app)")
	if got := accepts.Load(); got != 2+int32(transientMisses) {
		t.Fatalf("target accepted %d connection(s), want %d (one per allowed phase plus %d transient lookup miss(es) in blocked phases)", got, 2+int32(transientMisses), transientMisses)
	}
}
