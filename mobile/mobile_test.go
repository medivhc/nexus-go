package mobile

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestValidateJoinCode(t *testing.T) {
	if got := ValidateJoinCode("ABCDEF-GHJKMN"); got != "" {
		t.Fatalf("valid code rejected: %s", got)
	}
	// Scanner/typing noise is normalized, not rejected.
	if got := ValidateJoinCode(" abcdef-ghjkmn "); got != "" {
		t.Fatalf("padded lowercase code rejected: %s", got)
	}
	if got := ValidateJoinCode("ABC DEF-GHJ KMN"); got != "" {
		t.Fatalf("space-separated code rejected: %s", got)
	}
	for _, bad := range []string{
		"", "ABCDEF", "ABCDEF-GHIJK", "ABCDEF-GHIJKLM",
		"ABCDEF-GHIJK1", // 1 not in alphabet
		"ABCDEF-GHIJKL", // L not in alphabet
		"ABCDEF-GHIJKO", // O not in alphabet
		"ABCDEF-GHIJKI", // I not in alphabet
		"ABCDEF_GHJKMN",
	} {
		if got := ValidateJoinCode(bad); got == "" {
			t.Fatalf("invalid code %q accepted", bad)
		}
	}
	if !JoinCodeLooksComplete("ABCDEF-GHJKMN") || JoinCodeLooksComplete("ABCDEF") {
		t.Fatalf("JoinCodeLooksComplete wrong")
	}
	if got := NormalizeJoinCode(" ab cd-ef "); got != "ABCD-EF" {
		t.Fatalf("NormalizeJoinCode = %q", got)
	}
}

func TestPowerModeAndStop(t *testing.T) {
	n := NewNode()
	if n.PowerMode() != PowerBalanced || n.PowerModeName() != "balanced" {
		t.Fatalf("default power mode wrong: %d %s", n.PowerMode(), n.PowerModeName())
	}
	if got := n.SetPowerMode(99); got == "" {
		t.Fatalf("invalid power mode accepted")
	}
	if n.PowerMode() != PowerBalanced {
		t.Fatalf("invalid SetPowerMode changed the mode")
	}
	if got := n.SetPowerMode(PowerSaver); got != "" {
		t.Fatalf("SetPowerMode(powersaver) rejected: %s", got)
	}
	if n.PowerModeName() != "powersaver" {
		t.Fatalf("PowerModeName = %s", n.PowerModeName())
	}
	// One-key stop (R104): no retry can resurrect it.
	n.Start()
	n.OnTransportUp()
	n.RecordProbe(true, 12)
	if n.State() != VpnConnected {
		t.Fatalf("state = %s, want connected", n.StateName())
	}
	if got := n.Stop(); got == "" {
		t.Fatalf("Stop returned empty summary")
	}
	if n.State() != VpnOff || n.ReconnectTries() != 0 {
		t.Fatalf("after Stop: state=%s tries=%d", n.StateName(), n.ReconnectTries())
	}
	n.OnTransportDown() // must not arm a retry while stopped
	if n.ReconnectTries() != 0 {
		t.Fatalf("stopped node armed a reconnect")
	}
}

func TestVPNStateIsRealNotSwitch(t *testing.T) {
	oldNow := nowUnixMilli
	defer func() { nowUnixMilli = oldNow }()
	now := int64(1_000_000)
	nowUnixMilli = func() int64 { return now }

	n := NewNode()
	if n.State() != VpnOff {
		t.Fatalf("fresh node state = %s, want off", n.StateName())
	}
	n.Start()
	if n.State() != VpnConnecting {
		t.Fatalf("started, transport down: state = %s, want connecting", n.StateName())
	}
	// Transport up but no probe yet: degraded, not connected.
	// A switch-only implementation would report connected here.
	n.OnTransportUp()
	if n.State() != VpnDegraded {
		t.Fatalf("transport up, no probe: state = %s, want degraded", n.StateName())
	}
	n.RecordProbe(true, 12)
	if n.State() != VpnConnected {
		t.Fatalf("fresh probe: state = %s, want connected", n.StateName())
	}
	// Probe goes stale (balanced window 30s): degraded again.
	now += 31_000
	if n.State() != VpnDegraded {
		t.Fatalf("stale probe: state = %s, want degraded", n.StateName())
	}
	// Failed probe while up: degraded.
	now += 1000
	n.RecordProbe(false, 5000)
	if n.State() != VpnDegraded || n.LastProbeRTTMs() != 5000 {
		t.Fatalf("failed probe: state=%s rtt=%d", n.StateName(), n.LastProbeRTTMs())
	}
	// Transport dies: reconnecting, with tries counting.
	n.OnTransportDown()
	if n.State() != VpnReconnecting || n.ReconnectTries() != 1 {
		t.Fatalf("transport down: state=%s tries=%d", n.StateName(), n.ReconnectTries())
	}
	if got := n.Summary(); !strings.Contains(got, "reconnecting") {
		t.Fatalf("Summary = %q", got)
	}
}

func TestReconnectBackoff(t *testing.T) {
	n := NewNode()
	n.Start()
	// tries=0 (before any failure): base delay.
	if got := n.ReconnectDelayMs(); got != 1000 {
		t.Fatalf("balanced tries=0 delay = %d, want 1000", got)
	}
	n.OnTransportDown() // tries=1
	if got := n.ReconnectDelayMs(); got != 1000 {
		t.Fatalf("tries=1 delay = %d, want 1000", got)
	}
	n.OnTransportDown() // tries=2
	if got := n.ReconnectDelayMs(); got != 2000 {
		t.Fatalf("tries=2 delay = %d, want 2000", got)
	}
	for i := 0; i < 5; i++ {
		n.OnTransportDown()
	}
	if got := n.ReconnectDelayMs(); got != 60_000 {
		t.Fatalf("balanced delay must cap at 60000, got %d", got)
	}
	// Power modes reshape the curve.
	n2 := NewNode()
	n2.SetPowerMode(PowerPerformance)
	n2.Start()
	for i := 0; i < 6; i++ {
		n2.OnTransportDown()
	}
	// tries=6: base 500 doubled 5 times = 16000.
	if got := n2.ReconnectDelayMs(); got != 16000 {
		t.Fatalf("performance tries=6 delay = %d, want 16000", got)
	}
	n3 := NewNode()
	n3.SetPowerMode(PowerSaver)
	n3.Start()
	n3.OnTransportDown()
	n3.OnTransportDown()
	if got := n3.ReconnectDelayMs(); got != 4000 {
		t.Fatalf("powersaver tries=2 delay = %d, want 4000", got)
	}
	// A fresh success resets the count.
	n.OnTransportUp()
	if n.ReconnectTries() != 0 {
		t.Fatalf("OnTransportUp did not reset tries")
	}
}

func TestAppExitRules(t *testing.T) {
	n := NewNode()
	if got := n.AppExitFor("com.example.browser", "example.com"); got != "" {
		t.Fatalf("no rule yet, got %q", got)
	}
	if errStr := n.SetAppExit("com.example.browser", "xc-pc-linux"); errStr != "" {
		t.Fatalf("SetAppExit rejected: %s", errStr)
	}
	if n.AppExitVersion() != 1 {
		t.Fatalf("AppExitVersion = %d, want 1", n.AppExitVersion())
	}
	if got := n.AppExitFor("com.example.browser", "example.com"); got != "exit:xc-pc-linux" {
		t.Fatalf("AppExitFor = %q", got)
	}
	// Other apps are unaffected (L2 app-only rule).
	if got := n.AppExitFor("com.other.app", "example.com"); got != "" {
		t.Fatalf("unmatched app got %q", got)
	}
	// Update the same app, then remove it.
	if errStr := n.SetAppExit("com.example.browser", "nu-sh-1217"); errStr != "" {
		t.Fatalf("update rejected: %s", errStr)
	}
	if n.AppExitVersion() != 2 {
		t.Fatalf("update version = %d, want 2", n.AppExitVersion())
	}
	if got := n.AppExitFor("com.example.browser", ""); got != "exit:nu-sh-1217" {
		t.Fatalf("updated AppExitFor = %q", got)
	}
	if errStr := n.SetAppExit("com.example.browser", ""); errStr != "" {
		t.Fatalf("remove rejected: %s", errStr)
	}
	if got := n.AppExitFor("com.example.browser", ""); got != "" {
		t.Fatalf("removed rule still resolves: %q", got)
	}
	if errStr := n.SetAppExit("", "xc-pc-linux"); errStr == "" {
		t.Fatalf("empty app accepted")
	}
	if errStr := n.SetAppExit("bad name", "xc-pc-linux"); errStr == "" {
		t.Fatalf("app with space accepted")
	}
	if n.AppExitCount() != 0 {
		t.Fatalf("AppExitCount = %d", n.AppExitCount())
	}
}

func TestAppExitPersistence(t *testing.T) {
	dir := t.TempDir()
	n := NewNode()
	n.SetAppExit("com.example.browser", "xc-pc-linux")
	n.SetAppExit("com.example.mail", "nu-sh-1217")
	if errStr := n.SaveAppExits(dir); errStr != "" {
		t.Fatalf("SaveAppExits: %s", errStr)
	}
	if _, err := os.Stat(filepath.Join(dir, "app-exits.json")); err != nil {
		t.Fatalf("app-exits.json not written: %v", err)
	}
	n2 := NewNode()
	if errStr := n2.LoadAppExits(dir); errStr != "" {
		t.Fatalf("LoadAppExits: %s", errStr)
	}
	if got := n2.AppExitFor("com.example.browser", ""); got != "exit:xc-pc-linux" {
		t.Fatalf("restored browser exit = %q", got)
	}
	if n2.AppExitVersion() != 2 {
		t.Fatalf("restored version = %d, want 2", n2.AppExitVersion())
	}
	// Missing file is a fresh install, not an error.
	n3 := NewNode()
	if errStr := n3.LoadAppExits(t.TempDir()); errStr != "" {
		t.Fatalf("missing file rejected: %s", errStr)
	}
	// Corrupt file is an error and leaves memory untouched.
	badDir := t.TempDir()
	os.WriteFile(filepath.Join(badDir, "app-exits.json"), []byte("{nope"), 0o600)
	if errStr := n2.LoadAppExits(badDir); errStr == "" {
		t.Fatalf("corrupt file accepted")
	}
	if got := n2.AppExitFor("com.example.browser", ""); got != "exit:xc-pc-linux" {
		t.Fatalf("corrupt load clobbered memory: %q", got)
	}
}

func TestPolicyApply(t *testing.T) {
	oldNow := nowUnixMilli
	defer func() { nowUnixMilli = oldNow }()
	nowUnixMilli = func() int64 { return 1_700_000_000_000 }

	n := NewNode()
	if n.PolicyVersion() != 0 || n.PolicyChangedSince(0) {
		t.Fatalf("fresh node has a policy version")
	}
	rules := `[{"app":"com.example.browser","action":"via","via_target":"exit:xc-pc-linux","priority":10}]`
	if got := n.ApplyPolicy(rules, 7); got != "" {
		t.Fatalf("ApplyPolicy v7 rejected: %s", got)
	}
	if n.PolicyVersion() != 7 || n.PolicyRuleCount() != 1 || n.PolicyChangedMs() == 0 {
		t.Fatalf("policy state: v=%d rules=%d changedMs=%d",
			n.PolicyVersion(), n.PolicyRuleCount(), n.PolicyChangedMs())
	}
	if !n.PolicyChangedSince(6) || n.PolicyChangedSince(7) {
		t.Fatalf("PolicyChangedSince wrong")
	}
	// Stale and duplicate bundles are rejected, version untouched.
	if got := n.ApplyPolicy(rules, 7); got == "" {
		t.Fatalf("duplicate version accepted")
	}
	if got := n.ApplyPolicy(rules, 3); got == "" {
		t.Fatalf("stale version accepted")
	}
	if n.PolicyVersion() != 7 {
		t.Fatalf("stale apply moved version to %d", n.PolicyVersion())
	}
	// An invalid rule aborts the whole bundle.
	bad := `[{"app":"com.example.browser","action":"explode","priority":1}]`
	if got := n.ApplyPolicy(bad, 8); got == "" {
		t.Fatalf("invalid rule accepted")
	}
	if n.PolicyVersion() != 7 {
		t.Fatalf("invalid bundle moved version to %d", n.PolicyVersion())
	}
	if got := n.ApplyPolicy("not json", 9); got == "" {
		t.Fatalf("non-JSON policy accepted")
	}
}

// TestExportedAPIHasNoUint64 guards the gobind uint rule (see
// doc.go): gobind silently drops any method mentioning uint64/
// uint32/uint16/uint from the .aar, which broke the Kotlin build
// the first time (PolicyVersion/AppExitVersion vanished, Kotlin
// reported "Unresolved reference"). If a uint ever sneaks into an
// exported Node signature, this test fails loudly instead.
func TestExportedAPIHasNoUint64(t *testing.T) {
	forbidden := map[reflect.Kind]bool{
		reflect.Uint: true, reflect.Uint16: true,
		reflect.Uint32: true, reflect.Uint64: true,
	}
	nt := reflect.TypeOf(&Node{})
	for i := 0; i < nt.NumMethod(); i++ {
		m := nt.Method(i)
		if m.PkgPath != "" {
			continue // unexported
		}
		mt := m.Type
		for j := 0; j < mt.NumIn(); j++ {
			if forbidden[mt.In(j).Kind()] {
				t.Errorf("Node.%s param %d has forbidden kind %s", m.Name, j, mt.In(j).Kind())
			}
		}
		for j := 0; j < mt.NumOut(); j++ {
			if forbidden[mt.Out(j).Kind()] {
				t.Errorf("Node.%s result %d has forbidden kind %s", m.Name, j, mt.Out(j).Kind())
			}
		}
	}
}

func TestKeepAliveValues(t *testing.T) {
	n := NewNode()
	if n.KeepAliveForegroundIntervalSec() != 60 {
		t.Fatalf("foreground interval = %d", n.KeepAliveForegroundIntervalSec())
	}
	if n.KeepAliveWorkIntervalMin() != 15 {
		t.Fatalf("work interval = %d (platform minimum is 15)", n.KeepAliveWorkIntervalMin())
	}
	if n.KeepAliveProbeIntervalSec() != 30 {
		t.Fatalf("balanced probe interval = %d", n.KeepAliveProbeIntervalSec())
	}
	n.SetPowerMode(PowerSaver)
	if n.KeepAliveProbeIntervalSec() != 60 {
		t.Fatalf("powersaver probe interval = %d", n.KeepAliveProbeIntervalSec())
	}
	if !strings.Contains(n.BatteryOptimizationIntentAction(), "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS") {
		t.Fatalf("intent action = %s", n.BatteryOptimizationIntentAction())
	}
	if !strings.Contains(n.BatteryOptimizationSteps(), "Unrestricted") {
		t.Fatalf("guide steps missing Unrestricted")
	}
	if n.BatteryOptimizationIgnored() {
		t.Fatalf("ignored defaults to true")
	}
	n.SetBatteryOptimizationIgnored(true)
	if !n.BatteryOptimizationIgnored() {
		t.Fatalf("ignored flag not set")
	}
}

// --- DNS probe: minimal UDP stub answering A 10.1.2.3 ---

type dnsStub struct {
	conn net.PacketConn
	wg   sync.WaitGroup
	mu   sync.Mutex
	hits int
}

func startDNSStub(t *testing.T) *dnsStub {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stub: %v", err)
	}
	s := &dnsStub{conn: pc}
	s.wg.Add(1)
	go s.serve()
	t.Cleanup(func() {
		pc.Close()
		s.wg.Wait()
	})
	return s
}

func (s *dnsStub) addr() string { return s.conn.LocalAddr().String() }

func (s *dnsStub) serve() {
	defer s.wg.Done()
	buf := make([]byte, 512)
	for {
		n, addr, err := s.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		resp := buildDNSResponse(buf[:n])
		if resp == nil {
			continue
		}
		s.mu.Lock()
		s.hits++
		s.mu.Unlock()
		s.conn.WriteTo(resp, addr)
	}
}

// buildDNSResponse answers the first question with A 10.1.2.3.
func buildDNSResponse(q []byte) []byte {
	// Find the end of QNAME.
	i := 12
	for i < len(q) {
		l := int(q[i])
		if l == 0 {
			i++
			break
		}
		i += 1 + l
	}
	if i+4 > len(q) {
		return nil
	}
	qEnd := i + 4 // QTYPE + QCLASS
	resp := make([]byte, 0, qEnd+16)
	resp = append(resp, q[0], q[1])    // ID
	resp = append(resp, 0x81, 0x80)    // flags: response, no error
	resp = append(resp, 0, 1)          // QDCOUNT
	resp = append(resp, 0, 1)          // ANCOUNT
	resp = append(resp, 0, 0, 0, 0)    // NSCOUNT, ARCOUNT
	resp = append(resp, q[12:qEnd]...) // question verbatim
	resp = append(resp, 0xc0, 0x0c)    // name pointer to QNAME
	resp = append(resp, 0, 1)          // TYPE A
	resp = append(resp, 0, 1)          // CLASS IN
	resp = append(resp, 0, 0, 0, 60)   // TTL 60
	resp = append(resp, 0, 4)          // RDLENGTH
	resp = append(resp, 10, 1, 2, 3)   // RDATA
	return resp
}

func TestProbeDNSViaStub(t *testing.T) {
	// The sandbox blocks UDP loopback (datagrams never arrive, see
	// udpLoopbackOK); the test runs on xc/CI instead, same as the
	// routing package's UDP tests.
	if !udpLoopbackOK() {
		t.Skip("UDP loopback unavailable in this environment (sandbox blocks UDP)")
	}
	stub := startDNSStub(t)
	n := NewNode()
	n.Start()
	n.OnTransportUp()
	got, err := n.ProbeDNSWithServer("example.com", stub.addr())
	if err != nil {
		t.Fatalf("ProbeDNSWithServer: %v", err)
	}
	if !strings.Contains(got, "10.1.2.3") || !strings.Contains(got, "rtt=") {
		t.Fatalf("probe result = %q", got)
	}
	if n.State() != VpnConnected {
		t.Fatalf("after good probe state = %s, want connected", n.StateName())
	}
	stub.mu.Lock()
	hits := stub.hits
	stub.mu.Unlock()
	// LookupHost issues A and AAAA queries in parallel, so the stub
	// sees 2 hits for one probe call — assert at-least-one, not
	// exactly-one.
	if hits < 1 {
		t.Fatalf("stub saw %d queries, want at least 1", hits)
	}
	// A dead server fails fast-ish and degrades the state.
	n2 := NewNode()
	n2.Start()
	n2.OnTransportUp()
	dead := "127.0.0.1:1" // nothing listens; refused/timeout
	_, err = n2.ProbeDNSWithServer("example.com", dead)
	if err == nil {
		t.Fatalf("probe to dead server succeeded")
	}
	if n2.State() != VpnDegraded {
		t.Fatalf("after failed probe state = %s, want degraded", n2.StateName())
	}
	// No server configured at all is an error, not a silent pass.
	// (Pure logic — no UDP involved, so it runs everywhere.)
	n3 := NewNode()
	if _, err := n3.ProbeDNS("example.com"); err == nil {
		t.Fatalf("probe with no server succeeded")
	}
	// ProbeDNS uses the configured server.
	n4 := NewNode()
	n4.SetDNSServer(stub.addr())
	if _, err := n4.ProbeDNS("example.com"); err != nil {
		t.Fatalf("ProbeDNS via configured server: %v", err)
	}
}

// udpLoopbackOK reports whether a UDP datagram can round-trip over
// loopback here (same probe as internal/routing's tests). The
// sandbox blocks UDP, so DNS-probe tests skip there and run on xc.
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
		if n, err := c.Read(buf); err == nil && n == 4 {
			return true
		}
	}
	return false
}
