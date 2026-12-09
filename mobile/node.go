package mobile

import (
	"fmt"
	"sync"
	"time"

	"github.com/medivhc/nexus-go/internal/routing"
)

// nowUnixMilli is the adapter's clock, overridable in tests. The
// adapter is not core-layer code (tools/check.go only constrains
// internal/core), but a single clock seam keeps the reconnect and
// freshness logic deterministic under test.
var nowUnixMilli = func() int64 { return time.Now().UnixMilli() }

// Power modes (R104). The numbers are the stable wire values the
// Kotlin side stores in SharedPreferences; do not renumber.
const (
	// PowerBalanced is the default: normal reconnect backoff and a
	// 30s probe-freshness window.
	PowerBalanced = 0
	// PowerPerformance reconnects aggressively and probes every 10s.
	PowerPerformance = 1
	// PowerSaver backs off harder, probes every 60s, and lets the OS
	// suspend the VPN more readily.
	PowerSaver = 2
)

// VPN states (R147). The value is REAL connection state, not the
// switch position: Connected requires a recent successful probe on
// top of a live transport; a live transport with a failing probe is
// Degraded; a dead transport with retries left is Reconnecting.
const (
	// VpnOff: stopped by the user (one-key stop) or never started.
	VpnOff = 0
	// VpnConnecting: transport dial in progress, no probe yet.
	VpnConnecting = 1
	// VpnConnected: transport up and a probe succeeded within the
	// power-mode freshness window.
	VpnConnected = 2
	// VpnDegraded: transport up but the last probe failed or went
	// stale — traffic may still flow, but the app must say so.
	VpnDegraded = 3
	// VpnReconnecting: transport down, automatic retry in progress.
	VpnReconnecting = 4
)

// Node is the Android app's single handle on the Go side. One Node
// per app process; the Kotlin side holds it for the app lifetime.
// All fields are unexported (JNI stem rule, see doc.go).
//
// Concurrency (M-1, I5 wave B fix): the Kotlin side calls one Node
// from the UI thread, a probe thread, WorkManager and the VpnService
// at once, so every method is safe for concurrent use — one mutex
// guards all fields. Helpers suffixed Locked assume mu is held;
// exported methods take it first and never call each other while
// holding it (no nested locking).
type Node struct {
	// mu guards every field below.
	mu sync.Mutex

	powerMode      int
	transportUp    bool
	lastProbeOK    bool
	lastProbeMs    int64 // Unix milli of the last probe, 0 = never
	lastProbeRTTMs int64
	reconnectTries int
	stopped        bool
	started        bool
	dnsServer      string

	// Policy cache (R153, policy.go): last applied daemon bundle.
	policyVersion   uint64
	policyChangedMs int64
	policyRules     []routing.Rule

	// Per-app exit rules (R112, appexit.go).
	appExits       []routing.Rule
	appExitVersion uint64

	// Battery-optimization state (R143, keepalive.go), set by Kotlin.
	batteryOptIgnored bool
}

// NewNode returns a Node in the stopped/off state, balanced power.
func NewNode() *Node {
	return &Node{powerMode: PowerBalanced, stopped: true}
}

// PowerMode returns the current power mode (R104).
func (n *Node) PowerMode() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.powerMode
}

// PowerModeName returns "balanced", "performance" or "powersaver".
func (n *Node) PowerModeName() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.powerModeNameLocked()
}

// powerModeNameLocked is PowerModeName with mu held.
func (n *Node) powerModeNameLocked() string {
	switch n.powerMode {
	case PowerPerformance:
		return "performance"
	case PowerSaver:
		return "powersaver"
	default:
		return "balanced"
	}
}

// SetPowerMode switches the power mode (R104). An unknown value is
// rejected and the previous mode is kept; returns "" on success or
// a reason string.
func (n *Node) SetPowerMode(mode int) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	switch mode {
	case PowerBalanced, PowerPerformance, PowerSaver:
		n.powerMode = mode
		return ""
	default:
		return "unknown power mode"
	}
}

// probeFreshMsLocked is how recent a successful probe must be to
// count the VPN as Connected, by power mode. Caller must hold mu.
func (n *Node) probeFreshMsLocked() int64 {
	switch n.powerMode {
	case PowerPerformance:
		return 10_000
	case PowerSaver:
		return 60_000
	default:
		return 30_000
	}
}

// Start clears the one-key-stop latch and moves to Connecting. The
// Kotlin VpnService calls this after Builder.establish() returns.
func (n *Node) Start() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.stopped = false
	n.started = true
	n.reconnectTries = 0
}

// Stop is the one-key stop (R104): it clears the reconnect count,
// marks the node stopped, and drops the transport flag, so no
// automatic retry can resurrect the VPN until Start is called
// again. Returns a one-line summary for the UI toast.
func (n *Node) Stop() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.stopped = true
	n.started = false
	n.transportUp = false
	n.reconnectTries = 0
	return "VPN stopped"
}

// OnTransportUp is called by the Kotlin side when the QUIC
// transport reports a live path. It clears the reconnect count:
// a fresh connection is not a retry.
func (n *Node) OnTransportUp() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.stopped {
		return
	}
	n.transportUp = true
	n.reconnectTries = 0
}

// OnTransportDown is called when the transport reports the path
// dead (R147). It arms the reconnect counter; the Kotlin side
// schedules the next dial after ReconnectDelayMs.
func (n *Node) OnTransportDown() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.transportUp = false
	if !n.stopped && n.started {
		n.reconnectTries++
	}
}

// RecordProbe records the outcome of one DNS/connectivity probe
// (R147/R155): ok and the round-trip in milliseconds. A failed
// probe does not by itself move the state to Reconnecting — only
// the transport callback does that — but it does move Connected to
// Degraded.
func (n *Node) RecordProbe(ok bool, rttMs int64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.lastProbeOK = ok
	n.lastProbeRTTMs = rttMs
	n.lastProbeMs = nowUnixMilli()
}

// LastProbeRTTMs returns the last probe round-trip, or -1 if no
// probe has ever run.
func (n *Node) LastProbeRTTMs() int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.lastProbeRTTMsLocked()
}

// lastProbeRTTMsLocked is LastProbeRTTMs with mu held.
func (n *Node) lastProbeRTTMsLocked() int64 {
	if n.lastProbeMs == 0 {
		return -1
	}
	return n.lastProbeRTTMs
}

// State returns the real VPN state (R147). It is computed, never
// stored: the Kotlin switch position is not consulted.
func (n *Node) State() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.stateLocked()
}

// stateLocked is State with mu held.
func (n *Node) stateLocked() int {
	if n.stopped || !n.started {
		return VpnOff
	}
	if !n.transportUp {
		if n.reconnectTries > 0 {
			return VpnReconnecting
		}
		return VpnConnecting
	}
	if n.lastProbeOK && n.lastProbeMs != 0 &&
		nowUnixMilli()-n.lastProbeMs <= n.probeFreshMsLocked() {
		return VpnConnected
	}
	return VpnDegraded
}

// StateName returns "off", "connecting", "connected", "degraded"
// or "reconnecting" for the UI.
func (n *Node) StateName() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.stateNameLocked()
}

// ReconnectDelayMs is the backoff before the next automatic dial
// (R147): base 1s doubling per try, capped per power mode. The
// Kotlin side reads it after each OnTransportDown and schedules
// the dial; the Go side never sleeps, so the policy stays testable
// and the app stays in charge of its own timers.
func (n *Node) ReconnectDelayMs() int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	base, capMs := int64(1000), int64(60_000)
	switch n.powerMode {
	case PowerPerformance:
		base, capMs = 500, 30_000
	case PowerSaver:
		base, capMs = 2000, 120_000
	}
	delay := base
	for i := 1; i < n.reconnectTries; i++ {
		delay *= 2
		if delay >= capMs {
			return capMs
		}
	}
	if delay > capMs {
		return capMs
	}
	return delay
}

// ReconnectTries returns how many consecutive transport failures
// have been seen since the last success.
func (n *Node) ReconnectTries() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.reconnectTries
}

// ResetReconnect clears the retry count without touching the
// transport flag (used after a manual retry from the UI).
func (n *Node) ResetReconnect() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.reconnectTries = 0
}

// SetDNSServer records the DNS server the VPN should probe
// through (R155), e.g. the daemon's internal DNS or a public
// resolver reached via the tunnel. Empty clears it.
func (n *Node) SetDNSServer(server string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.dnsServer = server
}

// DNSServer returns the configured probe DNS server, or "".
func (n *Node) DNSServer() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.dnsServer
}

// Summary is a one-line status for the notification / widget:
// "connected · 12ms · policy v7 · balanced".
func (n *Node) Summary() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	rtt := n.lastProbeRTTMsLocked()
	rttStr := "no probe yet"
	if rtt >= 0 {
		rttStr = fmt.Sprintf("%dms", rtt)
	}
	return fmt.Sprintf("%s · %s · policy v%d · %s",
		n.stateNameLocked(), rttStr, n.policyVersion, n.powerModeNameLocked())
}

// stateNameLocked is StateName with mu held.
func (n *Node) stateNameLocked() string {
	switch n.stateLocked() {
	case VpnConnecting:
		return "connecting"
	case VpnConnected:
		return "connected"
	case VpnDegraded:
		return "degraded"
	case VpnReconnecting:
		return "reconnecting"
	default:
		return "off"
	}
}
