// Package observe is the M12 observability hook layer (DESIGN M12,
// SCOPE G05/R106/R119/R120). V1 delivers the Observe interface plus
// real call sites in the modules that produce the events; V1.x plugs an
// OpenTelemetry exporter behind the same interface.
//
// The interface is the contract every module observes: a connection is
// established, a routing decision is made, a rule changes, a task
// starts or ends, a service is health-checked, a name is resolved.
// Modules depend only on this interface (stdlib only — observe imports
// nothing from nexus-go), so no module can break another by observing.
//
// What an event may carry is as much the contract as the method set:
// identifiers (peer IDs, device/service names, addresses, ports,
// rule names), timings and outcomes — never payloads, never secret
// values, never tokens. The redaction rules in redact.go are the
// single enforcement point (see DATA.md for the per-event field
// caliber and the R119/R120 data definitions). The Recorder applies
// them to every free-text field at record time, so a call site that
// forwards an error string cannot leak a secret into the record.
//
// Implementations:
//
//   - Nop: discards everything. The zero value for "not wired".
//   - Recorder: in-memory ring (latest N envelopes, queryable via
//     Events) plus an optional JSON-lines sink (one envelope per line),
//     e.g. a rotating file under the state directory. The daemon wires
//     one; tests use one with a nil sink.
//
// Call sites (V1, all live — no interface-only stubs):
//
//   - Connection: transport dial/accept (QUIC peer connections),
//     relay pool DialVia (relayed leg), routing DialService /
//     ServiceDispatcher (service streams).
//   - RouteDecision: routing Engine.Explain / ExplainProbed.
//   - RuleChange: routing Engine.SetRule (I4 seam — the handler and
//     the engine stub exist in V1, the m5 track implements the rule
//     store; the observe call already sits behind the success path,
//     so no call site is added later by hand).
//   - TaskStart/TaskEnd: terminal Manager session open / process exit.
//     Agent tasks (M9) call the same two methods with
//     Kind "agent-task".
//   - ServiceHealth: routing Engine.Publish (local-port probe) and
//     the service dispatcher (loopback dial latency).
//   - DNS: routing Engine.Resolve (.internal names resolve against
//     the roster, never public DNS).
//
// Public DNS resolution inside mihomo is not visible to Go code and
// is out of scope for the V1 hooks (V1.x exporter work can tap the
// mihomo log instead); DATA.md says so explicitly rather than
// pretending the record is complete.
package observe

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

// Observe is the V1 observability interface. Every method must be
// cheap, non-blocking and panic-free: a hook must never break the
// operation it observes. Implementations that do I/O (the Recorder's
// file sink) swallow write errors internally.
type Observe interface {
	// Connection records one connection establishment (or a failed
	// establishment attempt): QUIC peer connections, relayed legs
	// and service streams. See ConnectionEvent for the R120 fields
	// (matched rule, exit, actual path) carried on the record itself.
	Connection(ev ConnectionEvent)
	// RouteDecision records one routing decision: destination,
	// matched rule, action and reason. Emitted by Engine.Explain.
	RouteDecision(ev RouteDecision)
	// RuleChange records one rule mutation after it has been applied.
	// The actor is a device/peer name, never a secret.
	RuleChange(ev RuleChange)
	// TaskStart / TaskEnd bracket one task lifecycle: a terminal
	// session today, an agent task (M9) tomorrow. Name is the
	// redacted command/label, never raw input.
	TaskStart(ev TaskEvent)
	TaskEnd(ev TaskEvent)
	// ServiceHealth records one reachability + latency observation
	// for a published service (R119).
	ServiceHealth(ev ServiceHealthEvent)
	// DNS records one name resolution the daemon itself performed
	// (R106): .internal names against the roster. Public DNS inside
	// mihomo is not recorded (see package doc).
	DNS(ev DNSEvent)
}

// OrNop returns o, or the Nop observer when o is nil, so call sites
// never need a nil check.
func OrNop(o Observe) Observe {
	if o == nil {
		return nopObserver{}
	}
	return o
}

// nopObserver discards every event.
type nopObserver struct{}

func (nopObserver) Connection(ConnectionEvent)       {}
func (nopObserver) RouteDecision(RouteDecision)      {}
func (nopObserver) RuleChange(RuleChange)            {}
func (nopObserver) TaskStart(TaskEvent)              {}
func (nopObserver) TaskEnd(TaskEvent)                {}
func (nopObserver) ServiceHealth(ServiceHealthEvent) {}
func (nopObserver) DNS(DNSEvent)                     {}

// NewID returns a random 16-hex-char connection/task identifier.
// IDs correlate records about one thing (R120 traceability); they
// carry no identity and are safe to log.
func NewID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand does not fail in practice; fall back to a
		// time-derived value rather than failing the caller.
		return hex.EncodeToString([]byte(time.Now().Format(time.RFC3339Nano)))[:16]
	}
	return hex.EncodeToString(b[:])
}

// ConnectionEvent is one structured connection record (R106/R120).
// Only routing metadata: no payload, no secret, no token — see DATA.md.
type ConnectionEvent struct {
	At time.Time `json:"at"`
	// ID correlates this connection across records (dial, service
	// stream, close); see NewID.
	ID string `json:"id"`
	// Kind: "quic-peer" (QUIC connection to a peer), "service"
	// (0x03 service stream), "proxy-outbound" (entry dial-out).
	Kind      string `json:"kind"`
	Direction string `json:"direction"` // "in" | "out"
	// Peer is the hex PeerID of the remote end ("" when unknown,
	// e.g. a failed dial to an address with no identity yet).
	Peer       string `json:"peer,omitempty"`
	LocalAddr  string `json:"local_addr,omitempty"`
	RemoteAddr string `json:"remote_addr,omitempty"`
	// Service is the <service>.<device>.internal name for service
	// streams, "" otherwise.
	Service string `json:"service,omitempty"`
	// Via: "direct" | "relay". RelayPeer names the relay when Via
	// is "relay".
	Via       string `json:"via,omitempty"`
	RelayPeer string `json:"relay_peer,omitempty"`
	// Rule is the matched rule name/id for this connection, Exit
	// is the exit the rule selected ("direct" | "relay" | "local").
	// Together with Via they make one connection traceable end to
	// end (R120).
	Rule   string `json:"rule,omitempty"`
	Exit   string `json:"exit,omitempty"`
	Status string `json:"status"` // "ok" | "failed"
	// Error is the failure reason, redacted at record time.
	Error string `json:"error,omitempty"`
	// RTTMs is the handshake/dial round-trip in ms (0 = unknown).
	RTTMs int64 `json:"rtt_ms,omitempty"`
	// DurationMs / BytesIn / BytesOut are set when known at record
	// time (service streams know them on close); 0 = unknown.
	DurationMs int64 `json:"duration_ms,omitempty"`
	BytesIn    int64 `json:"bytes_in,omitempty"`
	BytesOut   int64 `json:"bytes_out,omitempty"`
}

// RouteDecision is one routing decision (G05: every routing decision
// has structured telemetry).
type RouteDecision struct {
	At          time.Time `json:"at"`
	Destination string    `json:"destination"`
	MatchedRule string    `json:"matched_rule,omitempty"`
	Action      string    `json:"action"` // "direct" | "relay" | "local-service" | "block"
	Via         string    `json:"via,omitempty"`
	Reason      string    `json:"reason,omitempty"` // redacted at record time
	RTTMs       int64     `json:"rtt_ms,omitempty"` // probed RTT, 0 = not probed
	DurationMs  int64     `json:"duration_ms,omitempty"`
}

// RuleChange is one applied rule mutation (G05). Summary describes the
// rule (app/domain/CIDR/action) — rules carry no secrets, but the
// summary is still redacted at record time as defence in depth.
type RuleChange struct {
	At      time.Time `json:"at"`
	RuleID  string    `json:"rule_id,omitempty"`
	Action  string    `json:"action"` // "add" | "update" | "remove" | "apply"
	Summary string    `json:"summary,omitempty"`
	Actor   string    `json:"actor,omitempty"` // device/peer name
}

// TaskEvent brackets one task lifecycle. Kind is "terminal-session"
// today and "agent-task" for M9. Name is the redacted command or
// label; Status is "started" | "finished" | "failed" | "cancelled".
// ExitCode is -1 when unknown/not applicable.
type TaskEvent struct {
	At         time.Time `json:"at"`
	ID         string    `json:"id"`
	Kind       string    `json:"kind"`
	Name       string    `json:"name,omitempty"`
	Owner      string    `json:"owner,omitempty"`
	Status     string    `json:"status"`
	DurationMs int64     `json:"duration_ms,omitempty"`
	ExitCode   int       `json:"exit_code,omitempty"`
}

// ServiceHealthEvent is one reachability + latency observation for a
// published service (R119). Health is "ok" | "unknown" (nothing
// listening on the port right now — the service is still published).
type ServiceHealthEvent struct {
	At        time.Time `json:"at"`
	Service   string    `json:"service"`
	Device    string    `json:"device,omitempty"`
	Health    string    `json:"health"`
	LatencyMs int64     `json:"latency_ms,omitempty"`
	Port      int       `json:"port,omitempty"`
	Proto     string    `json:"proto,omitempty"`
}

// DNSEvent is one name resolution the daemon performed (R106).
// Source is "internal" (.internal against the roster) — public DNS
// inside mihomo is not recorded. Result is the resolved addresses or
// the service name; the query carries no payload.
type DNSEvent struct {
	At        time.Time `json:"at"`
	Name      string    `json:"name"`
	Source    string    `json:"source"`
	Result    string    `json:"result,omitempty"`
	Status    string    `json:"status"`          // "ok" | "failed"
	Error     string    `json:"error,omitempty"` // redacted at record time
	LatencyMs int64     `json:"latency_ms,omitempty"`
}
