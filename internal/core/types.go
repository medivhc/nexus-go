// Package core holds the pure-logic types shared by every module.
//
// Layering rule (DESIGN §2): code in this package must not touch the OS,
// the network, or the system clock. Time values are plain data here; the
// clock is injected by the caller. tools/check.go enforces this in CI.
package core

import (
	"net/netip"
	"time"
)

// PeerID is an ed25519 public key. Identity == key; there is no separate
// account or username.
type PeerID [32]byte

// NodeID is the human-readable name used in <name>.internal addresses.
type NodeID string

// Health is a device/service health state. It is always shown together with
// a text label, never by colour alone.
type Health string

const (
	HealthOK       Health = "ok"
	HealthDegraded Health = "degraded"
	HealthDown     Health = "down"
	HealthUnknown  Health = "unknown"
)

// CapabilitySet is the G02 capability negotiation result:
// capability name -> version, e.g. {"multipath":"1","files":"0"}.
type CapabilitySet map[string]string

// Device is one node in the network (a machine, a phone, a relay).
type Device struct {
	PeerID  PeerID
	Name    NodeID
	Addrs   []netip.AddrPort // candidate addresses (direct / relay / LAN)
	Caps    CapabilitySet
	Version string
	// MachineID is the stable per-machine identifier (R148): two
	// roster entries with the same MachineID are nodes on the same
	// physical/virtual machine. Empty means unknown (admitted by an
	// older binary, or the platform could not provide one). It is a
	// display grouping hint, not a security claim, and is NOT
	// covered by the root roster signature (see DeviceSigningBytes):
	// the manager only writes the value the device itself signed
	// in its self-announce.
	MachineID string
	LastSeen  time.Time
	Online    bool
	// AddrStamps records, per candidate address, when it was first
	// and last seen (re-announced). It is NOT covered by the root
	// roster signature (see DeviceSigningBytes): stamps change on
	// every re-announcement, and signing them would invalidate the
	// entry each time — the same reason MachineID, LastSeen and
	// Online are unsigned. A missing stamp means "seen with the
	// entry, no per-address record" (entries written by older
	// binaries have none); readers treat that as LastSeen of the
	// entry itself. The manager maintains these (I5-E2, m4) and
	// prunes addresses un-re-announced past StaleAddrTTL.
	AddrStamps map[netip.AddrPort]AddrStamp
}

// AddrStamp is the first/last-seen pair for one roster address.
type AddrStamp struct {
	FirstSeen time.Time
	LastSeen  time.Time
}

// Service is a published service, addressed as
// <service>.<device>.internal.
type Service struct {
	Name   string // <service>.<device>.internal
	Device NodeID
	Proto  string // tcp / udp / http
	Port   int
	Health Health
	// Group is the R159 port-group label: services published with
	// the same --group belong to one multi-port group (e.g. a
	// dev-stack's http + api + db ports), listed and revoked
	// together by group. Empty means ungrouped. It is a publish
	// attribute, not a permission: SCOPE §1 deleted per-action
	// authorization, so a group grants nothing by itself.
	Group string `json:"group,omitempty"`
}

// PathVia classifies how a path reaches its peer.
type PathVia string

const (
	PathDirect  PathVia = "direct"
	PathRelay   PathVia = "relay"
	PathTransit PathVia = "transit"
)

// Path is one usable route to a peer, with the measurements the path
// selection scores on (R108).
type Path struct {
	ID      string
	Via     PathVia
	Relay   PeerID // set when Via is relay or transit
	RTT     time.Duration
	Loss    float64
	Metered bool // metered (paid) network
	Score   float64
}

// SessionState tracks a terminal session independently of any one
// connection, so sessions survive reconnects.
type SessionState string

const (
	SessionAttached SessionState = "attached"
	SessionDetached SessionState = "detached"
	SessionDead     SessionState = "dead"
)

// Session is a persistent terminal session (M4).
type Session struct {
	ID        string
	Device    NodeID
	State     SessionState
	CreatedAt time.Time
}
