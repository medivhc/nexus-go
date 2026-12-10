// Package doctor implements the local health checks behind `nexus doctor`
// (DESIGN M11, SCOPE R94 one-click check, R149 local self-check, R134
// connectivity diagnostics).
//
// A check returns a Check: a name, a status (pass | warn | fail, the same
// vocabulary as proto/nexus/v1/doctor.proto CheckEvent), a human-readable
// detail, and a hint — the next step in plain language. A failing check
// must never surface as a bare error code (SCOPE §1 principle 5).
//
// The Runner is deliberately local and synchronous: it reads the state
// directory, the identity store and the roster, probes the local daemon
// listener, and dials roster peers through an injected transport.Transport.
// It does NOT import the generated Connect code: the DoctorService Connect
// server (RunChecks streaming / GetReport) is M3's work in I3; the local
// checks here are what that service will call.
//
// Trust model (SCOPE §2): there are no roles, no approvals and no
// per-item authorisation inside the network. Doctor only reports health;
// it never gates an action.
//
// daemon.json — the daemon status file (M6 writes it, doctor reads it):
//
//	{
//	  "pid": 1234,                 // daemon process id (informational in I1)
//	  "version": "0.1.0",          // daemon binary version
//	  "started_at_unix": 1730000000,
//	  "listen_addr": ":4433",      // QUIC UDP listen address (default :4433)
//	  "control_addr": "127.0.0.1:4434" // optional: M3 Connect control plane (TCP, loopback)
//	  "tun_name": "nexus0",        // TUN interface name, when TUN is enabled (R43, I5-B3)
//	  "tun_addr": "100.64.1.2",    // this node's TUN address (100.64.0.0/10)
//	  "tun_ok": true,              // false when TUN failed to come up; absent on old daemons
//	  "tun_error": ""              // why TUN is down, when tun_ok is false
//	}
//
// The listener check reads this file: missing file means "daemon not
// running" (warn); a present file is verified by probing the address it
// names — a TCP dial when control_addr is set, otherwise a UDP occupancy
// probe (trying to bind the port: EADDRINUSE means something is
// listening). The probe cannot prove the listener is *our* daemon, only
// that the port is occupied; combined with a fresh daemon.json that is
// the I1 signal.
package doctor

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/platform"
	"github.com/medivhc/nexus-go/internal/relay"
	"github.com/medivhc/nexus-go/internal/transport"
)

// Status is a check outcome. It mirrors doctor.proto CheckEvent.status.
type Status string

const (
	// StatusPass means the check is healthy.
	StatusPass Status = "pass"
	// StatusWarn means something deserves attention but is not broken.
	StatusWarn Status = "warn"
	// StatusFail means something is broken and needs action.
	StatusFail Status = "fail"
)

// Check is the result of one health check.
type Check struct {
	Name   string `json:"name"`
	Status Status `json:"status"`
	Detail string `json:"detail"`
	// Hint is the plain-language next step. Always set when Status is
	// not pass; empty for passing checks.
	Hint string `json:"hint,omitempty"`
}

// Report is a completed run of all checks.
type Report struct {
	Checks    []Check   `json:"checks"`
	CheckedAt time.Time `json:"checked_at"`
	Summary   string    `json:"summary"`
	Passed    int       `json:"passed"`
	Warned    int       `json:"warned"`
	Failed    int       `json:"failed"`
}

// HasFailure reports whether any check failed (warns do not count).
func (r Report) HasFailure() bool { return r.Failed > 0 }

// summarize builds the human summary line and the counts for a report.
func summarize(checks []Check) (summary string, passed, warned, failed int) {
	for _, c := range checks {
		switch c.Status {
		case StatusPass:
			passed++
		case StatusWarn:
			warned++
		case StatusFail:
			failed++
		}
	}
	summary = fmt.Sprintf("%d passed, %d warning, %d failed", passed, warned, failed)
	return summary, passed, warned, failed
}

// IdentityReader is the read side of identity.Store that doctor needs.
// identity.Store itself satisfies this interface; doctor only depends on
// the read methods so the checks stay independent of join/revoke logic.
type IdentityReader interface {
	Self() (core.PeerID, ed25519.PrivateKey)
	Root() (identity.RootKey, error)
	// RootPublic returns the root public key, which every member
	// device holds. Root() fails with ErrNotManagingDevice on a
	// non-managing device; RootPublic is the fallback for that case.
	RootPublic() (ed25519.PublicKey, error)
	Roster() ([]core.Device, error)
	// RecoveryCheck reports the transcription-verification state
	// (R144) for the current root generation: whether the operator
	// has copied the recovery code and proved the copy by re-entry.
	RecoveryCheck() (identity.RecoveryCheck, error)
}

// Options configures a Runner. Zero values are replaced with defaults by
// NewRunner.
type Options struct {
	// HomeDir is the nexus state directory (~/.nexus, or $NEXUS_HOME).
	// Empty means resolve it from the environment.
	HomeDir string
	// Store reads local identity / root key / roster. Required.
	Store IdentityReader
	// Transport dials roster peers for the peer-dial check. Nil means
	// peer-dial is skipped with a warning: no concrete QUIC transport
	// is wired in yet (M1 integration pending). Tests inject a fake.
	Transport transport.Transport
	// SkipRemote omits the peer-dial checks entirely (the DoctorService
	// RunChecks include_remote=false case). Default false preserves the
	// CLI behaviour: peer dials run whenever a transport is wired in.
	SkipRemote bool
	// ListenAddr is the daemon listen address probed by the listener
	// check when daemon.json names none. Default ":4433".
	ListenAddr string
	// DialTimeout bounds each peer dial. Default 3s.
	DialTimeout time.Duration
	// ListInterfaces lists network interfaces for the TUN check
	// (R149). Nil means the live system interfaces (net.Interfaces);
	// tests inject a fake. The check only reads names + addresses.
	ListInterfaces func() ([]InterfaceInfo, error)
	// Now is the clock, injected for tests. Default time.Now.
	Now func() time.Time
}

// InterfaceInfo is one network interface as the TUN check sees it:
// a name and its addresses.
type InterfaceInfo struct {
	Name  string
	Addrs []netip.Addr
}

// Runner runs the I1 doctor checks.
type Runner struct {
	homeDir        string
	store          IdentityReader
	transport      transport.Transport
	skipRemote     bool
	listenAddr     string
	dialTimeout    time.Duration
	listInterfaces func() ([]InterfaceInfo, error)
	now            func() time.Time
}

// DefaultListenAddr is the daemon QUIC listen address (DESIGN §3 / task).
const DefaultListenAddr = ":4433"

// DefaultDialTimeout bounds each peer-dial probe.
const DefaultDialTimeout = 3 * time.Second

// ResolveHomeDir returns the nexus state directory: $NEXUS_HOME when set,
// otherwise ~/.nexus.
func ResolveHomeDir() (string, error) {
	if dir := os.Getenv("NEXUS_HOME"); dir != "" {
		return dir, nil
	}
	return platform.DaemonHomeDir()
}

// NewRunner builds a Runner, applying defaults. Store is required.
func NewRunner(opts Options) (*Runner, error) {
	if opts.Store == nil {
		return nil, errors.New("doctor: Store is required")
	}
	homeDir := opts.HomeDir
	if homeDir == "" {
		var err error
		homeDir, err = ResolveHomeDir()
		if err != nil {
			return nil, err
		}
	}
	listenAddr := opts.ListenAddr
	if listenAddr == "" {
		listenAddr = DefaultListenAddr
	}
	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = DefaultDialTimeout
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	listInterfaces := opts.ListInterfaces
	if listInterfaces == nil {
		listInterfaces = listSystemInterfaces
	}
	return &Runner{
		homeDir:        homeDir,
		store:          opts.Store,
		transport:      opts.Transport,
		skipRemote:     opts.SkipRemote,
		listenAddr:     listenAddr,
		dialTimeout:    dialTimeout,
		listInterfaces: listInterfaces,
		now:            now,
	}, nil
}

// listSystemInterfaces reads the live network interfaces (names +
// addresses) for the TUN check.
func listSystemInterfaces() ([]InterfaceInfo, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]InterfaceInfo, 0, len(ifs))
	for _, iface := range ifs {
		addrs, _ := iface.Addrs()
		var ips []netip.Addr
		for _, a := range addrs {
			ip, _, err := net.ParseCIDR(a.String())
			if err != nil {
				continue
			}
			if addr, ok := netip.AddrFromSlice(ip); ok {
				// net.ParseCIDR hands back a 16-byte IPv4-mapped
				// IPv6 slice; Unmap it to a plain IPv4 addr, or
				// it never equals the daemon.json address.
				ips = append(ips, addr.Unmap())
			}
		}
		out = append(out, InterfaceInfo{Name: iface.Name, Addrs: ips})
	}
	return out, nil
}

// HomeDir returns the state directory this Runner reads.
func (r *Runner) HomeDir() string { return r.homeDir }

// WithSkipRemote returns a Runner with the same configuration that
// omits the peer-dial checks (the DoctorService RunChecks
// include_remote=false case). The original Runner is unchanged. The
// copy shares the store and transport; Runner holds no mutable state
// of its own, so the two are safe to use independently.
func (r *Runner) WithSkipRemote() *Runner {
	if r.skipRemote {
		return r
	}
	cp := *r
	cp.skipRemote = true
	return &cp
}

// Run executes every check in order, calling emit as each one completes
// (so the CLI can stream output), and returns the full report.
func (r *Runner) Run(ctx context.Context, emit func(Check)) Report {
	checks := make([]Check, 0, 8)
	run := func(c Check) {
		checks = append(checks, c)
		if emit != nil {
			emit(c)
		}
	}

	run(r.checkStateDir())
	run(r.checkIdentity())
	roster, rosterCheck := r.checkRoster()
	run(rosterCheck)
	run(r.checkRootKey())
	run(r.checkRecovery())
	run(r.checkListener())
	run(r.checkStartup())
	run(r.checkTUN())
	run(r.checkController())
	run(r.checkRelayCounters())
	if !r.skipRemote {
		for _, c := range r.checkPeerDial(ctx, roster) {
			run(c)
		}
	}
	run(r.checkClock(roster))

	summary, passed, warned, failed := summarize(checks)
	return Report{
		Checks:    checks,
		CheckedAt: r.now(),
		Summary:   summary,
		Passed:    passed,
		Warned:    warned,
		Failed:    failed,
	}
}

// checkStateDir verifies the state directory exists and is writable.
func (r *Runner) checkStateDir() Check {
	const name = "state-dir"
	info, err := os.Stat(r.homeDir)
	if err != nil {
		if os.IsNotExist(err) {
			return Check{Name: name, Status: StatusFail,
				Detail: fmt.Sprintf("state directory %s does not exist", r.homeDir),
				Hint:   "run `nexus join <code>` to initialise this device and create its state directory"}
		}
		return Check{Name: name, Status: StatusFail,
			Detail: fmt.Sprintf("cannot stat state directory %s: %v", r.homeDir, err),
			Hint:   "check that the path is readable and that the disk is not full or read-only"}
	}
	if !info.IsDir() {
		return Check{Name: name, Status: StatusFail,
			Detail: fmt.Sprintf("state path %s exists but is not a directory", r.homeDir),
			Hint:   fmt.Sprintf("move the file out of the way and run `nexus join <code>` to recreate %s", r.homeDir)}
	}
	// Prove writability with a temp file we remove again.
	probe, err := os.CreateTemp(r.homeDir, ".doctor-write-test-*")
	if err != nil {
		return Check{Name: name, Status: StatusFail,
			Detail: fmt.Sprintf("state directory %s is not writable: %v", r.homeDir, err),
			Hint:   "fix the permissions on the state directory (it must be writable by the user running nexus)"}
	}
	probe.Close()
	os.Remove(probe.Name())
	return Check{Name: name, Status: StatusPass,
		Detail: fmt.Sprintf("state directory %s exists and is writable", r.homeDir)}
}

// checkIdentity verifies the local identity key exists and parses.
func (r *Runner) checkIdentity() Check {
	const name = "identity"
	id, priv := r.store.Self()
	if len(priv) == 0 {
		return Check{Name: name, Status: StatusFail,
			Detail: "no local identity key found",
			Hint:   "run `nexus join <code>` to create this device's identity"}
	}
	if len(priv) != ed25519.PrivateKeySize {
		return Check{Name: name, Status: StatusFail,
			Detail: fmt.Sprintf("identity key has unexpected length %d (want %d)", len(priv), ed25519.PrivateKeySize),
			Hint:   "the identity key file is corrupt; re-join with `nexus join <code>` to create a fresh identity"}
	}
	pub := priv.Public().(ed25519.PublicKey)
	if !ed25519.PublicKey(id[:]).Equal(pub) {
		return Check{Name: name, Status: StatusFail,
			Detail: "identity key does not match the stored peer ID",
			Hint:   "the identity files are inconsistent; re-join with `nexus join <code>` to create a fresh identity"}
	}
	return Check{Name: name, Status: StatusPass,
		Detail: fmt.Sprintf("identity key present (peer %x…)", id[:4])}
}

// checkRoster verifies the roster is readable and non-empty.
func (r *Runner) checkRoster() ([]core.Device, Check) {
	const name = "roster"
	roster, err := r.store.Roster()
	if err != nil {
		return nil, Check{Name: name, Status: StatusFail,
			Detail: fmt.Sprintf("roster unreadable: %v", err),
			Hint:   "the roster file is corrupt or unreadable; re-join with `nexus join <code>` to fetch a fresh roster"}
	}
	if len(roster) == 0 {
		return roster, Check{Name: name, Status: StatusWarn,
			Detail: "roster is empty — this device has not joined a network yet",
			Hint:   "run `nexus join <code>` to join a network"}
	}
	return roster, Check{Name: name, Status: StatusPass,
		Detail: fmt.Sprintf("roster readable (%d device(s))", len(roster))}
}

// checkRootKey verifies the root public key exists and reports whether
// this device holds the root private key (i.e. is a managing device).
// A non-managing member holds only the public half: Root() fails with
// ErrNotManagingDevice there, so the check falls back to RootPublic()
// instead of reporting the key missing. (Live-test catch, 2026-12-09:
// the first version failed every joined device with "root public key
// missing" even though the join had saved the public key correctly.)
func (r *Runner) checkRootKey() Check {
	const name = "root-key"
	root, err := r.store.Root()
	if err == nil {
		if len(root.Public) == 0 {
			return Check{Name: name, Status: StatusFail,
				Detail: "root public key is empty",
				Hint:   "run `nexus join <code>` to fetch the network root key"}
		}
		if len(root.Private) > 0 {
			return Check{Name: name, Status: StatusPass,
				Detail: "root key present; this device holds the root private key (managing device)"}
		}
		return Check{Name: name, Status: StatusPass,
			Detail: "root public key present; this device does not hold the root private key (not a managing device)"}
	}
	if errors.Is(err, identity.ErrNotManagingDevice) {
		pub, perr := r.store.RootPublic()
		if perr != nil || len(pub) == 0 {
			return Check{Name: name, Status: StatusFail,
				Detail: fmt.Sprintf("root public key missing: %v", perr),
				Hint:   "run `nexus join <code>` to fetch the network root key"}
		}
		return Check{Name: name, Status: StatusPass,
			Detail: "root public key present; this device does not hold the root private key (not a managing device)"}
	}
	return Check{Name: name, Status: StatusFail,
		Detail: fmt.Sprintf("root public key missing: %v", err),
		Hint:   "run `nexus join <code>` to fetch the network root key"}
}

// daemonStatus is the ~/.nexus/daemon.json file M6's daemon writes while
// it runs. See the package doc for the format.
type daemonStatus struct {
	PID           int    `json:"pid"`
	Version       string `json:"version"`
	StartedAtUnix int64  `json:"started_at_unix"`
	ListenAddr    string `json:"listen_addr"`
	ControlAddr   string `json:"control_addr"`
	// Entry status (遗留 22, I5-D6): the daemon records whether the
	// unified entry (SOCKS5+HTTP) came up. EntryOK is a plain bool
	// — a missing field reads false, which is the honest answer
	// for a daemon predating entry reporting (it cannot claim an
	// entry it never reported). The external-controller (I5-D6,
	// M7 note) is separate: ControllerOK is a pointer so "absent"
	// (a daemon predating controller reporting) reads differently
	// from false, like TunOK below.
	EntryOK         bool   `json:"entry_ok"`
	EntryError      string `json:"entry_error,omitempty"`
	ControllerOK    *bool  `json:"controller_ok,omitempty"`
	ControllerError string `json:"controller_error,omitempty"`
	ControllerAddr  string `json:"controller_addr,omitempty"`
	// TUN status (R43/R149, I5-B3): the daemon reports its TUN
	// interface here. TunOK is a pointer so "absent" (a daemon
	// predating TUN status) reads differently from false.
	TunName  string `json:"tun_name,omitempty"`
	TunAddr  string `json:"tun_addr,omitempty"`
	TunOK    *bool  `json:"tun_ok,omitempty"`
	TunError string `json:"tun_error,omitempty"`
	// Startup summary (R154, I5-C3): the redacted start command and
	// the first 16 hex chars of the live binary's SHA-256 at start.
	// A reader that hashes the binary on disk and finds a different
	// value knows the binary was replaced under this running daemon.
	ArgsSummary  string `json:"args_summary,omitempty"`
	BinarySHA256 string `json:"binary_sha256,omitempty"`
}

// checkRecovery verifies the recovery code was copied and its copy
// proved by re-entry (R144, I5-C3). Only the managing device can
// answer: members pass with "the code lives on the managing device",
// and a device with no network yet passes with "no code exists yet".
// An unverified manager warns — the network still works, but the
// root is one disk failure away from unrecoverable.
func (r *Runner) checkRecovery() Check {
	const name = "recovery"
	root, err := r.store.Root()
	if err != nil {
		if errors.Is(err, identity.ErrNoRoot) {
			return Check{Name: name, Status: StatusPass,
				Detail: "no network yet — no recovery code exists"}
		}
		if errors.Is(err, identity.ErrNotManagingDevice) {
			return Check{Name: name, Status: StatusPass,
				Detail: "not the managing device — the recovery code lives on the managing device"}
		}
		return Check{Name: name, Status: StatusWarn,
			Detail: fmt.Sprintf("cannot read recovery state: %v", err),
			Hint:   "check the state directory permissions"}
	}
	if len(root.Private) == 0 {
		return Check{Name: name, Status: StatusPass,
			Detail: "not the managing device — the recovery code lives on the managing device"}
	}
	check, err := r.store.RecoveryCheck()
	if err != nil {
		return Check{Name: name, Status: StatusWarn,
			Detail: fmt.Sprintf("cannot read recovery state: %v", err),
			Hint:   "check the state directory permissions"}
	}
	if check.Verified {
		return Check{Name: name, Status: StatusPass,
			Detail: fmt.Sprintf("recovery code for generation %d verified by re-entry %s",
				check.Generation, check.VerifiedAt.Format(time.RFC3339))}
	}
	return Check{Name: name, Status: StatusWarn,
		Detail: fmt.Sprintf("recovery code for generation %d has not been transcription-verified — a mistyped copy would only be discovered when the root is needed", check.Generation),
		Hint:   "copy the code (`nexus recover show`) and prove the copy with `nexus recover --verify`"}
}

// checkStartup reports the daemon's start arguments (redacted, R154)
// and whether a restart is pending: an upgrade staged and awaiting
// restart (upgrade.json state), or the binary on disk no longer
// matching the hash the running daemon recorded at start. Either
// leg alone is enough — a staged upgrade with the old binary still
// on disk is pending, and a replaced binary with no upgrade record
// is pending too.
func (r *Runner) checkStartup() Check {
	const name = "startup"
	raw, err := os.ReadFile(filepath.Join(r.homeDir, "daemon.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return Check{Name: name, Status: StatusWarn,
				Detail: "daemon not running — no startup args to report",
				Hint:   "start the daemon; its start command and binary hash are then recorded in daemon.json"}
		}
		return Check{Name: name, Status: StatusWarn,
			Detail: fmt.Sprintf("daemon status file unreadable: %v", err),
			Hint:   "check the permissions on daemon.json, or restart the daemon to rewrite it"}
	}
	var st daemonStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return Check{Name: name, Status: StatusWarn,
			Detail: fmt.Sprintf("daemon.json is malformed: %v", err),
			Hint:   "delete the stale daemon.json and restart the daemon to rewrite it"}
	}
	if up, uerr := os.ReadFile(filepath.Join(r.homeDir, "upgrade.json")); uerr == nil {
		var us struct {
			State         string `json:"state"`
			TargetVersion string `json:"target_version"`
		}
		if json.Unmarshal(up, &us) == nil && us.State == "awaiting-restart" {
			return Check{Name: name, Status: StatusWarn,
				Detail: fmt.Sprintf("restart pending: upgrade to %s is staged — restart the daemon to take it (started %s with: %s)",
					us.TargetVersion, time.Unix(st.StartedAtUnix, 0).Format(time.RFC3339), st.ArgsSummary),
				Hint: "restart the daemon (`nexus upgrade apply` or the service manager)"}
		}
	}
	if st.BinarySHA256 != "" {
		if current := executableSHA256Prefix(); current != "" && current != st.BinarySHA256 {
			return Check{Name: name, Status: StatusWarn,
				Detail: fmt.Sprintf("restart pending: the binary on disk changed since this daemon started (was %s, now %s) — the running daemon is still the old binary",
					st.BinarySHA256, current),
				Hint: "restart the daemon to run the new binary"}
		}
	}
	detail := fmt.Sprintf("daemon %s started %s", st.Version, time.Unix(st.StartedAtUnix, 0).Format(time.RFC3339))
	if st.ArgsSummary != "" {
		detail += fmt.Sprintf(" with: %s", st.ArgsSummary)
	}
	return Check{Name: name, Status: StatusPass, Detail: detail}
}

// executableSHA256Prefix returns the first 16 hex characters of the
// running binary's SHA-256 (R154), or "" when it cannot be read.
// Mirrors the daemon's own recording in cmd/nexus/daemon.go.
func executableSHA256Prefix() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	f, err := os.Open(exe)
	if err != nil {
		return ""
	}
	defer f.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return ""
	}
	return hex.EncodeToString(sum.Sum(nil))[:16]
}

// checkListener verifies the daemon is listening, using the address named
// in daemon.json (or the default listen address).
func (r *Runner) checkListener() Check {
	const name = "listener"
	raw, err := os.ReadFile(filepath.Join(r.homeDir, "daemon.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return Check{Name: name, Status: StatusWarn,
				Detail: "daemon status file daemon.json not found — daemon does not appear to be running",
				Hint:   "start the daemon so it writes daemon.json and listens for connections"}
		}
		return Check{Name: name, Status: StatusWarn,
			Detail: fmt.Sprintf("daemon status file unreadable: %v", err),
			Hint:   "check the permissions on daemon.json, or restart the daemon to rewrite it"}
	}
	var st daemonStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return Check{Name: name, Status: StatusWarn,
			Detail: fmt.Sprintf("daemon.json is malformed: %v", err),
			Hint:   "delete the stale daemon.json and restart the daemon to rewrite it"}
	}
	listenAddr := st.ListenAddr
	if listenAddr == "" {
		listenAddr = r.listenAddr
	}
	if st.ControlAddr != "" {
		return r.probeControlPlane(listenAddr, st.ControlAddr)
	}
	return r.probeUDPPort(listenAddr)
}

// probeControlPlane TCP-dials the daemon's M3 control plane (loopback).
func (r *Runner) probeControlPlane(listenAddr, controlAddr string) Check {
	const name = "listener"
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.Dial("tcp", controlAddr)
	if err != nil {
		return Check{Name: name, Status: StatusFail,
			Detail: fmt.Sprintf("daemon.json exists but the control plane %s does not answer: %v", controlAddr, err),
			Hint:   "the daemon may have crashed while leaving daemon.json behind; restart the daemon"}
	}
	conn.Close()
	return Check{Name: name, Status: StatusPass,
		Detail: fmt.Sprintf("daemon listening (QUIC %s, control plane %s)", listenAddr, controlAddr)}
}

// probeUDPPort checks whether the daemon's QUIC UDP port is occupied by
// attempting to bind it: EADDRINUSE means something is listening.
func (r *Runner) probeUDPPort(listenAddr string) Check {
	const name = "listener"
	addr, err := net.ResolveUDPAddr("udp", loopbackAddr(listenAddr))
	if err != nil {
		return Check{Name: name, Status: StatusWarn,
			Detail: fmt.Sprintf("cannot resolve listen address %s: %v", listenAddr, err),
			Hint:   "check the listen_addr in daemon.json (or the daemon's listen configuration)"}
	}
	pc, err := net.ListenUDP("udp", addr)
	if err != nil {
		if errors.Is(err, syscall.EADDRINUSE) {
			return Check{Name: name, Status: StatusPass,
				Detail: fmt.Sprintf("daemon listening on %s (UDP port occupied)", listenAddr)}
		}
		return Check{Name: name, Status: StatusWarn,
			Detail: fmt.Sprintf("cannot probe listen address %s: %v", listenAddr, err),
			Hint:   "check the listen_addr in daemon.json (or the daemon's listen configuration)"}
	}
	pc.Close()
	return Check{Name: name, Status: StatusFail,
		Detail: fmt.Sprintf("daemon.json exists but nothing is listening on %s", listenAddr),
		Hint:   "the daemon may have exited while leaving daemon.json behind; restart the daemon"}
}

// loopbackAddr maps a listen address to the address the UDP probe
// should bind: wildcard listens (":4433", "0.0.0.0:4433",
// "[::]:4433") are probed on loopback, because binding the wildcard
// would claim the port on every interface. A concrete host — a LAN
// IP, a mesh address, a hostname — is probed as written: rewriting
// it to 127.0.0.1 would probe a different listener and could pass
// while the daemon listens elsewhere, or fail while it is healthy
// (N10). An unparseable address is returned unchanged so the caller
// reports the resolve failure instead of probing a wrong address.
func loopbackAddr(listenAddr string) string {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return listenAddr
	}
	switch host {
	case "", "0.0.0.0", "::":
		return net.JoinHostPort("127.0.0.1", port)
	default:
		return listenAddr
	}
}

// checkTUN verifies the TUN interface (R149: the TUN-network half
// of the local self-check; the listener half is checkListener).
// It trusts daemon.json for what the daemon claims (interface name,
// address, up/down) and verifies the claim against the live
// interfaces — a daemon that says TUN is up while the interface
// is gone fails, instead of passing on a stale file.
//
//   - No daemon.json: warn (the daemon is not running; the
//     listener check already says so).
//   - No TUN status in daemon.json: warn (a daemon predating TUN
//     status reporting).
//   - tun_ok=false: warn with the recorded reason. TUN being down
//     does not fail the run: the daemon still serves QUIC, and a
//     light node (or an unsupported platform, or a sandbox
//     without CAP_NET_ADMIN) legitimately has no TUN.
//   - tun_ok=true: the interface must exist with the recorded
//     address, or the check fails.
func (r *Runner) checkTUN() Check {
	const name = "tun"
	raw, err := os.ReadFile(filepath.Join(r.homeDir, "daemon.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return Check{Name: name, Status: StatusWarn,
				Detail: "daemon status file daemon.json not found — cannot verify the TUN interface (daemon does not appear to be running)",
				Hint:   "start the daemon so it writes daemon.json and brings up its TUN interface"}
		}
		return Check{Name: name, Status: StatusWarn,
			Detail: fmt.Sprintf("daemon status file unreadable: %v", err),
			Hint:   "check the permissions on daemon.json, or restart the daemon to rewrite it"}
	}
	var st daemonStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return Check{Name: name, Status: StatusWarn,
			Detail: fmt.Sprintf("daemon.json is malformed: %v", err),
			Hint:   "delete the stale daemon.json and restart the daemon to rewrite it"}
	}
	if st.TunOK == nil {
		return Check{Name: name, Status: StatusWarn,
			Detail: "daemon.json has no TUN status (this daemon predates TUN status reporting)",
			Hint:   "restart the daemon so it reports its TUN interface in daemon.json"}
	}
	if !*st.TunOK {
		reason := st.TunError
		if reason == "" {
			reason = "TUN did not come up (no reason recorded)"
		}
		return Check{Name: name, Status: StatusWarn,
			Detail: fmt.Sprintf("TUN interface is down: %s", reason),
			Hint:   "the daemon still serves QUIC without TUN; to become a full node, run it where TUN is supported (Linux, as root or with CAP_NET_ADMIN) and without --tun off"}
	}
	addr, err := netip.ParseAddr(st.TunAddr)
	if err != nil || !addr.Is4() {
		return Check{Name: name, Status: StatusFail,
			Detail: fmt.Sprintf("daemon reports TUN up but names an unusable address %q", st.TunAddr),
			Hint:   "restart the daemon so it re-derives its TUN address from its PeerID"}
	}
	ifaces, err := r.listInterfaces()
	if err != nil {
		return Check{Name: name, Status: StatusWarn,
			Detail: fmt.Sprintf("cannot list network interfaces to verify TUN: %v", err),
			Hint:   "re-run `nexus doctor` when the system can list interfaces"}
	}
	for _, iface := range ifaces {
		if iface.Name != st.TunName {
			continue
		}
		for _, a := range iface.Addrs {
			// Compare unmapped: a lister may hand back a
			// 4-in-6 form of the same IPv4 address.
			if a.Unmap() == addr.Unmap() {
				return Check{Name: name, Status: StatusPass,
					Detail: fmt.Sprintf("TUN interface %s up with address %s (100.64.0.0/10)", st.TunName, addr)}
			}
		}
		return Check{Name: name, Status: StatusFail,
			Detail: fmt.Sprintf("TUN interface %s exists but does not hold address %s", st.TunName, addr),
			Hint:   "the TUN device lost its address; restart the daemon to recreate it"}
	}
	return Check{Name: name, Status: StatusFail,
		Detail: fmt.Sprintf("daemon reports TUN up on %s (%s) but no such interface exists", st.TunName, addr),
		Hint:   "the TUN device is gone while the daemon still runs; restart the daemon to recreate it"}
}

// checkController verifies the mihomo external-controller (the
// diagnosis API on 127.0.0.1:9090 by default, I5-D6, M7 note). It
// mirrors checkTUN: the start-time status in daemon.json
// (controller_ok, written by the daemon at Start) plus a live
// probe, so a controller that died after start is caught too.
// Severity is warn throughout, never fail: the controller is the
// diagnosis API only — the daemon keeps serving QUIC and the
// unified entry with it down, exactly as entry_ok stays true when
// 9090 fails (M7定性). A controller that was never configured
// passes: there is nothing to check.
func (r *Runner) checkController() Check {
	const name = "controller"
	raw, err := os.ReadFile(filepath.Join(r.homeDir, "daemon.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return Check{Name: name, Status: StatusWarn,
				Detail: "daemon status file daemon.json not found — cannot verify the external-controller (daemon does not appear to be running)",
				Hint:   "start the daemon so it writes daemon.json and brings up its external-controller"}
		}
		return Check{Name: name, Status: StatusWarn,
			Detail: fmt.Sprintf("daemon status file unreadable: %v", err),
			Hint:   "check the permissions on daemon.json, or restart the daemon to rewrite it"}
	}
	var st daemonStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return Check{Name: name, Status: StatusWarn,
			Detail: fmt.Sprintf("daemon.json is malformed: %v", err),
			Hint:   "delete the stale daemon.json and restart the daemon to rewrite it"}
	}
	if st.ControllerAddr == "" {
		return Check{Name: name, Status: StatusPass,
			Detail: "external-controller not configured — no diagnosis API to check"}
	}
	if st.ControllerOK == nil {
		return Check{Name: name, Status: StatusWarn,
			Detail: "daemon.json has no external-controller status (this daemon predates controller status reporting)",
			Hint:   "restart the daemon so it reports its external-controller in daemon.json"}
	}
	if !*st.ControllerOK {
		reason := st.ControllerError
		if reason == "" {
			reason = "external-controller did not come up (no reason recorded)"
		}
		return Check{Name: name, Status: StatusWarn,
			Detail: fmt.Sprintf("external-controller %s is down: %s", st.ControllerAddr, reason),
			Hint:   "the daemon still serves QUIC and the unified entry without it; restart the daemon, and if the port stays held, find the process holding it (the diagnosis API is unavailable until it is free)"}
	}
	// Reported up at start: prove it still answers now. A bare TCP
	// dial would pass for any squatter, so the probe is the same
	// /version check the daemon runs at Start: HTTP 200 with a
	// mihomo version in the body.
	if ok, why := controllerVersionOnce(st.ControllerAddr); !ok {
		return Check{Name: name, Status: StatusWarn,
			Detail: fmt.Sprintf("daemon reported the external-controller up at start, but it does not answer now (%s): %s", st.ControllerAddr, why),
			Hint:   "the diagnosis API died after start; restart the daemon to bring it back"}
	}
	return Check{Name: name, Status: StatusPass,
		Detail: fmt.Sprintf("external-controller %s answering /version", st.ControllerAddr)}
}

// controllerVersionOnce GETs the external-controller's /version
// endpoint once and reports whether it answers as mihomo's
// controller (HTTP 200 with a "version" field). It mirrors the
// daemon's start-time probe in internal/routing (mihomo.go);
// doctor keeps its own copy so it does not import routing — the
// same reason checkTUN verifies the interface itself instead of
// asking another package.
func controllerVersionOnce(addr string) (bool, string) {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + addr + "/version")
	if err != nil {
		return false, fmt.Sprintf("GET /version: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Sprintf("GET /version: HTTP %d", resp.StatusCode)
	}
	var body struct {
		Version string `json:"version"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return false, fmt.Sprintf("GET /version: bad JSON: %v", err)
	}
	if body.Version == "" {
		return false, "GET /version: no version in response (not mihomo's controller?)"
	}
	return true, ""
}

// checkRelayCounters reports the relay accept/dial counters
// (I5-E2, m3): the minimal production consumer for AcceptCounts /
// DialFailureCounts, which previously had no reader outside tests
// (the recorders — relay.RecordAccept / RecordDialFailure — were
// production, the snapshots were not). The counters are cumulative
// since the daemon started, so the check always passes: a past
// transient failure must not warn forever. The numbers are the
// point — a storm's drain rate and failure reasons in `nexus
// doctor` output instead of only in log greps.
func (r *Runner) checkRelayCounters() Check {
	const name = "relay-counters"
	accepts := relay.AcceptCounts()
	dialFails := relay.DialFailureCounts()
	if len(accepts) == 0 && len(dialFails) == 0 {
		return Check{Name: name, Status: StatusPass,
			Detail: "no relay accept or dial activity recorded yet (counters start at zero per process)"}
	}
	return Check{Name: name, Status: StatusPass,
		Detail: fmt.Sprintf("accepts: %s; dial failures: %s", formatCounts(accepts), formatCounts(dialFails))}
}

// formatCounts renders a per-reason counter map as "k=v, k=v" with
// sorted keys, or "none" when empty.
func formatCounts(m map[string]uint64) string {
	if len(m) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(m))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}

// checkPeerDial dials every online roster peer (except ourselves) through
// the injected transport and reports one check per peer.
func (r *Runner) checkPeerDial(ctx context.Context, roster []core.Device) []Check {
	if r.transport == nil {
		return []Check{{Name: "peer-dial", Status: StatusWarn,
			Detail: "peer dial skipped: no transport wired in (QUIC transport integration pending)",
			Hint:   "peer dialling needs the M1 transport; re-run after the transport is wired into the CLI"}}
	}
	selfID, _ := r.store.Self()
	if roster == nil {
		// Roster read failed; the roster check already reported it.
		return []Check{{Name: "peer-dial", Status: StatusWarn,
			Detail: "cannot dial peers: roster unreadable",
			Hint:   "fix the roster first (see the roster check above), then re-run `nexus doctor`"}}
	}
	others := make([]core.Device, 0, len(roster))
	for _, d := range roster {
		if d.PeerID == selfID {
			continue
		}
		others = append(others, d)
	}
	if len(others) == 0 {
		return []Check{{Name: "peer-dial", Status: StatusPass,
			Detail: "no peers in roster to dial"}}
	}
	online := make([]core.Device, 0, len(others))
	for _, d := range others {
		if d.Online {
			online = append(online, d)
		}
	}
	if len(online) == 0 {
		return []Check{{Name: "peer-dial", Status: StatusWarn,
			Detail: "no online peers in roster to dial",
			Hint:   "when a peer comes online, re-run `nexus doctor` to verify you can reach it"}}
	}
	checks := make([]Check, 0, len(online))
	for _, d := range online {
		name := "peer-dial/" + string(d.Name)
		if d.Name == "" {
			name = fmt.Sprintf("peer-dial/%x", d.PeerID[:4])
		}
		if len(d.Addrs) == 0 {
			checks = append(checks, Check{Name: name, Status: StatusFail,
				Detail: fmt.Sprintf("peer %s has no candidate addresses", peerLabel(d)),
				Hint:   fmt.Sprintf("the roster entry for %s has no addresses; ask the peer to re-join so its addresses are refreshed", peerLabel(d))})
			continue
		}
		dialCtx, cancel := context.WithTimeout(ctx, r.dialTimeout)
		start := r.now()
		conn, err := r.transport.Dial(dialCtx, d.PeerID, d.Addrs)
		rtt := r.now().Sub(start)
		cancel()
		if err != nil {
			checks = append(checks, Check{Name: name, Status: StatusFail,
				Detail: fmt.Sprintf("dial to %s failed: %v", peerLabel(d), err),
				Hint:   fmt.Sprintf("check that %s is online and that your network can reach it; if you just changed networks, wait a moment and re-run `nexus doctor`", peerLabel(d))})
			continue
		}
		conn.Close()
		checks = append(checks, Check{Name: name, Status: StatusPass,
			Detail: fmt.Sprintf("dial to %s ok (rtt %s)", peerLabel(d), rtt.Round(time.Millisecond))})
	}
	return checks
}

// checkClock sanity-checks the local clock against roster LastSeen values:
// a LastSeen more than an hour in the future means somebody's clock is off.
//
// How to trigger this branch on real hardware (§8.4, verified I5-A2):
// set the checking member's clock back 90 minutes (disable NTP first so
// the skew sticks, restore the clock right after; the skew window is
// ~30s), then run `nexus doctor`: it reports "LastSeen is more than 1h
// in the future" (6 passed, 1 warning); restoring the clock self-heals
// to 7/7 within a minute. Trigger script:
// ~/workspace/nexus-go-rewrite/i5a2-clock-trigger.sh.
//
// Freshness premise: LastSeen is stamped by the manager's clock at join
// (internal/relay/join.go:239) and saved verbatim by the member
// (join.go:826, never re-stamped on sync), so the check compares the
// roster's LastSeen against the checker's local now. The skew must
// therefore be on the checker (member) relative to the manager —
// dialing the manager's clock back re-stamps LastSeen and masks the
// branch. The roster file is also only refreshed on a roster version
// change, so a stale LastSeen (hours old) stays in the past even after
// a 90-minute dial-back and the check will not fire: re-test only with
// a fresh LastSeen (a roster version change or a new join within
// ~30 minutes), or compute the dial-back from the LastSeen age + 1h.
func (r *Runner) checkClock(roster []core.Device) Check {
	const name = "clock"
	if roster == nil {
		return Check{Name: name, Status: StatusWarn,
			Detail: "cannot verify clock: roster unreadable",
			Hint:   "fix the roster first (see the roster check above), then re-run `nexus doctor`"}
	}
	now := r.now()
	var future []string
	for _, d := range roster {
		if d.LastSeen.After(now.Add(time.Hour)) {
			future = append(future, peerLabel(d))
		}
	}
	if len(future) > 0 {
		return Check{Name: name, Status: StatusWarn,
			Detail: fmt.Sprintf("LastSeen is more than 1h in the future for: %s", strings.Join(future, ", ")),
			Hint:   "check the system clock on this device (and on the listed peers) — a skewed clock breaks certificates and handshakes"}
	}
	return Check{Name: name, Status: StatusPass,
		Detail: fmt.Sprintf("clock sane (%d roster device(s) checked)", len(roster))}
}

// peerLabel renders a device for human output.
func peerLabel(d core.Device) string {
	if d.Name != "" {
		return string(d.Name)
	}
	return fmt.Sprintf("%x…", d.PeerID[:4])
}
