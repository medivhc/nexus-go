package relay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/transport"
	"google.golang.org/protobuf/proto"
)

// JoinCodeVerifier checks a presented join code. The manager remembers the
// codes it issued (see doc.go): verification is code present, unexpired,
// unrevoked. When M2 lands the root-bound code format, the check gains the
// signature verification behind this same interface.
//
// Check and Consume are split on purpose: the handler checks the code,
// signs the roster entry and sends the response, and consumes the code
// only after the response is on the wire — so a failed response write
// does not burn the code. Verify-then-send (one call that consumes)
// has exactly that failure mode and must not be used here.
type JoinCodeVerifier interface {
	// CheckCode validates a code without consuming it; a code that
	// passes is still usable.
	CheckCode(code string) error
	// ConsumeCode spends a code so it can never admit a second device.
	// It re-validates first, so a concurrent spend loses here.
	ConsumeCode(code string) error
}

// RosterVersioner is the optional Store extension reporting the roster
// version. identity.Store does not expose it; JoinHandler uses it when
// present and falls back to len(roster) otherwise.
//
// The signature matches identity.FileStore.RosterVersion
// (uint64, error): an earlier (uint64) form never matched the store, so
// the assertion always failed and every manager fell back to
// len(roster) — which is how two managers of one network reported
// different versions.
type RosterVersioner interface {
	RosterVersion() (uint64, error)
}

func rosterVersion(store identity.Store, roster []core.Device) uint64 {
	if v, ok := store.(RosterVersioner); ok {
		if n, err := v.RosterVersion(); err == nil {
			return n
		}
	}
	return uint64(len(roster))
}

// JoinHandler serves the manager side of the join protocol on one 0x01
// control stream (DESIGN M6, R02/R62/R126/R129).
//
// Stream layout (after the kind byte, already consumed by the dispatcher,
// and the op byte 0x01, consumed by the control dispatcher — see
// roster_sync.go for the op table):
//
//	client -> Handshake (wire.Handshake: caps + version)
//	client -> JoinRequest (node.proto: code, device_name, addrs)
//	manager -> status frame: ok + JoinResponse, or error + reason text
//
// The joining device's PeerID comes from the authenticated QUIC connection
// (Conn.PeerID, i.e. the TLS certificate), never from the request: a
// joiner cannot claim someone else's identity. The manager signs the new
// roster entry with the root key and admits it via Store.AddDevice, which
// re-verifies the root signature; a bad signature refuses the join.
type JoinHandler struct {
	Store    identity.Store
	Verifier JoinCodeVerifier
	// Logger, if non-nil, receives one line per refused join.
	Logger interface {
		Printf(format string, args ...any)
	}
	// codeMu guards codeLocks: one mutex per join code, so two joins
	// presenting the same code are serialised through the whole
	// check → admit → send → consume sequence (N2). Different codes
	// never block each other. Entries are reference-counted and
	// removed when the last holder releases (I4, legacy 9): a lock
	// is only deleted when no waiter holds a reference to it, so a
	// new arrival after the delete creates a fresh lock and can
	// never race a waiter on the deleted one.
	codeMu    sync.Mutex
	codeLocks map[string]*codeLock
}

// codeLock is one per-code mutex plus its holder count. The count is
// guarded by the handler's codeMu, not by the mutex itself.
type codeLock struct {
	mu   sync.Mutex
	refs int
}

// lockForCode returns the mutex serialising joins that present code,
// incrementing its holder count. The caller must release it with
// releaseCodeLock when done (after unlocking).
func (h *JoinHandler) lockForCode(code string) *codeLock {
	h.codeMu.Lock()
	defer h.codeMu.Unlock()
	if h.codeLocks == nil {
		h.codeLocks = make(map[string]*codeLock)
	}
	l, ok := h.codeLocks[code]
	if !ok {
		l = &codeLock{}
		h.codeLocks[code] = l
	}
	l.refs++
	return l
}

// releaseCodeLock drops one holder reference; when the last holder
// releases, the entry is deleted so the map does not grow by one
// entry per distinct code ever presented.
func (h *JoinHandler) releaseCodeLock(code string, l *codeLock) {
	h.codeMu.Lock()
	defer h.codeMu.Unlock()
	l.refs--
	if l.refs <= 0 {
		if cur, ok := h.codeLocks[code]; ok && cur == l {
			delete(h.codeLocks, code)
		}
	}
}

func (h *JoinHandler) logf(format string, args ...any) {
	if h.Logger != nil {
		h.Logger.Printf(format, args...)
	}
}

// Handle runs one join exchange on stream. It returns nil on success
// (response sent) or an error describing the refusal; in both cases the
// peer gets a status frame with the outcome, except when the stream itself
// is unreadable.
func (h *JoinHandler) Handle(ctx context.Context, conn Conn, stream Stream) error {
	peer, err := conn.PeerID()
	if err != nil {
		return fmt.Errorf("join: unauthenticated peer: %w", err)
	}
	return h.HandleAs(ctx, peer, stream)
}

// HandleAs is Handle with the peer identity supplied directly. The
// server's direct path calls Handle (identity from the QUIC connection);
// the relay termination endpoint calls HandleAs with the requester named
// in the relay establishment frame, because there the connection's peer
// is the relay, not the joiner.
//
// Code lifecycle: check the code, sign the entry, send the response, and
// only then consume the code — a response write that fails leaves the
// code usable, so the joiner can retry with the same code. (The reverse
// order — consume first — burns the code whenever the response is lost.)
// The check-then-consume split used to admit a race: two joins
// presenting the same code at once could both pass Check, and the
// second Consume would fail only after the device was already admitted.
// That race is closed by a per-code mutex (N2): HandleAs holds the
// mutex for this code from the Check through the Consume, so a second
// joiner with the same code blocks until the first has finished and
// its Check then fails with "already used". Consume-after-send is
// preserved — a failed response write still leaves the code usable —
// because the lock only serialises the sequence, it does not reorder
// it. The lock is held across the response write, so that write is
// bounded by the write deadline (N5); a peer that stops reading holds
// the code's lock for at most joinWriteTimeout.
func (h *JoinHandler) HandleAs(ctx context.Context, peer core.PeerID, stream Stream) error {
	// Bound the opening reads: a peer that opens a stream and then goes
	// silent must not hold this handler goroutine forever.
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))

	fail := func(err error) error {
		// Bound the refusal write (N5): a peer that stops reading
		// must not hold this handler goroutine forever.
		setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
		_ = WriteStatusFrame(stream, false, []byte(err.Error()))
		clearWriteDeadline(stream)
		h.logf("join refused peer=%x: %v", peer, err)
		return err
	}

	var hs nexusv1.Handshake
	if err := ReadFrame(stream, &hs); err != nil {
		return fmt.Errorf("join: read handshake: %w", err)
	}
	if hs.GetVersion() == "" {
		return fail(errors.New("join: handshake carries no version"))
	}

	var req nexusv1.JoinRequest
	if err := ReadFrame(stream, &req); err != nil {
		return fmt.Errorf("join: read join request: %w", err)
	}
	// No further reads happen in this handler; lift the deadline before
	// the (potentially slow) signing and response write.
	clearReadDeadline(stream)
	if req.GetCode() == "" {
		return fail(errors.New("join: empty join code"))
	}
	// Serialise joins presenting this code (N2): the whole
	// check → admit → send → consume sequence runs under the
	// per-code mutex, so a concurrent second joiner cannot slip
	// through Check while the first is still being admitted. The
	// holder count is released when this handler returns, so the
	// map entry is removed once no waiter holds the code.
	codeMu := h.lockForCode(req.GetCode())
	codeMu.mu.Lock()
	defer codeMu.mu.Unlock()
	defer h.releaseCodeLock(req.GetCode(), codeMu)
	if req.GetDeviceName() == "" {
		return fail(errors.New("join: empty device name"))
	}
	if err := h.Verifier.CheckCode(req.GetCode()); err != nil {
		return fail(fmt.Errorf("join: code rejected: %w", err))
	}

	addrs := make([]netip.AddrPort, 0, len(req.GetAddrs()))
	for _, s := range req.GetAddrs() {
		a, err := netip.ParseAddrPort(s)
		if err != nil {
			return fail(fmt.Errorf("join: bad address %q: %w", s, err))
		}
		addrs = append(addrs, a)
	}

	dev := core.Device{
		PeerID:    peer,
		Name:      core.NodeID(req.GetDeviceName()),
		Addrs:     addrs,
		Caps:      hs.GetCaps(),
		Version:   hs.GetVersion(),
		MachineID: hs.GetMachineId(),
		LastSeen:  time.Now(),
		Online:    true,
	}

	root, err := h.Store.Root()
	if err != nil {
		return fail(fmt.Errorf("join: this device holds no root key: %w", err))
	}
	sig, err := SignRosterEntry(root, dev)
	if err != nil {
		return fail(fmt.Errorf("join: sign roster entry: %w", err))
	}
	if err := h.Store.AddDevice(dev, sig); err != nil {
		return fail(fmt.Errorf("join: roster entry rejected: %w", err))
	}

	roster, err := h.Store.Roster()
	if err != nil {
		return fail(fmt.Errorf("join: read roster: %w", err))
	}
	// Signed response (I4, legacy 3): per-entry root signatures
	// plus the manager device-key signature over the whole
	// response, so a relay in the middle cannot substitute roster
	// contents (see response_sign.go).
	resp, err := signJoinResponse(h.Store, dev, roster, rosterVersion(h.Store, roster))
	if err != nil {
		return fail(fmt.Errorf("join: sign response: %w", err))
	}
	b, err := proto.Marshal(resp)
	if err != nil {
		return fmt.Errorf("join: marshal response: %w", err)
	}
	// Bound the response write (N5): the peer may have stopped
	// reading, and without a deadline this handler goroutine — and
	// the per-code lock it holds — would hang forever.
	setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
	err = WriteStatusFrame(stream, true, b)
	clearWriteDeadline(stream)
	if err != nil {
		// The response never reached the joiner: do NOT consume the
		// code, so the same code still admits a retry.
		return fmt.Errorf("join: write response: %w", err)
	}
	if err := h.Verifier.ConsumeCode(req.GetCode()); err != nil {
		// The join already succeeded and the response is sent; the
		// device is admitted. A failed consume here should not
		// happen for a concurrent spend — the per-code mutex (N2)
		// serialises joins on this code — so the remaining cause is
		// a revoke racing the join. It is an anomaly to log, not a
		// reason to report the join as failed.
		h.logf("join code consume failed after success peer=%x: %v", peer, err)
	}
	return nil
}

// JoinOptions carries the optional relay path for joining. Join itself
// takes none of it and always dials direct.
type JoinOptions struct {
	// Pool supplies relay candidates for automatic fallback, from the
	// joiner's local roster (NewPool over the local store). Nil means
	// no fallback: direct dial or nothing.
	Pool *PoolImpl
	// ManagerPeer is the manager's identity, needed to address a
	// relayed dial at it (the establishment frame names the target).
	// Zero means unknown, and relay fallback is unavailable: a
	// first-time joiner that has never seen the manager cannot name
	// it. Resolve it from the local roster when re-joining.
	ManagerPeer core.PeerID
	// ViaRelay, when non-empty, forces the join through the relay at
	// these addresses (dialViaAddr: no roster entry for the relay
	// needed) and skips the direct attempt entirely, so a successful
	// join proves the relay path works. The addresses are tried in
	// turn until one establishes (N12: a relay hostname with both A
	// and AAAA records yields both). Requires ManagerPeer — for a
	// first-time joiner the CLI fills it from --expect-peer (the
	// manager PeerID the operator supplies out of band); the relay
	// admits the not-yet-member joiner on the join marker, and the
	// manager still decides admission on the join code (see
	// roster_sync.go and Forwarder.Handle).
	ViaRelay []netip.AddrPort
	// ViaRelaySoft marks ViaRelay as a suggestion, not a force: the
	// relay came from an invite bundle (the relay address the
	// manager named at invite time), so when every relay address
	// fails dialManager falls back to a direct dial of
	// managerAddrs and reports it via Logf. An explicit
	// --via-relay leaves this false and keeps the forced semantic
	// (all relay addresses failing is a join failure, no direct
	// attempt). Review M5, fix-i4-review1.
	ViaRelaySoft bool
	// ExpectRelay, when non-zero, is the relay PeerID the joiner
	// expects on a forced --via-relay dial (I4, legacy 7 — the
	// invite bundle names its relay). The relay dial passes it to
	// the transport, so the relay's TLS certificate must carry it:
	// without it, anyone answering at the relay address would be
	// trusted as the relay. Zero means the relay's identity is
	// learned from its certificate (the previous behaviour).
	// ExpectRelay is ignored when ViaRelay is unset.
	ExpectRelay core.PeerID
	// Logf, when non-nil, receives downgrade notes from the join
	// (e.g. an unsigned response accepted from an old manager).
	// Nil means silent. It never carries secrets.
	Logf func(format string, args ...any)
	// ExpectPeer, when non-zero, is the manager PeerID the joiner
	// expects (`nexus join --expect-peer`), and Join fails unless
	// the manager proves to be that identity. It is the PeerID form
	// only — the root fingerprint has its own field below, because
	// the two forms are checked at different points and have
	// different manager-side costs.
	//
	// Since I4 the check runs fail-fast on BOTH paths, before the
	// code is presented, via the identify pre-flight (op 0x04, see
	// identify.go): the manager signs a fresh nonce with its device
	// key, and the joiner verifies the signature under the expected
	// PeerID. On a direct dial the TLS certificate check below is
	// the same proof one step earlier; on a relayed dial identify is
	// the proof (TLS ends at the relay, but the device-key signature
	// is end to end). A mismatch fails before any code is presented:
	// no phantom roster entry, no spent code. The post-exchange
	// check below still runs as defence in depth.
	//
	// Zero means no check (existing behaviour: print the full
	// fingerprint and ask the operator to compare it by hand).
	ExpectPeer core.PeerID
	// ExpectRootFingerprint, when non-zero, is the root public key
	// fingerprint the joiner expects (`nexus join
	// --expect-root-fingerprint`, hex as printed by `nexus init` /
	// `nexus invite`). Since I4 it is checked by the identify
	// pre-flight (op 0x04) BEFORE the code is presented: the manager
	// reports its root public key under its device-key signature,
	// and a mismatch fails the join with the code unspent and no
	// phantom roster entry — on both the direct and the relay path.
	// The post-exchange check below still runs as defence in depth
	// (the response's root must match the expectation, and the
	// identified root).
	//
	// The fingerprint is a public value, so this form is only as
	// strong as the manual compare it replaces: it stops the joiner
	// persisting a wrong network's root, but a --via impostor can
	// replay the public fingerprint. What identify adds over the old
	// post-exchange check is the fail-fast: the wrong network is
	// detected before the code is spent, not after.
	//
	// On the direct path the returned roster is deliberately NOT
	// accepted as proof of the manager's identity: the roster in
	// the response is unauthenticated, so anyone answering at --via
	// could claim any PeerID is in it.
	// Zero means no check.
	ExpectRootFingerprint core.PeerID
}

// Join runs the joining side of the protocol (R02/R62): dial the manager,
// announce capabilities, present the code, and return what the manager
// records: self as rostered, the root public key, the roster, its version.
//
// The manager address is passed in (I1 simplification: --via <addr> or
// NEXUS_MANAGER; automatic discovery is a later iteration). The manager's
// PeerID is unknown before joining, so Dial is called with a zero PeerID;
// the manager's identity is learned from its certificate and returned in
// the roster entry's Self/Roster, not trusted from the request.
//
// The returned RosterEntry is verified structurally (self matches our
// identity, root key is 32 bytes, every roster peer_id is 32 bytes).
// Since I4 the JoinResponse also carries per-entry root signatures
// plus a manager device-key signature over the whole response, and
// joinOverConn verifies both before anything is returned (see
// verifyJoinResponse); an unsigned response from an old manager is
// refused when an expectation was set, else accepted per the legacy
// trust model and logged.
//
// With opts.ExpectPeer set, the manager's identity is additionally
// verified (see JoinOptions.ExpectPeer) before anything is returned,
// so a failed check means the caller never persists a root or roster
// from the wrong manager. Without it, the operator must compare the
// printed fingerprint by hand before trusting the network.
//
// Join always dials direct. For the relay path use JoinWithOptions.
func Join(ctx context.Context, tr Transport, managerAddrs []netip.AddrPort, code, deviceName string, addrs []string, self core.PeerID) (*identity.RosterEntry, error) {
	return JoinWithOptions(ctx, tr, managerAddrs, code, deviceName, addrs, self, JoinOptions{})
}

// JoinWithOptions is Join with the optional relay path from opts:
//
//   - ViaRelay non-empty: dial the manager through the relay at
//     those addresses (0x05 stream relay, DialVia — the UDP
//     DialRelay mechanism was removed in I2: no callers, unverified
//     source-address behaviour) and skip the direct attempt.
//   - Otherwise: try the manager addresses direct; if every direct dial
//     fails and opts.Pool != nil and opts.ManagerPeer is known, fall back
//     to Pool.DialViaAny over the roster's relay candidates. The pool
//     excludes self and the target, so with only two nodes in the local
//     roster there are no candidates and the fallback cannot trigger —
//     it needs a third relay-capable node (e.g. racknerd) in the roster.
func JoinWithOptions(ctx context.Context, tr Transport, managerAddrs []netip.AddrPort, code, deviceName string, addrs []string, self core.PeerID, opts JoinOptions) (*identity.RosterEntry, error) {
	if len(managerAddrs) == 0 {
		return nil, errors.New("join: no manager address (use --via <addr> or NEXUS_MANAGER)")
	}
	if code == "" {
		return nil, errors.New("join: empty join code")
	}
	if deviceName == "" {
		return nil, errors.New("join: empty device name")
	}

	// Identify pre-flight (I4, legacy 3/4): authenticate the manager
	// BEFORE the join code is presented. The identify exchange asks
	// the manager to sign a fresh nonce with its device key, so the
	// joiner can verify the manager end to end — including over a
	// relay, where TLS ends at the relay and the connection peer is
	// only the relay-named target.
	//
	// With an expectation set (--expect-peer or
	// --expect-root-fingerprint) identify is REQUIRED: a mismatch or
	// an unanswerable manager fails the join here, with the code
	// unspent and no phantom roster entry — the fingerprint form and
	// the relay path finally fail fast like the direct PeerID form
	// always did. Without an expectation identify runs
	// opportunistically: a success binds the response cross-check in
	// joinOverConn (the response's root must match the identified
	// root), while a failure (an old manager that does not serve op
	// 0x04) just proceeds legacy — the joiner asked for no
	// verification, so there is nothing to fail.
	var identified *IdentifyResult
	if opts.ExpectPeer != (core.PeerID{}) || opts.ExpectRootFingerprint != (core.PeerID{}) {
		res, err := IdentifyManager(ctx, tr, managerAddrs, opts)
		if err != nil {
			return nil, err
		}
		identified = &res
	} else if res, err := IdentifyManager(ctx, tr, managerAddrs, opts); err == nil {
		identified = &res
	}

	conn, viaRelay, err := dialManager(ctx, tr, managerAddrs, opts)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// Fail-fast (N1): on a direct dial with an expected manager
	// PeerID, verify the authenticated peer before the join exchange
	// writes anything. A mismatch here means the code is never
	// presented, so the manager neither admits this device nor burns
	// the code. The fingerprint form cannot fail fast — the root key
	// is only in the response — and neither can the relay path, whose
	// connection peer is the relay-named target rather than an
	// authenticated TLS peer; both keep the post-exchange check in
	// joinOverConn.
	if !viaRelay && opts.ExpectPeer != (core.PeerID{}) {
		if err := checkDirectPeer(conn, opts.ExpectPeer); err != nil {
			return nil, err
		}
	}
	return joinOverConn(conn, code, deviceName, addrs, self, opts, viaRelay, identified)
}

// checkDirectPeer compares the authenticated peer of a direct dial
// against the expected manager PeerID, before any byte of the join
// exchange is written.
func checkDirectPeer(conn Conn, expected core.PeerID) error {
	peer, err := conn.PeerID()
	if err != nil {
		return fmt.Errorf("join: cannot verify manager identity: %w", err)
	}
	if peer != expected {
		return fmt.Errorf("join: manager identity mismatch: expected peer %x, connected peer %x (direct dial; the join code was not presented)", expected, peer)
	}
	return nil
}

// dialManager establishes the connection Join runs over: forced relay,
// direct, or direct with relay fallback, per opts. It also reports
// whether the connection is relayed: the identity check in
// joinOverConn needs to know, because on a relayed connection the
// connection peer is the relay-named target, not a directly
// authenticated TLS peer.
func dialManager(ctx context.Context, tr Transport, managerAddrs []netip.AddrPort, opts JoinOptions) (Conn, bool, error) {
	if len(opts.ViaRelay) > 0 {
		if opts.ManagerPeer == (core.PeerID{}) {
			return nil, false, errors.New("join: --via-relay needs the manager's identity (not in the local roster; re-join from a device that already holds the roster, or join direct first)")
		}
		// The join marker (joinAttempt=true) lets the relay admit a
		// first-time joiner that is not (yet) a roster member; for a
		// re-join it is redundant (the member check passes anyway).
		// Admission is still decided by the manager on the code.
		// opts.ExpectRelay, when set (invite bundle), is verified
		// at dial time: the relay's certificate must carry it.
		// The relay addresses are tried in turn until one
		// establishes (N12).
		var errs []error
		for _, ra := range opts.ViaRelay {
			conn, err := dialViaAddr(ctx, tr, ra, opts.ManagerPeer, true, nil, opts.ExpectRelay)
			if err == nil {
				return conn, true, nil
			}
			errs = append(errs, err)
		}
		relayErr := fmt.Errorf("join: dial manager via relay: all %d relay addresses failed: %w", len(opts.ViaRelay), errors.Join(errs...))
		if !opts.ViaRelaySoft || len(managerAddrs) == 0 {
			return nil, false, relayErr
		}
		// Soft relay (invite bundle, review M5): the bundle's relay
		// is a suggestion from invite time, not an explicit operator
		// choice — when it is offline the join falls back to a
		// direct dial of the manager addresses the bundle also
		// carries, and says so. An explicit --via-relay keeps the
		// forced semantic above (no fallback).
		conn, err := tr.Dial(ctx, core.PeerID{}, managerAddrs)
		if err != nil {
			return nil, false, fmt.Errorf("join: bundle relay unreachable (%v) and direct dial failed: %w", relayErr, err)
		}
		if opts.Logf != nil {
			opts.Logf("bundle relay unreachable, joined direct instead (%v)", relayErr)
		}
		return conn, false, nil
	}

	conn, err := tr.Dial(ctx, core.PeerID{}, managerAddrs)
	if err == nil {
		return conn, false, nil
	}
	directErr := err
	if opts.Pool == nil || opts.ManagerPeer == (core.PeerID{}) {
		return nil, false, fmt.Errorf("join: dial manager: %w", directErr)
	}
	relayConn, _, err := opts.Pool.DialViaAny(ctx, opts.ManagerPeer)
	if err != nil {
		return nil, false, fmt.Errorf("join: dial manager: direct failed (%v) and relay fallback failed (%w)", directErr, err)
	}
	return relayConn, true, nil
}

// joinOverConn runs the join exchange over an established connection
// (direct or relayed): open the control stream, present the code, and
// return the manager's answer.
//
// On a direct dial with opts.ExpectPeer set, the authenticated peer was
// already verified fail-fast in JoinWithOptions before this exchange
// began; the post-exchange check below re-runs for the relay path (and
// for the fingerprint form, which is only checkable from the response).
// identified, when non-nil, is the result of the identify pre-flight:
// the response's root public key must match the identified root, so a
// relay that substitutes a different root in the response is caught.
// Since I4 the response is also signed (see verifyJoinResponse below),
// so this cross-check is defence in depth, not the only check on the
// response's roster contents.
func joinOverConn(conn Conn, code, deviceName string, addrs []string, self core.PeerID, opts JoinOptions, viaRelay bool, identified *IdentifyResult) (*identity.RosterEntry, error) {
	stream, err := conn.OpenStream(transport.StreamControl)
	if err != nil {
		return nil, fmt.Errorf("join: open control stream: %w", err)
	}
	defer stream.Close()

	if err := WriteKind(stream, byte(transport.StreamControl)); err != nil {
		return nil, fmt.Errorf("join: write stream kind: %w", err)
	}
	// Control op byte (I2 Phase 1): 0x01 streams multiplex join,
	// roster-sync and roster-notice behind one op byte; the join
	// handler's own layout (Handshake, JoinRequest) is unchanged
	// after it.
	if err := writeControlOp(stream, controlOpJoin); err != nil {
		return nil, fmt.Errorf("join: write control op: %w", err)
	}
	// The capability exchange M1 owns at the QUIC layer is mirrored here
	// at the stream layer (wire.Handshake): the manager records the
	// joiner's caps in the roster entry.
	if err := WriteFrame(stream, &nexusv1.Handshake{
		Caps:       DefaultCaps(),
		Version:    Version,
		DeviceName: deviceName,
	}); err != nil {
		return nil, fmt.Errorf("join: write handshake: %w", err)
	}
	if err := WriteFrame(stream, &nexusv1.JoinRequest{
		Code:       code,
		DeviceName: deviceName,
		Addrs:      addrs,
	}); err != nil {
		return nil, fmt.Errorf("join: write join request: %w", err)
	}

	// Bound the wait for the manager's answer: stream reads do not watch
	// ctx, so without a deadline a silent manager would hold this join
	// past the caller's timeout.
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	body, err := ReadStatusFrame(stream)
	clearReadDeadline(stream)
	if err != nil {
		return nil, fmt.Errorf("join: manager refused: %w", err)
	}
	var resp nexusv1.JoinResponse
	if err := proto.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("join: bad join response: %w", err)
	}
	// Verify the manager's identity before returning anything the
	// caller could persist (N1): a mismatch here means Join fails
	// and the root/roster are never written to the local store.
	// Note this check runs after the exchange: on the direct path
	// with the PeerID form the fail-fast in JoinWithOptions already
	// passed, so this is a re-check; for the fingerprint form and
	// the relay path it is the only check, and a mismatch here
	// still leaves the manager-side cost behind (admitted phantom
	// entry, spent code — see JoinOptions).
	peer, err := conn.PeerID()
	if err != nil {
		if opts.ExpectPeer != (core.PeerID{}) || opts.ExpectRootFingerprint != (core.PeerID{}) {
			return nil, fmt.Errorf("join: cannot verify manager identity: %w", err)
		}
		peer = core.PeerID{}
	}
	if err := verifyExpectedManager(viaRelay, peer, &resp, opts); err != nil {
		return nil, err
	}
	// Cross-check against the identify pre-flight: the response's root
	// must be the root the manager authenticated itself with before
	// the exchange. A mismatch means the response was substituted
	// between identify and join (or the manager rotated its root
	// mid-join): fail, and persist nothing.
	if identified != nil && !bytes.Equal(resp.GetRootPublicKey(), identified.Root) {
		return nil, fmt.Errorf("join: manager identity mismatch: identified root fingerprint %x, response root fingerprint %x", identified.Root, resp.GetRootPublicKey())
	}
	// Verify the response signatures (I4, legacy 3): the roster
	// contents must carry the root's per-entry signatures and the
	// response as a whole must carry the manager's device-key
	// signature, so a relay in the middle cannot substitute roster
	// contents even though TLS ends at the relay. The anchor is
	// the identified manager, else the expected manager, else the
	// direct TLS peer, else the roster-recorded manager on a
	// relayed dial. An unsigned response is refused when an
	// expectation was set (or the manager authenticated via
	// identify); without one it is accepted per the legacy trust
	// model and logged (old manager, rolling upgrade).
	if err := verifyJoinResponse(&resp, responseAnchor(opts, identified, viaRelay, peer), opts.ExpectPeer != (core.PeerID{}) || opts.ExpectRootFingerprint != (core.PeerID{}), identified != nil, opts.Logf); err != nil {
		return nil, fmt.Errorf("join: %w", err)
	}
	return toRosterEntry(&resp, self, peer)
}

// responseAnchor picks the verification key for a JoinResponse's
// response_signature: the manager the identify pre-flight
// authenticated, else the manager the joiner expected, else the
// directly authenticated TLS peer, else the roster-recorded
// manager on a relayed dial (the dial target the relay was told
// to reach).
func responseAnchor(opts JoinOptions, identified *IdentifyResult, viaRelay bool, connPeer core.PeerID) core.PeerID {
	if identified != nil {
		return identified.Manager
	}
	if opts.ExpectPeer != (core.PeerID{}) {
		return opts.ExpectPeer
	}
	if !viaRelay {
		return connPeer
	}
	return opts.ManagerPeer
}

// verifyExpectedManager checks the manager's identity against the
// expected values (JoinOptions.ExpectPeer and
// JoinOptions.ExpectRootFingerprint), after the join exchange has
// produced a response. Zero for both means no check. Each form is
// checked in its own terms — the two 32-byte values are no longer
// interchangeable — and when both are set, both must hold:
//
//  1. PeerID form: the connection peer is the expected manager — the
//     TLS certificate peer on a direct dial (already verified
//     fail-fast before the exchange), the relay-named target on a
//     relayed dial — or, relay path only, the returned roster records
//     the expected manager identity. Since I4 the identify pre-flight
//     already proved the manager on both paths before the code was
//     presented, so this is a re-check, not the only check.
//  2. Root-fingerprint form: the response's root public key is the
//     expected value — or, relay path only, the returned roster
//     records it.
//
// On the direct path the roster is deliberately not proof (see
// JoinOptions.ExpectPeer): it arrives unauthenticated in the response.
func verifyExpectedManager(viaRelay bool, connPeer core.PeerID, resp *nexusv1.JoinResponse, opts JoinOptions) error {
	if opts.ExpectPeer == (core.PeerID{}) && opts.ExpectRootFingerprint == (core.PeerID{}) {
		return nil
	}
	if opts.ExpectPeer != (core.PeerID{}) {
		if connPeer != opts.ExpectPeer && !(viaRelay && rosterHasPeer(resp, opts.ExpectPeer)) {
			return fmt.Errorf("join: manager identity mismatch: expected peer %x, connected peer %x, root fingerprint %x", opts.ExpectPeer, connPeer, resp.GetRootPublicKey())
		}
	}
	if opts.ExpectRootFingerprint != (core.PeerID{}) {
		if !bytes.Equal(resp.GetRootPublicKey(), opts.ExpectRootFingerprint[:]) && !(viaRelay && rosterHasPeer(resp, opts.ExpectRootFingerprint)) {
			return fmt.Errorf("join: manager identity mismatch: expected root fingerprint %x, root fingerprint %x", opts.ExpectRootFingerprint, resp.GetRootPublicKey())
		}
	}
	return nil
}

// rosterHasPeer reports whether the response's roster records peer.
func rosterHasPeer(resp *nexusv1.JoinResponse, peer core.PeerID) bool {
	for _, d := range resp.GetRoster() {
		if len(d.GetPeerId()) == 32 && bytes.Equal(d.GetPeerId(), peer[:]) {
			return true
		}
	}
	return false
}

func toRosterEntry(resp *nexusv1.JoinResponse, self, manager core.PeerID) (*identity.RosterEntry, error) {
	if resp.GetSelf() == nil {
		return nil, errors.New("join: response has no self device")
	}
	selfDev, err := deviceFromProto(resp.GetSelf())
	if err != nil {
		return nil, fmt.Errorf("join: bad self device: %w", err)
	}
	if selfDev.PeerID != self {
		return nil, errors.New("join: manager rostered a different identity than ours")
	}
	if len(resp.GetRootPublicKey()) != 32 {
		return nil, errors.New("join: root public key is not 32 bytes")
	}
	roster := make([]core.Device, 0, len(resp.GetRoster()))
	for i, pd := range resp.GetRoster() {
		d, err := deviceFromProto(pd)
		if err != nil {
			return nil, fmt.Errorf("join: bad roster entry %d: %w", i, err)
		}
		roster = append(roster, d)
	}
	return &identity.RosterEntry{
		Self:    selfDev,
		Root:    append([]byte(nil), resp.GetRootPublicKey()...),
		Roster:  roster,
		Version: resp.GetRosterVersion(),
		// manager is the authenticated connection peer: on a direct
		// dial the manager's TLS certificate peer, on a relayed dial
		// the relay-named target. The caller persists it so the
		// roster syncer knows where to pull from.
		Manager: manager,
	}, nil
}

// deviceToProto converts a roster device to its wire form.
func deviceToProto(d core.Device) *nexusv1.Device {
	addrs := make([]string, len(d.Addrs))
	for i, a := range d.Addrs {
		addrs[i] = a.String()
	}
	return &nexusv1.Device{
		PeerId:       append([]byte(nil), d.PeerID[:]...),
		Name:         string(d.Name),
		Addrs:        addrs,
		Caps:         d.Caps,
		Version:      d.Version,
		LastSeenUnix: d.LastSeen.Unix(),
		Online:       d.Online,
		// MachineId is a display hint (R148), not covered by the
		// roster signature — but it must still ride the wire:
		// without it every roster pull/join response drops the
		// member's machine id, the member's local store stays "",
		// and maybeAnnounce never converges (B2).
		MachineId: d.MachineID,
	}
}

func devicesToProto(ds []core.Device) []*nexusv1.Device {
	out := make([]*nexusv1.Device, len(ds))
	for i, d := range ds {
		out[i] = deviceToProto(d)
	}
	return out
}

// deviceFromProto converts a wire device to a roster device, validating
// the peer_id length (a malformed roster is rejected, not trusted).
func deviceFromProto(pd *nexusv1.Device) (core.Device, error) {
	if pd == nil {
		return core.Device{}, errors.New("nil device")
	}
	if len(pd.GetPeerId()) != 32 {
		return core.Device{}, fmt.Errorf("peer_id is %d bytes, want 32", len(pd.GetPeerId()))
	}
	var id core.PeerID
	copy(id[:], pd.GetPeerId())
	addrs := make([]netip.AddrPort, 0, len(pd.GetAddrs()))
	for _, s := range pd.GetAddrs() {
		a, err := netip.ParseAddrPort(s)
		if err != nil {
			return core.Device{}, fmt.Errorf("bad address %q: %w", s, err)
		}
		addrs = append(addrs, a)
	}
	return core.Device{
		PeerID:    id,
		Name:      core.NodeID(pd.GetName()),
		Addrs:     addrs,
		Caps:      pd.GetCaps(),
		Version:   pd.GetVersion(),
		MachineID: pd.GetMachineId(),
		LastSeen:  time.Unix(pd.GetLastSeenUnix(), 0),
		Online:    pd.GetOnline(),
	}, nil
}
