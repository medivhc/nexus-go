package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"time"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/transport"
	"google.golang.org/protobuf/proto"
)

// Roster sync (I2 Phase 1, I2-TASK.md §1): the manager is the version
// authority; members pull the roster from it.
//
// Wire: a 0x01 control stream carries one op byte after the kind byte
// (see controlOp* below), then op-specific frames. Join (op 0x01) keeps
// its existing layout, only prefixed by the op byte; the join handler
// itself is unchanged (its first read is still the Handshake).
//
//	op 0x01 join         client -> Handshake, JoinRequest; manager ->
//	                      status frame (JoinResponse or error)
//	op 0x02 roster-sync  client -> 9-byte request frame
//	                      [req 0x00=query | 0x01=pull | 0x02=query-versions]
//	                      [8-byte big-endian client roster version]
//	                      manager -> status frame:
//	                      query: 8-byte big-endian manager version
//	                      query-versions: 16 bytes — manager roster
//	                      version + connection-config version (R126;
//	                      an old manager refuses the unknown kind
//	                      and the client falls back to query)
//	                      pull:  uvarint len + JoinResponse protobuf
//	                             (roster, roster_version, root public
//	                             key) + uvarint revoked-count +
//	                             revoked-count x 32-byte PeerIDs +
//	                             [optional trailing section, R126:
//	                             uvarint len + JSON SignedConnectionConfig;
//	                             old clients ignore trailing bytes,
//	                             so a manager may always append it]
//	op 0x03 roster-notice manager -> 8-byte big-endian new version, then
//	                      close. The receiver pulls. A notice is a
//	                      hint, not a delivery guarantee: the member's
//	                      5-minute periodic pull is the convergence
//	                      backstop. Since I4 the notice is the
//	                      fallback — the primary path is the
//	                      persistent control channel (op 0x05).
//	op 0x04 identify     client -> 32-byte nonce; manager -> status
//	                      frame (manager PeerID + root public key +
//	                      device-key signature). Pre-join manager
//	                      authentication, including over a relay (see
//	                      identify.go).
//	op 0x05 subscribe   client -> 8-byte big-endian local roster
//	                      version; manager -> status frame (ok =
//	                      subscribed), then 8-byte version frames
//	                      (replay when newer, then one per change);
//	                      client acks each with an 8-byte frame.
//	                      Persistent bidirectional control channel
//	                      (see control_channel.go).
//	op 0x09 announce-addrs member -> one frame: PeerID + addresses +
//	                      device signature (see announce.go); manager
//	                      -> status frame: ok + 8-byte big-endian new
//	                      roster version, or error + reason. A member
//	                      re-advertises the port its daemon actually
//	                      listens on; the manager re-signs the entry
//	                      with the root key. Renumbered from 0x04 at
//	                      I4 integration: 0x04 was already identify.
//
// The pull response carries the revocation list alongside the roster
// because JoinResponse has no revoked field: without it a member could
// not tell "revoked" from "absent from the roster", and IsRevoked would
// stay false for a revoked peer even after syncing.
//
// Trust boundary (since I4): the pull response is a signed
// JoinResponse — per-entry root signatures plus the manager
// device-key signature over the whole response — and the syncer
// verifies both before applying (see verifyJoinResponse). An
// unsigned response from an old manager is accepted per the legacy
// trust model (and logged); a signed-but-bad response is refused.
// What the client also checks: the pulled root public key must
// match the one already stored (a roster from a different network
// is refused), and a pulled version older than the local version
// is refused, never written.
//
// Push shape (I2-TASK.md §1 allows pull-only if push cannot be done):
// push IS implemented, in two layers since I4 (legacy 6). The primary
// path is the persistent control channel (op 0x05): members subscribe
// and the manager broadcasts each new version to live subscribers,
// replaying the current version on (re)subscribe when the member is
// behind. The fallback is the dial-out notice from the manager
// (RosterWatcher, op 0x03), for members that are not subscribed (old
// binaries, a channel that is down). Both only ever carry a version:
// the member pulls the roster over the authenticated sync exchange.
const (
	// controlOpJoin is the op byte for a join exchange on a 0x01 stream.
	controlOpJoin byte = 0x01
	// controlOpRosterSync is the op byte for a roster-sync exchange.
	controlOpRosterSync byte = 0x02
	// controlOpRosterNotice is the op byte for a "new roster version
	// available" notice.
	controlOpRosterNotice byte = 0x03
	// controlOpSubscribe is the op byte for a persistent control
	// channel subscription (I4, legacy 6; see control_channel.go).
	controlOpSubscribe byte = 0x05
	// controlOpNATProbe is the op byte for a NAT probe (R130): the
	// client sends nothing after the op byte; the server answers with
	// a status frame whose body is the remote address it observed for
	// this connection. Direct-only: over a relay the observed address
	// would be the relay's, so the relayed endpoint refuses it.
	// Renumbered from 0x04 at I4 integration: 0x04/0x05 were already
	// taken by identify/subscribe (I4, legacy 6).
	controlOpNATProbe byte = 0x06
	// controlOpRendezvous is the op byte for hole-punch coordination
	// (R130): the client sends one RelayFrame carrying a JSON
	// rendezvousRequest (its own candidates + the peer it wants);
	// the server registers the requester and answers with a status
	// frame carrying a JSON rendezvousResponse (the target's
	// registered candidates, possibly empty).
	// Renumbered from 0x05 at I4 integration (see NAT probe).
	controlOpRendezvous byte = 0x07
	// controlOpReachability is the op byte for a reachability advert
	// (R133): the client sends one RelayFrame carrying a JSON
	// ReachabilityAdvert; the server records it and acks with an
	// empty ok status frame.
	// Renumbered from 0x06 at I4 integration (see NAT probe).
	controlOpReachability byte = 0x08
)

// syncReqKind distinguishes the two roster-sync requests.
const (
	// syncReqQuery asks only for the manager's roster version.
	syncReqQuery byte = 0x00
	// syncReqPull asks for the full roster (devices + version + root +
	// revoked list).
	syncReqPull byte = 0x01
	// syncReqQueryVersions asks for both versions (roster +
	// connection config) in one 16-byte answer, so a config-only
	// change still triggers a pull: the roster version alone cannot
	// see it, and the config has no other delivery channel. An old
	// manager refuses the unknown kind and the client falls back to
	// syncReqQuery (config version 0). R126, fix-i4-review1.
	syncReqQueryVersions byte = 0x02
)

// RosterSyncInterval is the member syncer's periodic pull cadence
// (I2-TASK.md §1: 5 minutes). Basis: revocation convergence within 5
// minutes without any push; shorter would dial the manager constantly
// for a roster that changes rarely, longer would leave a revoked device
// trusted for longer. The manager's best-effort notice (op 0x03) makes
// the common case converge in seconds.
const RosterSyncInterval = 5 * time.Minute

// RosterWatchInterval is how often the manager's RosterWatcher polls
// the local roster version for changes (CLI revoke runs in a separate
// process, so the daemon can only notice it by polling). Basis: a
// notice delayed by at most ~10s plus dial time; the poll is one small
// file read, so 10s costs nothing.
const RosterWatchInterval = 10 * time.Second

// RosterNotifyDialTimeout bounds one manager→member notice dial.
const RosterNotifyDialTimeout = 5 * time.Second

// syncAttemptTimeout bounds one sync attempt (query or pull, dial
// included) from the syncer's side.
const syncAttemptTimeout = 30 * time.Second

// relayJoinMarker is the establishment-frame payload a joiner sends
// when it joins through a relay (see forward.go): one byte, 0x01. It
// marks the stream as a first-join attempt so the first relay hop can
// admit a requester that is not (yet) a roster member. The marker is
// consumed at the first hop — the forwarder overwrites the payload
// with the 32-byte originator stamp before forwarding — and it grants
// passage only, never admission: the manager's JoinHandler still
// decides on the join code. A marker on a non-join stream buys nothing:
// the terminating endpoint serves join (0x01) to anyone but must check
// roster membership before serving any other kind (see the control
// endpoint's doc; today it refuses every non-0x01 kind outright).
const relayJoinMarker byte = 0x01

// RevocationLister is the optional Store extension listing revoked
// PeerIDs. identity.FileStore implements it (Revoked).
type RevocationLister interface {
	Revoked() ([]core.PeerID, error)
}

// RosterApplier is the Store extension a roster sync writes through.
// identity.FileStore implements it (ApplySyncedRoster).
type RosterApplier interface {
	ApplySyncedRoster(entry identity.RosterEntry, revoked []core.PeerID) error
}

// ManagerSource is the Store extension recording the network manager.
// identity.FileStore implements it (Manager/SetManager).
type ManagerSource interface {
	Manager() (identity.ManagerRecord, error)
}

// writeControlOp writes one op byte after the stream kind byte.
func writeControlOp(w io.Writer, op byte) error {
	_, err := w.Write([]byte{op})
	return err
}

// --- manager side: serve roster-sync requests ---

// RosterSyncHandler serves op 0x02 roster-sync exchanges on the manager
// (DESIGN M6, I2-TASK.md §1). Only the managing device serves them: the
// check is "this store holds the root private key" (Store.Root
// succeeds), so a member's daemon refuses sync requests instead of
// serving its stale roster as if it were authoritative. The requester
// must also be a roster member — a stranger must not be able to
// enumerate the roster, and a revoked peer is refused here because it
// is no longer a member.
type RosterSyncHandler struct {
	Store identity.Store
	// Logger, if non-nil, receives one line per refused sync.
	Logger interface {
		Printf(format string, args ...any)
	}
	// ConnConfig, when set, returns the signed connection config
	// the manager currently holds (read fresh from disk per
	// request, so a CLI-issued config is served without a daemon
	// restart). Nil means "no config issued": query-versions
	// reports version 0 and pulls carry no trailing section.
	// R126 distribution, fix-i4-review1.
	ConnConfig func() *SignedConnectionConfig
}

func (h *RosterSyncHandler) logf(format string, args ...any) {
	if h.Logger != nil {
		h.Logger.Printf(format, args...)
	}
}

// Handle runs one sync exchange on stream, with the peer taken from the
// QUIC connection. HandleAs takes the peer directly (relayed path: the
// connection's peer is the relay, the requester is the originator).
func (h *RosterSyncHandler) Handle(ctx context.Context, conn Conn, stream Stream) error {
	peer, err := conn.PeerID()
	if err != nil {
		return fmt.Errorf("roster-sync: unauthenticated peer: %w", err)
	}
	return h.HandleAs(ctx, peer, stream)
}

// HandleAs is Handle with the peer identity supplied directly.
//
// Admission timing (deliberate, not an oversight): the request frame
// is read BEFORE the membership/manager checks below. The exchange
// is client-writes-request -> server-writes-status; refusing before
// the read would deadlock a client that already wrote its request on
// a synchronous transport (a net.Pipe in tests, a QUIC stream with a
// full buffer in production), because the server's refusal frame
// would block until the client reads — and the client is blocked
// writing. The frame is bounded (16 MiB max, 30s deadline) and no
// service is touched before admission passes, so reading first costs
// nothing. Contrast: 0x02 terminal checks before its first frame —
// its client reads the refusal without having to send a request
// first (on a real QUIC stream the request is buffered anyway; a
// write-then-read client on a zero-buffer net.Pipe would deadlock
// there, which the terminal admission test notes as a test artefact,
// not a protocol bug) — 0x03 service reads its header first for the
// same net.Pipe reason as here, 0x01 HTTP is checked after a
// one-byte peek but before any HTTP parsing (dispatchControl), and
// roster-notice (op 0x03) is checked before its 8-byte version is
// read because it writes no refusal frame at all — closing the
// stream is the refusal.
func (h *RosterSyncHandler) HandleAs(ctx context.Context, peer core.PeerID, stream Stream) error {
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	req, err := ReadRawFrame(stream)
	clearReadDeadline(stream)
	if err != nil {
		return fmt.Errorf("roster-sync: read request: %w", err)
	}
	if len(req) != 9 || (req[0] != syncReqQuery && req[0] != syncReqPull && req[0] != syncReqQueryVersions) {
		return h.fail(stream, peer, errors.New("roster-sync: malformed request (want 9 bytes: kind + 8-byte version)"))
	}

	// Manager-only: a member serves nothing but a refusal.
	if _, err := h.Store.Root(); err != nil {
		return h.fail(stream, peer, errors.New("roster-sync: this device is not the manager"))
	}
	if !isRosterMember(h.Store, peer) {
		return h.fail(stream, peer, errors.New("roster-sync: requester is not a roster member"))
	}

	// Liveness evidence (I5-E, F1): a member that reaches the
	// manager for a version query, a query-versions, or a pull is
	// alive now. Every member queries at least every
	// RosterSyncInterval (5 minutes), so this touch is the
	// heartbeat the stale-offline sweep reads — without it, a
	// member's LastSeen would freeze at its last announce (start /
	// address change) and the sweep would mistake a live, stable
	// member for a dead one. Best-effort: a touch failure must not
	// fail the sync, and a store without the capability simply
	// keeps the old stamp.
	if dt, ok := h.Store.(deviceToucher); ok {
		_ = dt.TouchDevice(peer, time.Now())
	}

	roster, err := h.Store.Roster()
	if err != nil {
		return h.fail(stream, peer, fmt.Errorf("roster-sync: read roster: %w", err))
	}
	version := rosterVersion(h.Store, roster)

	if req[0] == syncReqQuery {
		var body [8]byte
		binary.BigEndian.PutUint64(body[:], version)
		return h.answer(stream, peer, body[:])
	}

	// Query-versions (R126): roster version + connection-config
	// version, so a client can tell a config-only change from
	// "already current" without a full pull.
	if req[0] == syncReqQueryVersions {
		var body [16]byte
		binary.BigEndian.PutUint64(body[:8], version)
		var cfgVersion uint64
		if h.ConnConfig != nil {
			if cfg := h.ConnConfig(); cfg != nil {
				cfgVersion = cfg.Config.Version
			}
		}
		binary.BigEndian.PutUint64(body[8:], cfgVersion)
		return h.answer(stream, peer, body[:])
	}

	// Pull: the response is the JoinResponse the joiner already gets
	// (roster + version + root), plus the revocation list the proto
	// cannot carry.
	self, ok := findRoster(h.Store, peer)
	if !ok {
		return h.fail(stream, peer, errors.New("roster-sync: requester is not in the roster"))
	}
	// Signed response (I4, legacy 3): the same signed JoinResponse
	// the joiner gets, so the syncer verifies the pulled roster
	// exactly like a join verifies its answer (see response_sign.go).
	resp, err := signJoinResponse(h.Store, self, roster, version)
	if err != nil {
		return h.fail(stream, peer, fmt.Errorf("roster-sync: sign response: %w", err))
	}
	respBytes, err := proto.Marshal(resp)
	if err != nil {
		return h.fail(stream, peer, fmt.Errorf("roster-sync: marshal response: %w", err))
	}
	var revoked []core.PeerID
	if rl, ok := h.Store.(RevocationLister); ok {
		revoked, _ = rl.Revoked() // a list read failure degrades to
		// "no revocations known", never to refusing the sync
	}
	var body bytes.Buffer
	var lenBuf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(lenBuf[:], uint64(len(respBytes)))
	body.Write(lenBuf[:n])
	body.Write(respBytes)
	n = binary.PutUvarint(lenBuf[:], uint64(len(revoked)))
	body.Write(lenBuf[:n])
	for _, p := range revoked {
		body.Write(p[:])
	}
	// R126 distribution: when the manager holds a signed config,
	// append it as a trailing section (uvarint len + JSON). Old
	// clients return after the revoked list and never see it; new
	// clients pick it up in parsePullResponse.
	if h.ConnConfig != nil {
		if cfg := h.ConnConfig(); cfg != nil {
			cfgBytes, err := json.Marshal(cfg)
			if err != nil {
				return h.fail(stream, peer, fmt.Errorf("roster-sync: marshal connection config: %w", err))
			}
			n = binary.PutUvarint(lenBuf[:], uint64(len(cfgBytes)))
			body.Write(lenBuf[:n])
			body.Write(cfgBytes)
		}
	}
	return h.answer(stream, peer, body.Bytes())
}

// fail refuses the sync with a reason frame (bounded write, as in the
// join handler).
func (h *RosterSyncHandler) fail(stream Stream, peer core.PeerID, err error) error {
	setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
	_ = WriteStatusFrame(stream, false, []byte(err.Error()))
	clearWriteDeadline(stream)
	h.logf("roster-sync refused peer=%x: %v", peer, err)
	return err
}

// answer sends an ok status frame with body (bounded write).
func (h *RosterSyncHandler) answer(stream Stream, peer core.PeerID, body []byte) error {
	setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
	err := WriteStatusFrame(stream, true, body)
	clearWriteDeadline(stream)
	if err != nil {
		return fmt.Errorf("roster-sync: write response: %w", err)
	}
	return nil
}

// --- member side: fetch from the manager ---

// RosterFetch is one pulled roster: the entry to persist (Self is this
// device as the manager records it) plus the manager's revocation list.
type RosterFetch struct {
	Version uint64
	Entry   identity.RosterEntry
	Revoked []core.PeerID
	// ConnConfig is the manager's signed connection config when the
	// pull carried one (R126): nil when the manager has issued
	// none. The caller applies it to the pool (signature verified
	// there) and persists it.
	ConnConfig *SignedConnectionConfig
	// UnsignedResponse is true when the manager's pull response
	// carried no signatures (old manager): the roster was accepted
	// per the legacy trust model, not verified. The caller logs
	// the downgrade; a response with signatures present but bad
	// is never returned — it is an error, not a downgrade.
	UnsignedResponse bool
}

// dialManagerForSync dials the manager for a sync exchange: direct
// first, then via the relay pool when a direct dial fails and a pool is
// available (same fallback shape as the join path).
func dialManagerForSync(ctx context.Context, tr Transport, pool *PoolImpl, peer core.PeerID, addrs []netip.AddrPort) (Conn, error) {
	conn, err := tr.Dial(ctx, peer, addrs)
	if err == nil {
		return conn, nil
	}
	directErr := err
	// M-1 observability: count the failure by reason (see
	// dial_errors.go); the error itself is unchanged.
	RecordDialFailure(directErr)
	if pool == nil {
		return nil, fmt.Errorf("roster-sync: dial manager: %w", directErr)
	}
	relayConn, _, err := pool.DialViaAny(ctx, peer)
	if err != nil {
		RecordDialFailure(err)
		return nil, fmt.Errorf("roster-sync: dial manager: direct failed (%v) and relay fallback failed (%w)", directErr, err)
	}
	return relayConn, nil
}

// openControlStream opens a 0x01 stream and writes the kind byte and
// one op byte. The caller writes the request frame and reads the
// status frame.
func openControlStream(conn Conn, op byte) (Stream, error) {
	stream, err := conn.OpenStream(transport.StreamControl)
	if err != nil {
		return nil, fmt.Errorf("roster-sync: open control stream: %w", err)
	}
	if err := WriteKind(stream, byte(transport.StreamControl)); err != nil {
		stream.Close()
		return nil, fmt.Errorf("roster-sync: write stream kind: %w", err)
	}
	if err := writeControlOp(stream, op); err != nil {
		stream.Close()
		return nil, fmt.Errorf("roster-sync: write control op: %w", err)
	}
	return stream, nil
}

// openSyncStream opens a 0x01 stream and writes the sync op byte. The
// caller writes the request frame and reads the status frame.
func openSyncStream(conn Conn) (Stream, error) {
	return openControlStream(conn, controlOpRosterSync)
}

// FetchManagerVersions asks the manager for both versions (roster +
// connection config) in one query. An old manager refuses the
// unknown kind and the client falls back to FetchManagerVersion
// (config version 0) on a fresh connection; a dial failure is not
// retried — the manager is down, not old. R126, fix-i4-review1.
func FetchManagerVersions(ctx context.Context, tr Transport, pool *PoolImpl, peer core.PeerID, addrs []netip.AddrPort) (rosterVersion, connConfigVersion uint64, err error) {
	conn, err := dialManagerForSync(ctx, tr, pool, peer, addrs)
	if err != nil {
		return 0, 0, err
	}
	defer conn.Close()
	stream, err := openSyncStream(conn)
	if err != nil {
		return 0, 0, err
	}
	defer stream.Close()
	var req [9]byte
	req[0] = syncReqQueryVersions
	if err := WriteRawFrame(stream, req[:]); err != nil {
		return 0, 0, fmt.Errorf("roster-sync: write query-versions: %w", err)
	}
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	body, err := ReadStatusFrame(stream)
	clearReadDeadline(stream)
	if err != nil {
		// The manager refused the new kind (old manager) or the
		// exchange broke: fall back to the plain version query,
		// which reports config version 0.
		rosterVersion, qerr := FetchManagerVersion(ctx, tr, pool, peer, addrs)
		return rosterVersion, 0, qerr
	}
	if len(body) != 16 {
		return 0, 0, fmt.Errorf("roster-sync: bad query-versions response (%d bytes, want 16)", len(body))
	}
	return binary.BigEndian.Uint64(body[:8]), binary.BigEndian.Uint64(body[8:]), nil
}

// FetchManagerVersion asks the manager for its roster version (the
// cheap query that precedes a pull).
func FetchManagerVersion(ctx context.Context, tr Transport, pool *PoolImpl, peer core.PeerID, addrs []netip.AddrPort) (uint64, error) {
	conn, err := dialManagerForSync(ctx, tr, pool, peer, addrs)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	stream, err := openSyncStream(conn)
	if err != nil {
		return 0, err
	}
	defer stream.Close()
	var req [9]byte
	req[0] = syncReqQuery
	if err := WriteRawFrame(stream, req[:]); err != nil {
		return 0, fmt.Errorf("roster-sync: write query: %w", err)
	}
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	body, err := ReadStatusFrame(stream)
	clearReadDeadline(stream)
	if err != nil {
		return 0, fmt.Errorf("roster-sync: manager refused query: %w", err)
	}
	if len(body) != 8 {
		return 0, fmt.Errorf("roster-sync: bad version response (%d bytes, want 8)", len(body))
	}
	return binary.BigEndian.Uint64(body), nil
}

// FetchManagerRoster pulls the full roster from the manager.
func FetchManagerRoster(ctx context.Context, tr Transport, pool *PoolImpl, peer core.PeerID, addrs []netip.AddrPort, self core.PeerID) (*RosterFetch, error) {
	conn, err := dialManagerForSync(ctx, tr, pool, peer, addrs)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stream, err := openSyncStream(conn)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	var req [9]byte
	req[0] = syncReqPull
	if err := WriteRawFrame(stream, req[:]); err != nil {
		return nil, fmt.Errorf("roster-sync: write pull request: %w", err)
	}
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	body, err := ReadStatusFrame(stream)
	clearReadDeadline(stream)
	if err != nil {
		return nil, fmt.Errorf("roster-sync: manager refused pull: %w", err)
	}
	return parsePullResponse(body, self, peer)
}

// parsePullResponse decodes a pull body: uvarint len + JoinResponse +
// uvarint revoked-count + revoked-count x 32-byte PeerIDs.
func parsePullResponse(body []byte, self, manager core.PeerID) (*RosterFetch, error) {
	r := bytes.NewReader(body)
	respLen, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, fmt.Errorf("roster-sync: bad pull response (length): %w", err)
	}
	if respLen > uint64(len(body)) {
		return nil, fmt.Errorf("roster-sync: bad pull response (roster length %d exceeds body)", respLen)
	}
	respBytes := make([]byte, respLen)
	if _, err := io.ReadFull(r, respBytes); err != nil {
		return nil, fmt.Errorf("roster-sync: bad pull response (roster): %w", err)
	}
	var resp nexusv1.JoinResponse
	if err := proto.Unmarshal(respBytes, &resp); err != nil {
		return nil, fmt.Errorf("roster-sync: bad pull response (roster proto): %w", err)
	}
	// Verify the pull response's signatures (I4, legacy 3): same
	// rules as a join answer, except the pull has no expectation to
	// fail closed on — an unsigned response from an old manager is
	// accepted per the legacy trust model (revocation convergence
	// must not stall during the upgrade window) and reported via
	// UnsignedResponse for the caller to log; a signed-but-bad
	// response is refused here.
	unsigned := len(resp.GetRosterSignatures()) == 0 && len(resp.GetResponseSignature()) == 0
	if err := verifyJoinResponse(&resp, manager, false, false, nil); err != nil {
		return nil, fmt.Errorf("roster-sync: bad pull response: %w", err)
	}
	count, err := binary.ReadUvarint(r)
	if err != nil {
		return nil, fmt.Errorf("roster-sync: bad pull response (revoked count): %w", err)
	}
	// Bound the count by the bytes actually left: each revoked entry
	// is 32 bytes, so more entries than fit cannot be real. Without
	// this, a huge count from a damaged/malicious manager response
	// would panic (make with an out-of-range cap) or OOM the daemon.
	// Nothing is pre-allocated by count: entries are appended as
	// they are read.
	if count > uint64(r.Len())/32 {
		return nil, fmt.Errorf("roster-sync: bad pull response (revoked count %d exceeds %d remaining bytes)", count, r.Len())
	}
	revoked := make([]core.PeerID, 0, min(count, uint64(r.Len())/32))
	for i := uint64(0); i < count; i++ {
		var p core.PeerID
		if _, err := io.ReadFull(r, p[:]); err != nil {
			return nil, fmt.Errorf("roster-sync: bad pull response (revoked entry %d): %w", i, err)
		}
		revoked = append(revoked, p)
	}
	// Optional trailing section (R126): uvarint len + JSON
	// SignedConnectionConfig. Absent when the manager has issued
	// none — a pull without a config is the normal pre-R126 case
	// and parses exactly as before. A present-but-unreadable
	// section fails the pull (fail-closed: the manager's config
	// file is damaged or the wire is tampered with, and the next
	// pull retries); signature verification happens at apply time
	// in the pool, not here, so a bad signature never blocks
	// roster convergence — it is refused by the pool and logged
	// by the caller.
	var cfg *SignedConnectionConfig
	if r.Len() > 0 {
		cfgLen, err := binary.ReadUvarint(r)
		if err != nil {
			return nil, fmt.Errorf("roster-sync: bad pull response (connection config length): %w", err)
		}
		if cfgLen > uint64(r.Len()) {
			return nil, fmt.Errorf("roster-sync: bad pull response (connection config length %d exceeds %d remaining bytes)", cfgLen, r.Len())
		}
		cfgBytes := make([]byte, cfgLen)
		if _, err := io.ReadFull(r, cfgBytes); err != nil {
			return nil, fmt.Errorf("roster-sync: bad pull response (connection config): %w", err)
		}
		var parsed SignedConnectionConfig
		if err := json.Unmarshal(cfgBytes, &parsed); err != nil {
			return nil, fmt.Errorf("roster-sync: bad pull response (connection config JSON): %w", err)
		}
		cfg = &parsed
	}
	entry, err := toRosterEntry(&resp, self, manager)
	if err != nil {
		return nil, fmt.Errorf("roster-sync: bad pull response: %w", err)
	}
	entry.Manager = manager
	return &RosterFetch{Version: resp.GetRosterVersion(), Entry: *entry, Revoked: revoked, ConnConfig: cfg, UnsignedResponse: unsigned}, nil
}

// --- one-shot refresh (CLI + syncer share it) ---

// SyncResult is the outcome of one refresh attempt.
type SyncResult struct {
	// Current is true when the local roster was already at the
	// manager's version (query only, no pull).
	Current bool
	// Version is the manager's roster version after the attempt.
	Version uint64
	// Devices is the device count of the roster now held locally.
	Devices int
	// NewlyRevoked lists peers the fetched revocation list names that
	// the local list did not (empty when Current, or when nothing new
	// was revoked). The caller terminates live connections from them.
	NewlyRevoked []core.PeerID
	// ConnConfig is the signed connection config the pull carried
	// and the pool applied (R126): nil when no config was served
	// or the pulled one was not newer. The caller persists it.
	ConnConfig *SignedConnectionConfig
	// ConnConfigError records a pulled config the pool refused
	// (bad signature, not newer): the roster still applied — a
	// bad config must not block roster convergence — and the
	// caller logs this instead of persisting anything.
	ConnConfigError string
	// UnsignedResponse is true when the pull response carried no
	// signatures (old manager): the roster was accepted per the
	// legacy trust model. The caller logs the downgrade.
	UnsignedResponse bool
}

// ResolveManagerAddrs returns the manager's dial candidates: the
// local roster's entry for the manager first (it tracks the manager
// re-joining with new addresses), then the persisted record's
// addresses — including the --via address that demonstrably worked
// at join time. Both lists are merged (deduped), never shadowed: a
// stale roster entry must not hide the one address that is known to
// work, or a member could never reach the manager to announce its
// own new addresses (the :4433/:14533 deadlock — the roster lied
// about the manager AND the member's recorded fallback held the
// same lie, because managerAddrsFor preferred the roster).
func ResolveManagerAddrs(store identity.Store, rec identity.ManagerRecord) []netip.AddrPort {
	seen := map[netip.AddrPort]bool{}
	var out []netip.AddrPort
	add := func(a netip.AddrPort) {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	if roster, err := store.Roster(); err == nil {
		for _, d := range roster {
			if d.PeerID == rec.Peer {
				for _, a := range d.Addrs {
					add(a)
				}
			}
		}
	}
	for _, a := range rec.Addrs {
		add(a)
	}
	return out
}

// RefreshOnce performs one roster refresh against the manager recorded
// in the store: version query, then a pull only when the manager is
// newer, then apply. A failure returns an error and leaves the local
// roster untouched — the caller keeps the last known roster and reports
// the failure, it never silently pretends the sync happened.
//
// The caller supplies a transport (relay.Transport), the store (which
// must implement ManagerSource to name the manager and RosterApplier
// to persist the pull), an optional relay pool for fallback, and the
// local PeerID.
func RefreshOnce(ctx context.Context, tr Transport, store identity.Store, pool *PoolImpl, self core.PeerID) (SyncResult, error) {
	ms, ok := store.(ManagerSource)
	if !ok {
		return SyncResult{}, errors.New("roster-sync: this store records no manager (re-join to record it)")
	}
	rec, err := ms.Manager()
	if err != nil {
		return SyncResult{}, fmt.Errorf("roster-sync: no manager recorded: %w", err)
	}
	addrs := ResolveManagerAddrs(store, rec)
	if len(addrs) == 0 {
		return SyncResult{}, fmt.Errorf("roster-sync: manager %x has no addresses to dial", rec.Peer)
	}
	ctx, cancel := context.WithTimeout(ctx, syncAttemptTimeout)
	defer cancel()

	mgrVersion, mgrCfgVersion, err := FetchManagerVersions(ctx, tr, pool, rec.Peer, addrs)
	if err != nil {
		return SyncResult{}, err
	}
	roster, err := store.Roster()
	if err != nil {
		return SyncResult{}, fmt.Errorf("roster-sync: read local roster: %w", err)
	}
	localVersion := rosterVersion(store, roster)
	// The roster version alone cannot see a config-only change, so
	// the pull gate is the OR of both versions (R126): a config
	// issued with no roster change still pulls, applies, and
	// persists. Applying an equal-version roster is idempotent
	// (ApplySyncedRoster refuses only older versions).
	localCfgVersion := uint64(0)
	if pool != nil {
		localCfgVersion = pool.ConnectionConfig().Version
	}
	if mgrVersion <= localVersion && mgrCfgVersion <= localCfgVersion {
		return SyncResult{Current: true, Version: localVersion, Devices: len(roster)}, nil
	}

	fetch, err := FetchManagerRoster(ctx, tr, pool, rec.Peer, addrs, self)
	if err != nil {
		return SyncResult{}, err
	}
	applier, ok := store.(RosterApplier)
	if !ok {
		return SyncResult{}, errors.New("roster-sync: this store cannot apply a synced roster")
	}
	oldRevoked := revokedSet(store)
	if err := applier.ApplySyncedRoster(fetch.Entry, fetch.Revoked); err != nil {
		return SyncResult{}, fmt.Errorf("roster-sync: apply pulled roster: %w", err)
	}
	var newly []core.PeerID
	for _, p := range fetch.Revoked {
		if !oldRevoked[p] {
			newly = append(newly, p)
		}
	}
	res := SyncResult{Version: fetch.Version, Devices: len(fetch.Entry.Roster), NewlyRevoked: newly, UnsignedResponse: fetch.UnsignedResponse}
	// Apply the pulled connection config to the pool (R126): the
	// signature is verified there against the stored root public
	// key and an older version is refused. A refusal is non-fatal
	// — the roster above still applied — and is reported for the
	// caller to log instead of persisting.
	if fetch.ConnConfig != nil && pool != nil {
		if err := pool.ApplyConnectionConfig(*fetch.ConnConfig); err != nil {
			res.ConnConfigError = err.Error()
		} else {
			res.ConnConfig = fetch.ConnConfig
		}
	}
	return res, nil
}

// revokedSet reads the store's revocation list when it exposes one;
// a store without the list reports an empty set (the caller then treats
// every fetched revocation as new, which only ever over-terminates).
func revokedSet(store identity.Store) map[core.PeerID]bool {
	out := map[core.PeerID]bool{}
	if rl, ok := store.(RevocationLister); ok {
		if list, err := rl.Revoked(); err == nil {
			for _, p := range list {
				out[p] = true
			}
		}
	}
	return out
}

// --- sync status (daemon -> sync.json -> `nexus devices`) ---

// SyncStatus is the syncer's last-attempt record, written to
// ~/.nexus/sync.json by the daemon (via OnStatus) so `nexus devices`
// can show roster freshness without an IPC channel to the daemon.
// ManagerHex is the hex PeerID of the manager that was contacted (empty
// when no manager is recorded).
type SyncStatus struct {
	Version      uint64 `json:"version"`
	LastSyncUnix int64  `json:"last_sync_unix"`
	LastError    string `json:"last_error,omitempty"`
	ManagerHex   string `json:"manager_peer_id,omitempty"`
}

// --- member daemon syncer ---

// Syncer pulls the roster from the manager on start, every Interval,
// and whenever Trigger is called (manual refresh, roster notice, or a
// connection from the manager). It never fails the daemon: a failed
// attempt is logged, recorded in the status, and retried next time;
// the last known roster stays in place.
type Syncer struct {
	Transport Transport
	Store     identity.Store
	Pool      *PoolImpl
	Self      core.PeerID
	// Interval is the periodic cadence; zero means RosterSyncInterval.
	Interval time.Duration
	// Logger, if non-nil, receives one line per attempt outcome.
	Logger interface {
		Printf(format string, args ...any)
	}
	// OnRevoked, when set, is called after a successful pull that
	// newly revokes peers, so the daemon can terminate their live
	// connections (I2-TASK.md §1 (b)). It runs on the syncer's
	// goroutine and must not block long.
	OnRevoked func(peers []core.PeerID)
	// OnConnectionConfig, when set, is called after a successful
	// pull that applied a new signed connection config (R126), so
	// the daemon can persist it to connconfig.json — the file the
	// next daemon start loads before the first pull. It runs on
	// the syncer's goroutine and must not block long.
	OnConnectionConfig func(SignedConnectionConfig)
	// OnStatus, when set, is called after every attempt with the new
	// status (the daemon persists it to sync.json).
	OnStatus func(SyncStatus)
	// AdvertiseAddrs, when set, is the addresses this daemon listens
	// on (its --listen port). After a successful pull, the syncer
	// compares them with the roster's entry for this device and, when
	// they differ, announces them to the manager (op 0x09) so a
	// changed listen port converges without a re-join — the retry
	// for a daemon-start announce that found the manager down.
	// SelfKey signs the announcement; without it no announce is sent.
	AdvertiseAddrs []netip.AddrPort
	SelfKey        ed25519.PrivateKey
	// SelfDesc, when set, is this daemon's self-description
	// (version, caps, machine id — R148). maybeAnnounce sends it
	// with the addresses (op 0x0A, falling back to op 0x09 on an
	// older manager), so a version upgrade or a capability change
	// converges the same way a listen-port change does.
	SelfDesc SelfDesc

	mu        sync.Mutex
	status    SyncStatus
	triggerCh chan struct{}
	once      sync.Once
}

func (s *Syncer) logf(format string, args ...any) {
	if s.Logger != nil {
		s.Logger.Printf(format, args...)
	}
}

func (s *Syncer) interval() time.Duration {
	if s.Interval > 0 {
		return s.Interval
	}
	return RosterSyncInterval
}

func (s *Syncer) init() {
	s.once.Do(func() {
		s.triggerCh = make(chan struct{}, 1)
	})
}

// Status returns the last-attempt record.
func (s *Syncer) Status() SyncStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

// Trigger requests an immediate pull. It never blocks: concurrent
// triggers coalesce into one pending pull.
func (s *Syncer) Trigger() {
	s.init()
	select {
	case s.triggerCh <- struct{}{}:
	default:
	}
}

// Run pulls immediately, then every Interval and on every Trigger,
// until ctx ends. A manager with no recorded identity makes every
// attempt fail fast with the recorded error; Run keeps polling (a
// later re-join records the manager and the next attempt succeeds).
func (s *Syncer) Run(ctx context.Context) {
	s.init()
	s.syncOnce(ctx)
	ticker := time.NewTicker(s.interval())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.syncOnce(ctx)
		case <-s.triggerCh:
			s.syncOnce(ctx)
		}
	}
}

// SyncOnce runs one refresh attempt and records the outcome.
func (s *Syncer) SyncOnce(ctx context.Context) {
	s.init()
	s.syncOnce(ctx)
}

// isManager reports whether this device holds the root private key
// (i.e. is the network manager).
func (s *Syncer) isManager() bool {
	root, err := s.Store.Root()
	return err == nil && len(root.Private) > 0
}

func (s *Syncer) syncOnce(ctx context.Context) {
	if s.isManager() {
		// The managing device holds the root private key and has no
		// manager to pull from: syncing is not applicable, not a
		// failure. Skipping keeps the daemon log and sync.json free
		// of the "no manager recorded" false alarm on every tick
		// (legacy 21); the manager's roster is authoritative by
		// definition, so there is no status to record either.
		return
	}
	res, err := RefreshOnce(ctx, s.Transport, s.Store, s.Pool, s.Self)
	s.mu.Lock()
	if err != nil {
		s.status.LastError = err.Error()
		s.logf("roster sync failed (keeping last known roster): %v", err)
	} else {
		s.status.Version = res.Version
		s.status.LastSyncUnix = time.Now().Unix()
		s.status.LastError = ""
		if ms, ok := s.Store.(ManagerSource); ok {
			if rec, rerr := ms.Manager(); rerr == nil {
				s.status.ManagerHex = hex.EncodeToString(rec.Peer[:])
			}
		}
		if res.Current {
			s.logf("roster sync: already current at version %d", res.Version)
		} else {
			s.logf("roster sync: pulled version %d (%d devices)", res.Version, res.Devices)
		}
		if res.ConnConfig != nil {
			s.logf("roster sync: connection config v%d applied (%d relay(s) allowed, transit=%v, max-hops=%d)", res.ConnConfig.Config.Version, len(res.ConnConfig.Config.Relays), res.ConnConfig.Config.TransitAllowed, res.ConnConfig.Config.MaxHopsEffective())
		}
		if res.ConnConfigError != "" {
			s.logf("roster sync: pulled connection config refused (roster still applied): %v", res.ConnConfigError)
		}
		if res.UnsignedResponse {
			s.logf("roster sync: manager sent an unsigned roster; accepted per the legacy trust model (upgrade the manager to a build that signs responses)")
		}
	}
	st := s.status
	s.mu.Unlock()
	if s.OnStatus != nil {
		s.OnStatus(st)
	}
	if err == nil && res.ConnConfig != nil && s.OnConnectionConfig != nil {
		s.OnConnectionConfig(*res.ConnConfig)
	}
	if err == nil && len(res.NewlyRevoked) > 0 && s.OnRevoked != nil {
		s.OnRevoked(res.NewlyRevoked)
	}
	if err == nil {
		s.maybeAnnounce(ctx)
	}
}

// maybeAnnounce re-advertises this device's listen addresses (and,
// when SelfDesc is set, its self-description) to the manager when
// the freshly pulled roster still shows different ones for this
// device (see Syncer.AdvertiseAddrs). Best-effort: a failure is
// logged and retried after the next successful pull, and the manager
// device never announces (its own entry is fixed by RefreshOwnEntry
// at daemon start).
func (s *Syncer) maybeAnnounce(ctx context.Context) {
	advertiseAddrs := s.advertiseAddrs()
	if len(advertiseAddrs) == 0 || s.SelfKey == nil {
		return
	}
	if _, err := s.Store.Root(); err == nil {
		return // this device is the manager: nothing to announce
	}
	roster, err := s.Store.Roster()
	if err != nil {
		return
	}
	for _, d := range roster {
		if d.PeerID != s.Self {
			continue
		}
		// A zero SelfDesc (version "") means "addresses only": an
		// unset descriptor must not keep the entry looking stale.
		stale := !addrsEqual(d.Addrs, advertiseAddrs)
		if s.SelfDesc.Version != "" && !selfDescEqual(d, s.SelfDesc) {
			stale = true
		}
		if !stale {
			return
		}
		ms, ok := s.Store.(ManagerSource)
		if !ok {
			return
		}
		rec, err := ms.Manager()
		if err != nil {
			return
		}
		version, selfApplied, err := AnnounceSelfOrAddrs(ctx, s.Transport, s.Pool, rec.Peer, ResolveManagerAddrs(s.Store, rec), advertiseAddrs, s.SelfDesc, s.Self, s.SelfKey)
		if err != nil {
			s.logf("announce-self failed (keeping last known roster): %v", err)
			return
		}
		if selfApplied {
			s.logf("announce-self: manager updated roster to version %d", version)
		} else {
			s.logf("announce-addrs (manager predates self-announce): manager updated roster to version %d", version)
		}
		s.Trigger() // pull the corrected roster promptly
		return
	}
}

// SetAdvertiseAddrs replaces the addresses maybeAnnounce compares
// the roster against (I5-D2, M-1): the daemon recomputes its listen
// addresses periodically, and an interface address that vanished
// (DHCP change, unplugged LAN) must leave the roster instead of
// being dialed forever — the startup snapshot alone never learned
// about it. It reports whether the set changed (order-insensitive).
// It is safe to call from any goroutine; maybeAnnounce reads the
// same field under the same mutex.
func (s *Syncer) SetAdvertiseAddrs(addrs []netip.AddrPort) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if addrsEqual(s.AdvertiseAddrs, addrs) {
		return false
	}
	s.AdvertiseAddrs = append([]netip.AddrPort(nil), addrs...)
	return true
}

// advertiseAddrs snapshots the current announce addresses under the
// mutex (see SetAdvertiseAddrs).
func (s *Syncer) advertiseAddrs() []netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]netip.AddrPort(nil), s.AdvertiseAddrs...)
}

// RosterWatcher runs on the managing device only (Run returns
// immediately elsewhere). It polls the local roster version; when the
// version changes it (a) terminates live connections from newly
// revoked peers, (b) broadcasts the new version to live
// control-channel subscribers (I4, legacy 6 — the primary push path),
// and (c) best-effort dials every other member with a roster-notice
// (op 0x03) so members pull promptly instead of waiting for their
// next periodic pull — the notice is the fallback for members that
// are not subscribed. The version poll is the only way the daemon
// learns about `nexus revoke`, which edits the roster file from a
// separate process.
//
// A notice is a hint, not a guarantee: a member that is offline, or
// whose dial fails, still converges on its next periodic pull. The
// same holds for a broadcast: a subscriber that missed it
// re-subscribes with its actual local version and gets a replay.
type RosterWatcher struct {
	Transport Transport
	Store     identity.Store
	Self      core.PeerID
	// Terminate, when set, closes live connections from the given
	// peers (the daemon wires Server.TerminatePeers).
	Terminate func(peers []core.PeerID)
	// Broadcast, when set, sends the new version to live
	// control-channel subscribers (the daemon wires
	// Server.Broadcast). Nil means no subscribers are served — the
	// dial-out notice below is then the only push.
	Broadcast func(version uint64)
	// PollInterval is the version-poll cadence; zero means
	// RosterWatchInterval.
	PollInterval time.Duration
	// DialTimeout bounds one notice dial; zero means
	// RosterNotifyDialTimeout.
	DialTimeout time.Duration
	// Logger, if non-nil, receives one line per version change and
	// per failed notice.
	Logger interface {
		Printf(format string, args ...any)
	}
}

func (w *RosterWatcher) logf(format string, args ...any) {
	if w.Logger != nil {
		w.Logger.Printf(format, args...)
	}
}

func (w *RosterWatcher) pollInterval() time.Duration {
	if w.PollInterval > 0 {
		return w.PollInterval
	}
	return RosterWatchInterval
}

func (w *RosterWatcher) dialTimeout() time.Duration {
	if w.DialTimeout > 0 {
		return w.DialTimeout
	}
	return RosterNotifyDialTimeout
}

// Run watches until ctx ends. On a non-managing device it logs once and
// returns: only the manager has a roster to push.
func (w *RosterWatcher) Run(ctx context.Context) {
	if _, err := w.Store.Root(); err != nil {
		w.logf("roster watcher idle: this device is not the manager")
		return
	}
	ticker := time.NewTicker(w.pollInterval())
	defer ticker.Stop()
	lastVersion, lastRevoked := w.snapshot()
	w.logf("roster watcher started: baseline version %d", lastVersion)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		// Manager-side hygiene (I5-E2, m4): drop addresses
		// un-re-announced past StaleAddrTTL before the version
		// snapshot, so a prune bumps the version and the notice
		// below carries it to members in the same tick. A no-op
		// prune costs one roster read — the snapshot does the
		// same — and never writes.
		if pruned, err := PruneStaleAddrs(w.Store, w.Self, time.Now()); err != nil {
			w.logf("roster watcher: prune stale addresses failed: %v", err)
		} else if pruned > 0 {
			w.logf("roster watcher: pruned %d stale address(es) (un-re-announced past %v)", pruned, StaleAddrTTL)
		}
		// Liveness sweep (I5-E, F1): mark entries silent past
		// OfflineAfter offline (and revive entries heard from
		// again) before the version snapshot, so a flip bumps the
		// version and the notice below carries it to members in
		// the same tick. Transition-only writes: a steady roster
		// costs no churn.
		if changed, err := MarkStaleOffline(w.Store, w.Self, time.Now()); err != nil {
			w.logf("roster watcher: stale-offline sweep failed: %v", err)
		} else if changed > 0 {
			w.logf("roster watcher: marked %d device(s) offline/online by liveness (silent past %v)", changed, OfflineAfter)
		}
		version, revoked := w.snapshot()
		if version == lastVersion {
			continue
		}
		w.logf("roster changed: version %d -> %d", lastVersion, version)
		var newly []core.PeerID
		for p := range revoked {
			if !lastRevoked[p] {
				newly = append(newly, p)
			}
		}
		if len(newly) > 0 && w.Terminate != nil {
			w.Terminate(newly)
		}
		lastVersion, lastRevoked = version, revoked
		// Primary push: live subscribers get the version at once.
		if w.Broadcast != nil {
			w.Broadcast(version)
		}
		// Fallback push: dial-out notice for members not subscribed.
		w.notifyAll(ctx, version)
	}
}

// snapshot reads the current roster version and revocation set.
func (w *RosterWatcher) snapshot() (uint64, map[core.PeerID]bool) {
	roster, err := w.Store.Roster()
	if err != nil {
		return 0, map[core.PeerID]bool{}
	}
	return rosterVersion(w.Store, roster), revokedSet(w.Store)
}

// notifyAll dials every roster member except self and sends the
// version notice, concurrently. Each dial is bounded and best-effort:
// a failure is logged, never fatal, never retried here — the member's
// periodic pull is the backstop.
func (w *RosterWatcher) notifyAll(ctx context.Context, version uint64) {
	roster, err := w.Store.Roster()
	if err != nil {
		w.logf("roster notice: cannot read roster: %v", err)
		return
	}
	var wg sync.WaitGroup
	for _, d := range roster {
		if d.PeerID == w.Self || len(d.Addrs) == 0 {
			continue
		}
		wg.Add(1)
		go func(dev core.Device) {
			defer wg.Done()
			w.notifyOne(ctx, dev, version)
		}(d)
	}
	wg.Wait()
}

func (w *RosterWatcher) notifyOne(ctx context.Context, dev core.Device, version uint64) {
	dctx, cancel := context.WithTimeout(ctx, w.dialTimeout())
	defer cancel()
	conn, err := w.Transport.Dial(dctx, dev.PeerID, dev.Addrs)
	if err != nil {
		w.logf("roster notice to %x failed (dial): %v", dev.PeerID, err)
		return
	}
	defer conn.Close()
	stream, err := conn.OpenStream(transport.StreamControl)
	if err != nil {
		w.logf("roster notice to %x failed (open stream): %v", dev.PeerID, err)
		return
	}
	defer stream.Close()
	if err := WriteKind(stream, byte(transport.StreamControl)); err != nil {
		w.logf("roster notice to %x failed (write kind): %v", dev.PeerID, err)
		return
	}
	if err := writeControlOp(stream, controlOpRosterNotice); err != nil {
		w.logf("roster notice to %x failed (write op): %v", dev.PeerID, err)
		return
	}
	var body [8]byte
	binary.BigEndian.PutUint64(body[:], version)
	setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
	_, err = stream.Write(body[:])
	clearWriteDeadline(stream)
	if err != nil {
		w.logf("roster notice to %x failed (write version): %v", dev.PeerID, err)
		return
	}
}
