package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
)

// Address re-advertisement (I4 m5-rules, the :4433/:14533 fix).
//
// Root cause (verified live 2026-12-09): a roster entry's addresses
// are written once, at init/join time, from the --listen flag
// (default :4433), and nothing ever updates them when the daemon
// later listens on another port. The m5-rules test network was built
// with init/join at the default :4433 but daemons on :14533, so every
// cross-device dial went to :4433 — where the stale I2 daemons of a
// different network still listen — and failed with CRYPTO_ERROR wrong
// peer (or a timeout). Join itself worked because it uses the explicit
// --via address, bypassing the roster. The fix is at daemon start:
// the daemon re-advertises the port it actually listens on.
//
//   - Manager: RefreshOwnEntry rewrites the manager's own roster
//     entry (re-signed with the root key, version bumped); the
//     RosterWatcher then notifies members within 10s.
//   - Member: only the root key can re-sign a roster entry, so a
//     member announces its addresses to the manager instead (op
//     0x09 on a 0x01 control stream). The manager verifies the
//     announcement is signed by the member's own device key (the
//     PeerID IS the ed25519 public key), updates the entry and
//     re-signs it with the root key.
//
// Wire (op 0x09, after the kind byte 0x01 and the op byte, one raw
// frame; manager -> status frame: ok + 8-byte big-endian new roster
// version, or error + reason):
//
//	[32-byte PeerID][uvarint addr count]
//	[count x (uvarint len + addr string, e.g. "10.144.144.4:14533")]
//	[64-byte ed25519 signature over AnnounceSigningBytes]
//
// The frame's PeerID must equal the authenticated connection peer
// (direct dial) or the originator (relayed stream): a member can only
// ever announce for itself. The request frame is read before the
// membership/manager checks, for the same synchronous-transport
// deadlock reason as roster-sync (see RosterSyncHandler.HandleAs).

const (
	// controlOpAnnounceAddrs is the op byte for an address
	// re-advertisement on a 0x01 control stream. Renumbered from
	// 0x04 at I4 integration: 0x04 was already identify (m2).
	controlOpAnnounceAddrs byte = 0x09
)

// AnnounceSigningBytes returns the canonical bytes a member signs
// when announcing its addresses: a domain separator plus the PeerID
// and each address string, length-prefixed so no two distinct
// announcements collide.
func AnnounceSigningBytes(peer core.PeerID, addrs []netip.AddrPort) []byte {
	var b bytes.Buffer
	b.WriteString("nexus-go/announce-addrs/v1\x00")
	b.Write(peer[:])
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], uint64(len(addrs)))
	b.Write(tmp[:n])
	for _, a := range addrs {
		s := a.String()
		n := binary.PutUvarint(tmp[:], uint64(len(s)))
		b.Write(tmp[:n])
		b.WriteString(s)
	}
	return b.Bytes()
}

// addrsEqual reports whether two address lists hold the same set
// (order-insensitive). A re-advertisement that changes nothing must
// not bump the roster version.
func addrsEqual(a, b []netip.AddrPort) bool {
	if len(a) != len(b) {
		return false
	}
	set := make(map[netip.AddrPort]bool, len(a))
	for _, x := range a {
		set[x] = true
	}
	for _, x := range b {
		if !set[x] {
			return false
		}
	}
	return true
}

// addrToucher is the optional Store capability to refresh
// per-address last-seen stamps without a roster-version bump.
// *identity.FileStore implements it; the memStore test double does
// not, and callers must not depend on it — a store without it
// simply keeps the stamps from the last full entry write.
type addrToucher interface {
	TouchAddrs(peer core.PeerID, addrs []netip.AddrPort, now time.Time) error
}

// deviceToucher is the optional Store capability to refresh a roster
// entry's LastSeen stamp without a roster-version bump.
// *identity.FileStore implements it, and the memStore test double
// implements it too so handler tests exercise the touch — but callers
// must still not depend on it: a store without it simply keeps the
// LastSeen from the last full entry write, and the stale-offline
// sweep then judges that entry by its last announce.
type deviceToucher interface {
	TouchDevice(peer core.PeerID, now time.Time) error
}

// refreshAddrStamps stamps every announced address with now as
// LastSeen, preserving FirstSeen (or now for a first sight). The
// caller persists the entry (re-signed: stamps are outside the
// signature, so the signature stays valid either way).
func refreshAddrStamps(old map[netip.AddrPort]core.AddrStamp, addrs []netip.AddrPort, now time.Time) map[netip.AddrPort]core.AddrStamp {
	out := make(map[netip.AddrPort]core.AddrStamp, len(addrs))
	for _, a := range addrs {
		stamp := core.AddrStamp{FirstSeen: now, LastSeen: now}
		if s, ok := old[a]; ok {
			stamp.FirstSeen = s.FirstSeen
			if stamp.FirstSeen.IsZero() {
				stamp.FirstSeen = now
			}
		}
		out[a] = stamp
	}
	return out
}

// --- manager side ---

// AddrAnnounceHandler serves op 0x09 address announcements on the
// manager (the only device that holds the root key and can re-sign a
// roster entry). A member's daemon calls it on start — and the
// syncer re-calls it after a successful pull while the roster still
// shows stale addresses for this device — so a changed listen port
// converges without a re-join.
type AddrAnnounceHandler struct {
	Store identity.Store
	// Logger, if non-nil, receives one line per refused announcement.
	Logger interface {
		Printf(format string, args ...any)
	}
}

func (h *AddrAnnounceHandler) logf(format string, args ...any) {
	if h.Logger != nil {
		h.Logger.Printf(format, args...)
	}
}

// Handle runs one announce exchange on stream, with the peer taken
// from the QUIC connection. HandleAs takes the peer directly
// (relayed path: the connection's peer is the relay, the announcer
// is the originator).
func (h *AddrAnnounceHandler) Handle(ctx context.Context, conn Conn, stream Stream) error {
	peer, err := conn.PeerID()
	if err != nil {
		return fmt.Errorf("announce-addrs: unauthenticated peer: %w", err)
	}
	return h.HandleAs(ctx, peer, stream)
}

// HandleAs is Handle with the peer identity supplied directly.
func (h *AddrAnnounceHandler) HandleAs(ctx context.Context, peer core.PeerID, stream Stream) error {
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	frame, err := ReadRawFrame(stream)
	clearReadDeadline(stream)
	if err != nil {
		return fmt.Errorf("announce-addrs: read request: %w", err)
	}
	claimed, addrs, sig, err := parseAnnounceFrame(frame)
	if err != nil {
		return h.fail(stream, peer, err)
	}
	// A member announces only for itself: the frame's PeerID must be
	// the authenticated peer, so a member cannot rewrite another
	// device's addresses (and a stranger cannot announce at all —
	// the membership check below refuses it).
	if claimed != peer {
		return h.fail(stream, peer, errors.New("announce-addrs: frame PeerID does not match the authenticated peer"))
	}
	// Manager-only: only the root key can re-sign the entry.
	root, err := h.Store.Root()
	if err != nil {
		return h.fail(stream, peer, errors.New("announce-addrs: this device is not the manager"))
	}
	if !isAdmittedMember(h.Store, peer) {
		return h.fail(stream, peer, errors.New("announce-addrs: requester is not a roster member"))
	}
	if !ed25519.Verify(ed25519.PublicKey(peer[:]), AnnounceSigningBytes(peer, addrs), sig) {
		return h.fail(stream, peer, errors.New("announce-addrs: bad device signature"))
	}
	roster, err := h.Store.Roster()
	if err != nil {
		return h.fail(stream, peer, fmt.Errorf("announce-addrs: read roster: %w", err))
	}
	var entry *core.Device
	for i := range roster {
		if roster[i].PeerID == peer {
			entry = &roster[i]
			break
		}
	}
	if entry == nil {
		return h.fail(stream, peer, errors.New("announce-addrs: requester is not in the roster"))
	}
	version := rosterVersion(h.Store, roster)
	if addrsEqual(entry.Addrs, addrs) {
		// Nothing changed: answer the current version without a
		// write, so a restart on the same port never churns the
		// roster version. The re-announcement still proves the
		// addresses live now, so refresh their last-seen stamps
		// (no version bump: TouchAddrs is stamp-only).
		if ts, ok := h.Store.(addrToucher); ok {
			_ = ts.TouchAddrs(peer, addrs, time.Now())
		}
		// The re-announcement also proves the device itself is
		// alive now (I5-E, F1): refresh the entry's LastSeen the
		// same stamp-only way, so the stale-offline sweep does
		// not mistake a live, unchanged member for a dead one.
		if dt, ok := h.Store.(deviceToucher); ok {
			_ = dt.TouchDevice(peer, time.Now())
		}
		return h.answer(stream, peer, version)
	}
	now := time.Now()
	updated := *entry
	updated.Addrs = append([]netip.AddrPort(nil), addrs...)
	updated.AddrStamps = refreshAddrStamps(entry.AddrStamps, addrs, now)
	updated.LastSeen = now
	updated.Online = true
	sig2, err := identity.SignDevice(root, updated)
	if err != nil {
		return h.fail(stream, peer, fmt.Errorf("announce-addrs: sign updated entry: %w", err))
	}
	if err := h.Store.AddDevice(updated, sig2); err != nil {
		return h.fail(stream, peer, fmt.Errorf("announce-addrs: update roster: %w", err))
	}
	roster, _ = h.Store.Roster()
	return h.answer(stream, peer, rosterVersion(h.Store, roster))
}

// parseAnnounceFrame decodes one announce frame: 32-byte PeerID,
// uvarint address count, count x length-prefixed address strings,
// 64-byte signature. The count is bounded by the remaining bytes
// before anything is allocated (same Mj2 pattern as
// parsePullResponse).
func parseAnnounceFrame(frame []byte) (core.PeerID, []netip.AddrPort, []byte, error) {
	var peer core.PeerID
	if len(frame) < 32+1+64 {
		return peer, nil, nil, fmt.Errorf("announce-addrs: malformed frame (%d bytes, want at least 97)", len(frame))
	}
	copy(peer[:], frame[:32])
	r := bytes.NewReader(frame[32:])
	count, err := binary.ReadUvarint(r)
	if err != nil {
		return peer, nil, nil, fmt.Errorf("announce-addrs: bad frame (address count): %w", err)
	}
	// Each address costs at least 2 bytes (1 length + 1 content) plus
	// the 64-byte signature at the end.
	if count > uint64(r.Len())/2 {
		return peer, nil, nil, fmt.Errorf("announce-addrs: bad frame (address count %d exceeds %d remaining bytes)", count, r.Len())
	}
	addrs := make([]netip.AddrPort, 0, count)
	for i := uint64(0); i < count; i++ {
		n, err := binary.ReadUvarint(r)
		if err != nil {
			return peer, nil, nil, fmt.Errorf("announce-addrs: bad frame (address %d length): %w", i, err)
		}
		if n > uint64(r.Len()) {
			return peer, nil, nil, fmt.Errorf("announce-addrs: bad frame (address %d length %d exceeds %d remaining bytes)", i, n, r.Len())
		}
		raw := make([]byte, n)
		if _, err := io.ReadFull(r, raw); err != nil {
			return peer, nil, nil, fmt.Errorf("announce-addrs: bad frame (address %d): %w", i, err)
		}
		a, err := netip.ParseAddrPort(string(raw))
		if err != nil {
			return peer, nil, nil, fmt.Errorf("announce-addrs: bad frame (address %d %q is not host:port): %w", i, raw, err)
		}
		addrs = append(addrs, a)
	}
	if r.Len() != 64 {
		return peer, nil, nil, fmt.Errorf("announce-addrs: bad frame (%d trailing bytes, want a 64-byte signature)", r.Len())
	}
	sig := make([]byte, 64)
	if _, err := io.ReadFull(r, sig); err != nil {
		return peer, nil, nil, fmt.Errorf("announce-addrs: bad frame (signature): %w", err)
	}
	return peer, addrs, sig, nil
}

// fail refuses the announcement with a reason frame (bounded write,
// as in the join handler).
func (h *AddrAnnounceHandler) fail(stream Stream, peer core.PeerID, err error) error {
	setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
	_ = WriteStatusFrame(stream, false, []byte(err.Error()))
	clearWriteDeadline(stream)
	h.logf("announce-addrs refused peer=%x: %v", peer, err)
	return err
}

// answer sends an ok status frame with the 8-byte big-endian roster
// version the manager is on after the announcement.
func (h *AddrAnnounceHandler) answer(stream Stream, peer core.PeerID, version uint64) error {
	var body [8]byte
	binary.BigEndian.PutUint64(body[:], version)
	setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
	err := WriteStatusFrame(stream, true, body[:])
	clearWriteDeadline(stream)
	if err != nil {
		return fmt.Errorf("announce-addrs: write response: %w", err)
	}
	return nil
}

// --- manager self-update (daemon start) ---

// RefreshOwnEntry rewrites the managing device's own roster entry
// with the addresses its daemon actually listens on and its current
// self-description (version, caps, machine id — R148). It is the
// manager half of the daemon-start re-advertisement: init/join
// recorded the --listen flag (default :4433), and a daemon started
// on another port would otherwise leave the roster lying forever.
// An entry that already matches is left untouched (no roster-version
// churn).
// on another port would otherwise leave the roster lying forever.
//
// On a non-managing device it is a no-op (false, 0, nil): members
// announce instead (AnnounceAddrs). A missing self entry is an
// error, not a silent fabrication — the entry is written by init
// and must exist.
func RefreshOwnEntry(store identity.Store, self core.PeerID, addrs []netip.AddrPort, desc SelfDesc) (bool, uint64, error) {
	root, err := store.Root()
	if err != nil {
		return false, 0, nil // not the manager: members announce
	}
	roster, err := store.Roster()
	if err != nil {
		return false, 0, fmt.Errorf("announce-addrs: read roster: %w", err)
	}
	var entry *core.Device
	for i := range roster {
		if roster[i].PeerID == self {
			entry = &roster[i]
			break
		}
	}
	if entry == nil {
		return false, 0, fmt.Errorf("announce-addrs: own device is not in the roster")
	}
	version := rosterVersion(store, roster)
	// A zero SelfDesc (callers that predate it) means "addresses
	// only": never blank the entry's version/caps/machine with
	// empty values.
	descStale := desc.Version != "" && !selfDescEqual(*entry, desc)
	if addrsEqual(entry.Addrs, addrs) && !descStale {
		// Nothing changed: no write, no version churn — but the
		// per-minute refresh still proves these addresses live
		// now, so refresh their last-seen stamps (stamp-only, no
		// version bump).
		if ts, ok := store.(addrToucher); ok {
			_ = ts.TouchAddrs(self, addrs, time.Now())
		}
		// The refresh also proves this device itself is alive
		// now (I5-E, F1): refresh the entry's LastSeen the same
		// stamp-only way, so the stale-offline sweep never marks
		// the manager offline for standing still.
		if dt, ok := store.(deviceToucher); ok {
			_ = dt.TouchDevice(self, time.Now())
		}
		return false, version, nil
	}
	now := time.Now()
	updated := *entry
	updated.Addrs = append([]netip.AddrPort(nil), addrs...)
	updated.AddrStamps = refreshAddrStamps(entry.AddrStamps, addrs, now)
	if desc.Version != "" {
		updated.Version = desc.Version
		updated.Caps = cloneCaps(desc.Caps)
		updated.MachineID = desc.MachineID
	}
	updated.LastSeen = now
	updated.Online = true
	sig, err := identity.SignDevice(root, updated)
	if err != nil {
		return false, 0, fmt.Errorf("announce-addrs: sign updated entry: %w", err)
	}
	if err := store.AddDevice(updated, sig); err != nil {
		return false, 0, fmt.Errorf("announce-addrs: update roster: %w", err)
	}
	roster, _ = store.Roster()
	return true, rosterVersion(store, roster), nil
}

// --- member side: announce to the manager ---

// AnnounceAddrs sends this device's current listen addresses to the
// manager for re-advertisement: the manager verifies the device
// signature, updates the roster entry and re-signs it with the root
// key. managerAddrs are the dial candidates for the manager (see
// ResolveManagerAddrs); managerPeer is the manager's PeerID. The
// returned version is the manager's roster version after the
// announcement. A failure leaves the roster untouched — the caller
// logs it and retries after the next successful roster pull.
func AnnounceAddrs(ctx context.Context, tr Transport, pool *PoolImpl, managerPeer core.PeerID, managerAddrs []netip.AddrPort, addrs []netip.AddrPort, self core.PeerID, selfPriv ed25519.PrivateKey) (uint64, error) {
	if len(addrs) == 0 {
		return 0, errors.New("announce-addrs: no addresses to announce")
	}
	if selfPriv == nil {
		return 0, errors.New("announce-addrs: no device key")
	}
	ctx, cancel := context.WithTimeout(ctx, syncAttemptTimeout)
	defer cancel()
	conn, err := dialManagerForSync(ctx, tr, pool, managerPeer, managerAddrs)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	stream, err := openControlStream(conn, controlOpAnnounceAddrs)
	if err != nil {
		return 0, err
	}
	defer stream.Close()
	var frame bytes.Buffer
	frame.Write(self[:])
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], uint64(len(addrs)))
	frame.Write(tmp[:n])
	for _, a := range addrs {
		s := a.String()
		n := binary.PutUvarint(tmp[:], uint64(len(s)))
		frame.Write(tmp[:n])
		frame.WriteString(s)
	}
	sig := ed25519.Sign(selfPriv, AnnounceSigningBytes(self, addrs))
	frame.Write(sig)
	if err := WriteRawFrame(stream, frame.Bytes()); err != nil {
		return 0, fmt.Errorf("announce-addrs: write request: %w", err)
	}
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	body, err := ReadStatusFrame(stream)
	clearReadDeadline(stream)
	if err != nil {
		return 0, fmt.Errorf("announce-addrs: manager refused: %w", err)
	}
	if len(body) != 8 {
		return 0, fmt.Errorf("announce-addrs: bad version response (%d bytes, want 8)", len(body))
	}
	return binary.BigEndian.Uint64(body), nil
}

// --- self-description announce (op 0x0A, R148 + R65) ---

// controlOpAnnounceSelf is the op byte for a self-description
// announcement: addresses PLUS version, capability set and machine
// id. It extends op 0x09 (addresses only) without changing that
// frame: a member first tries 0x0A and falls back to 0x09 when the
// manager predates it (unknown op -> closed stream -> fallback, see
// AnnounceSelfOrAddrs). An old member keeps sending 0x09 and a new
// manager keeps accepting it — rolling upgrade in either direction
// degrades to "addresses only", never to a refused announce.
const controlOpAnnounceSelf byte = 0x0A

// SelfDesc is what a daemon reports about itself: its software
// version, its capability set (G02, R148 labels) and its machine id
// (R148). The manager writes these into the device's roster entry
// (re-signed with the root key) so `nexus devices` and the console
// show the live version/caps/machine instead of the values recorded
// at join time.
type SelfDesc struct {
	Version   string
	Caps      map[string]string
	MachineID string
}

// selfDescEqual reports whether the roster entry already carries
// this self-description (no write, no roster-version bump when it
// does — same no-churn rule as addrsEqual).
func selfDescEqual(d core.Device, desc SelfDesc) bool {
	if d.Version != desc.Version || d.MachineID != desc.MachineID {
		return false
	}
	if len(d.Caps) != len(desc.Caps) {
		return false
	}
	for k, v := range desc.Caps {
		if d.Caps[k] != v {
			return false
		}
	}
	return true
}

// AnnounceSelfSigningBytes returns the canonical bytes a member
// signs when announcing its self-description: the v1 domain
// separator plus PeerID, addresses, version, machine id and caps
// (sorted by key), each length-prefixed. The signature covers the
// machine id, so the manager only ever writes a machine id the
// device itself attested to.
func AnnounceSelfSigningBytes(peer core.PeerID, addrs []netip.AddrPort, desc SelfDesc) []byte {
	var b bytes.Buffer
	b.WriteString("nexus-go/announce-self/v1\x00")
	b.Write(peer[:])
	var tmp [binary.MaxVarintLen64]byte
	writeUvarint := func(n uint64) {
		m := binary.PutUvarint(tmp[:], n)
		b.Write(tmp[:m])
	}
	writeUvarint(uint64(len(addrs)))
	for _, a := range addrs {
		s := a.String()
		writeUvarint(uint64(len(s)))
		b.WriteString(s)
	}
	writeLenString(&b, desc.Version)
	writeLenString(&b, desc.MachineID)
	keys := make([]string, 0, len(desc.Caps))
	for k := range desc.Caps {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	writeUvarint(uint64(len(keys)))
	for _, k := range keys {
		writeLenString(&b, k)
		writeLenString(&b, desc.Caps[k])
	}
	return b.Bytes()
}

func writeLenString(b *bytes.Buffer, s string) {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], uint64(len(s)))
	b.Write(tmp[:n])
	b.WriteString(s)
}

// SelfAnnounceHandler serves op 0x0A self-description announcements
// on the manager. It mirrors AddrAnnounceHandler: same membership
// and self-only checks, same status-frame answer, plus the
// version/caps/machine-id update.
type SelfAnnounceHandler struct {
	Store  identity.Store
	Logger interface {
		Printf(format string, args ...any)
	}
}

func (h *SelfAnnounceHandler) logf(format string, args ...any) {
	if h.Logger != nil {
		h.Logger.Printf(format, args...)
	}
}

// Handle runs one self-announce exchange on stream, with the peer
// taken from the QUIC connection. HandleAs takes the peer directly
// (relayed path).
func (h *SelfAnnounceHandler) Handle(ctx context.Context, conn Conn, stream Stream) error {
	peer, err := conn.PeerID()
	if err != nil {
		return fmt.Errorf("announce-self: unauthenticated peer: %w", err)
	}
	return h.HandleAs(ctx, peer, stream)
}

// HandleAs is Handle with the peer identity supplied directly.
func (h *SelfAnnounceHandler) HandleAs(ctx context.Context, peer core.PeerID, stream Stream) error {
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	frame, err := ReadRawFrame(stream)
	clearReadDeadline(stream)
	if err != nil {
		return fmt.Errorf("announce-self: read request: %w", err)
	}
	claimed, addrs, desc, sig, err := parseAnnounceSelfFrame(frame)
	if err != nil {
		return h.fail(stream, peer, err)
	}
	if claimed != peer {
		return h.fail(stream, peer, errors.New("announce-self: frame PeerID does not match the authenticated peer"))
	}
	root, err := h.Store.Root()
	if err != nil {
		return h.fail(stream, peer, errors.New("announce-self: this device is not the manager"))
	}
	if !isAdmittedMember(h.Store, peer) {
		return h.fail(stream, peer, errors.New("announce-self: requester is not a roster member"))
	}
	if !ed25519.Verify(ed25519.PublicKey(peer[:]), AnnounceSelfSigningBytes(peer, addrs, desc), sig) {
		return h.fail(stream, peer, errors.New("announce-self: bad device signature"))
	}
	roster, err := h.Store.Roster()
	if err != nil {
		return h.fail(stream, peer, fmt.Errorf("announce-self: read roster: %w", err))
	}
	var entry *core.Device
	for i := range roster {
		if roster[i].PeerID == peer {
			entry = &roster[i]
			break
		}
	}
	if entry == nil {
		return h.fail(stream, peer, errors.New("announce-self: requester is not in the roster"))
	}
	version := rosterVersion(h.Store, roster)
	// An empty version in the frame means "addresses only": never
	// blank the entry's version/caps/machine with empty values.
	descStale := desc.Version != "" && !selfDescEqual(*entry, desc)
	if addrsEqual(entry.Addrs, addrs) && !descStale {
		// An unchanged self-announcement still proves the device
		// is alive now (I5-E, F1): refresh the entry's LastSeen,
		// stamp-only, like the addresses-only handler does.
		if dt, ok := h.Store.(deviceToucher); ok {
			_ = dt.TouchDevice(peer, time.Now())
		}
		return h.answer(stream, peer, version)
	}
	updated := *entry
	updated.Addrs = append([]netip.AddrPort(nil), addrs...)
	if desc.Version != "" {
		updated.Version = desc.Version
		updated.Caps = cloneCaps(desc.Caps)
		updated.MachineID = desc.MachineID
	}
	updated.LastSeen = time.Now()
	updated.Online = true
	sig2, err := identity.SignDevice(root, updated)
	if err != nil {
		return h.fail(stream, peer, fmt.Errorf("announce-self: sign updated entry: %w", err))
	}
	if err := h.Store.AddDevice(updated, sig2); err != nil {
		return h.fail(stream, peer, fmt.Errorf("announce-self: update roster: %w", err))
	}
	roster, _ = h.Store.Roster()
	return h.answer(stream, peer, rosterVersion(h.Store, roster))
}

func cloneCaps(caps map[string]string) map[string]string {
	if caps == nil {
		return nil
	}
	out := make(map[string]string, len(caps))
	for k, v := range caps {
		out[k] = v
	}
	return out
}

// parseAnnounceSelfFrame decodes one self-announce frame: the v1
// announce layout (PeerID, addresses, signature position) extended
// with version, machine id and caps between the addresses and the
// signature. Counts are bounded by the remaining bytes before
// anything is allocated (same pattern as parseAnnounceFrame).
func parseAnnounceSelfFrame(frame []byte) (peer core.PeerID, addrs []netip.AddrPort, desc SelfDesc, sig []byte, err error) {
	if len(frame) < 32+1+64 {
		return peer, nil, desc, nil, fmt.Errorf("announce-self: malformed frame (%d bytes, want at least 97)", len(frame))
	}
	copy(peer[:], frame[:32])
	r := bytes.NewReader(frame[32:])
	readLenStr := func(what string) (string, error) {
		n, err := binary.ReadUvarint(r)
		if err != nil {
			return "", fmt.Errorf("announce-self: bad frame (%s length): %w", what, err)
		}
		if n > uint64(r.Len()) {
			return "", fmt.Errorf("announce-self: bad frame (%s length %d exceeds %d remaining bytes)", what, n, r.Len())
		}
		raw := make([]byte, n)
		if _, err := io.ReadFull(r, raw); err != nil {
			return "", fmt.Errorf("announce-self: bad frame (%s): %w", what, err)
		}
		return string(raw), nil
	}
	count, err := binary.ReadUvarint(r)
	if err != nil {
		return peer, nil, desc, nil, fmt.Errorf("announce-self: bad frame (address count): %w", err)
	}
	if count > uint64(r.Len())/2 {
		return peer, nil, desc, nil, fmt.Errorf("announce-self: bad frame (address count %d exceeds %d remaining bytes)", count, r.Len())
	}
	addrs = make([]netip.AddrPort, 0, count)
	for i := uint64(0); i < count; i++ {
		s, err := readLenStr(fmt.Sprintf("address %d", i))
		if err != nil {
			return peer, nil, desc, nil, err
		}
		a, err := netip.ParseAddrPort(s)
		if err != nil {
			return peer, nil, desc, nil, fmt.Errorf("announce-self: bad frame (address %d %q is not host:port): %w", i, s, err)
		}
		addrs = append(addrs, a)
	}
	if desc.Version, err = readLenStr("version"); err != nil {
		return peer, nil, desc, nil, err
	}
	if desc.MachineID, err = readLenStr("machine id"); err != nil {
		return peer, nil, desc, nil, err
	}
	capCount, err := binary.ReadUvarint(r)
	if err != nil {
		return peer, nil, desc, nil, fmt.Errorf("announce-self: bad frame (capability count): %w", err)
	}
	// Each capability costs at least 4 bytes (two lengths + two
	// values, one of which may be empty) plus the 64-byte signature.
	if capCount > uint64(r.Len())/4 {
		return peer, nil, desc, nil, fmt.Errorf("announce-self: bad frame (capability count %d exceeds %d remaining bytes)", capCount, r.Len())
	}
	desc.Caps = make(map[string]string, capCount)
	for i := uint64(0); i < capCount; i++ {
		k, err := readLenStr(fmt.Sprintf("capability %d key", i))
		if err != nil {
			return peer, nil, desc, nil, err
		}
		v, err := readLenStr(fmt.Sprintf("capability %d value", i))
		if err != nil {
			return peer, nil, desc, nil, err
		}
		desc.Caps[k] = v
	}
	if r.Len() != 64 {
		return peer, nil, desc, nil, fmt.Errorf("announce-self: bad frame (%d trailing bytes, want a 64-byte signature)", r.Len())
	}
	sig = make([]byte, 64)
	if _, err := io.ReadFull(r, sig); err != nil {
		return peer, nil, desc, nil, fmt.Errorf("announce-self: bad frame (signature): %w", err)
	}
	return peer, addrs, desc, sig, nil
}

func (h *SelfAnnounceHandler) fail(stream Stream, peer core.PeerID, err error) error {
	setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
	_ = WriteStatusFrame(stream, false, []byte(err.Error()))
	clearWriteDeadline(stream)
	h.logf("announce-self refused peer=%x: %v", peer, err)
	return err
}

func (h *SelfAnnounceHandler) answer(stream Stream, peer core.PeerID, version uint64) error {
	var body [8]byte
	binary.BigEndian.PutUint64(body[:], version)
	setWriteDeadline(stream, time.Now().Add(joinWriteTimeout))
	err := WriteStatusFrame(stream, true, body[:])
	clearWriteDeadline(stream)
	if err != nil {
		return fmt.Errorf("announce-self: write response: %w", err)
	}
	return nil
}

// AnnounceSelf sends this device's self-description to the manager
// (op 0x0A). Same contract as AnnounceAddrs: the returned version is
// the manager's roster version after the announcement; a failure
// leaves the roster untouched.
func AnnounceSelf(ctx context.Context, tr Transport, pool *PoolImpl, managerPeer core.PeerID, managerAddrs []netip.AddrPort, addrs []netip.AddrPort, desc SelfDesc, self core.PeerID, selfPriv ed25519.PrivateKey) (uint64, error) {
	if len(addrs) == 0 {
		return 0, errors.New("announce-self: no addresses to announce")
	}
	if selfPriv == nil {
		return 0, errors.New("announce-self: no device key")
	}
	ctx, cancel := context.WithTimeout(ctx, syncAttemptTimeout)
	defer cancel()
	conn, err := dialManagerForSync(ctx, tr, pool, managerPeer, managerAddrs)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	stream, err := openControlStream(conn, controlOpAnnounceSelf)
	if err != nil {
		return 0, err
	}
	defer stream.Close()
	var frame bytes.Buffer
	frame.Write(self[:])
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], uint64(len(addrs)))
	frame.Write(tmp[:n])
	for _, a := range addrs {
		s := a.String()
		n := binary.PutUvarint(tmp[:], uint64(len(s)))
		frame.Write(tmp[:n])
		frame.WriteString(s)
	}
	writeLenString(&frame, desc.Version)
	writeLenString(&frame, desc.MachineID)
	keys := make([]string, 0, len(desc.Caps))
	for k := range desc.Caps {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	n = binary.PutUvarint(tmp[:], uint64(len(keys)))
	frame.Write(tmp[:n])
	for _, k := range keys {
		writeLenString(&frame, k)
		writeLenString(&frame, desc.Caps[k])
	}
	sig := ed25519.Sign(selfPriv, AnnounceSelfSigningBytes(self, addrs, desc))
	frame.Write(sig)
	if err := WriteRawFrame(stream, frame.Bytes()); err != nil {
		return 0, fmt.Errorf("announce-self: write request: %w", err)
	}
	setReadDeadline(stream, time.Now().Add(joinReadTimeout))
	body, err := ReadStatusFrame(stream)
	clearReadDeadline(stream)
	if err != nil {
		return 0, fmt.Errorf("announce-self: manager refused: %w", err)
	}
	if len(body) != 8 {
		return 0, fmt.Errorf("announce-self: bad version response (%d bytes, want 8)", len(body))
	}
	return binary.BigEndian.Uint64(body), nil
}

// AnnounceSelfOrAddrs announces the self-description, falling back
// to the addresses-only announce when the manager predates op 0x0A
// (R65 downgrade: the roster still converges on addresses; the
// version/caps/machine update waits until the manager upgrades).
// The second return value reports whether the self-description
// landed (false on the fallback path).
func AnnounceSelfOrAddrs(ctx context.Context, tr Transport, pool *PoolImpl, managerPeer core.PeerID, managerAddrs []netip.AddrPort, addrs []netip.AddrPort, desc SelfDesc, self core.PeerID, selfPriv ed25519.PrivateKey) (uint64, bool, error) {
	version, err := AnnounceSelf(ctx, tr, pool, managerPeer, managerAddrs, addrs, desc, self, selfPriv)
	if err == nil {
		return version, true, nil
	}
	selfErr := err
	version, err = AnnounceAddrs(ctx, tr, pool, managerPeer, managerAddrs, addrs, self, selfPriv)
	if err != nil {
		return 0, false, fmt.Errorf("announce-self failed (%v) and addresses-only fallback failed: %w", selfErr, err)
	}
	return version, false, nil
}
