// FileStore is the file-backed implementation of the frozen Store
// interface (DESIGN M2, R00/R01/R129).
//
// Layout under the state directory (DefaultDir: $NEXUS_HOME, else
// ~/.nexus):
//
//	identity.key    ed25519 seed (32 bytes), 0600. Created on first open.
//	root.json       root public key; private seed only on the managing
//	                device; root generation counter. 0600.
//	roster.json     {version, devices, revoked peer IDs}. 0644.
//	joincodes.json  issued join-code records (sha256 of the code, expiry,
//	                used/revoked). 0600. Only the hash is stored: a stolen
//	                copy of this file does not yield a usable code.
//
// All writes go through a temp file in the same directory followed by an
// atomic rename, so a crash mid-write never leaves a half-written state
// file behind. Secrets (private keys, recovery shares) are never written
// anywhere except the files above, and never logged.
package identity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/platform"
)

// versionString is the software version recorded on roster entries this
// build creates. It is informational only; wire compatibility is decided
// by capability negotiation (G02), not by this string.
const versionString = "0.1.0"

// Errors returned by the file store.
var (
	// ErrNoRoot is returned when the store holds no root key at all
	// (the device has never joined a network nor created one).
	ErrNoRoot = errors.New("identity: no root key in this store")
	// ErrBadRosterSignature is returned by AddDevice when the supplied
	// signature does not verify against the root public key.
	ErrBadRosterSignature = errors.New("identity: device signature does not verify against the root key")
	// ErrDeviceRevoked is returned when a revoked PeerID is (re-)added
	// to the roster.
	ErrDeviceRevoked = errors.New("identity: peer is revoked")
	// ErrNotInRoster is returned when an operation names a peer that is
	// not in the roster.
	ErrNotInRoster = errors.New("identity: peer not in roster")
	// ErrStaleEntry is returned by the compare-and-swap roster writes
	// (FlipOnlineIfStale, PruneAddrsIfStale) when the entry changed
	// since the caller read it: either the decision inputs moved
	// (a heartbeat refreshed LastSeen, an announce refreshed a
	// stamp) or the signed fields moved (a re-announce changed the
	// addresses), so the caller's signature no longer covers the
	// entry that would be written. It is not a failure: the caller
	// re-reads and re-decides (usually a no-op next tick), and must
	// never retry the same stale write.
	ErrStaleEntry = errors.New("identity: roster entry changed since it was read; re-read and retry")
)

// rootFile is the on-disk form of the root key. Private holds the ed25519
// seed and is present only on the managing device.
type rootFile struct {
	Public     []byte `json:"public"` // ed25519 public key, 32 bytes
	Private    []byte `json:"private,omitempty"`
	Generation uint64 `json:"generation"`
}

// rosterFile is the on-disk form of the roster. Version increments on
// every membership change (R126); revoked PeerIDs are kept so a revoked
// device can never be re-added, even by a replayed signed entry.
type rosterFile struct {
	Version uint64        `json:"version"`
	Devices []core.Device `json:"devices"`
	Revoked []string      `json:"revoked"` // hex-encoded PeerIDs
}

// FileStore persists identity, root key, roster and join codes in files.
type FileStore struct {
	dir string
	mu  sync.Mutex

	selfID  core.PeerID
	selfKey ed25519.PrivateKey
}

// DefaultDir returns the state directory: $NEXUS_HOME when set, else
// ~/.nexus. Tests must set NEXUS_HOME to a temp dir.
func DefaultDir() (string, error) {
	if d := os.Getenv("NEXUS_HOME"); d != "" {
		return d, nil
	}
	return platform.DaemonHomeDir()
}

// Open opens (creating if needed) the store in dir. It ensures the local
// identity key exists, so Self never has to do I/O and the frozen
// Self() signature (no error return) stays honest.
func Open(dir string) (*FileStore, error) {
	if dir == "" {
		return nil, errors.New("identity: empty store directory")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("identity: cannot create store directory: %w", err)
	}
	s := &FileStore{dir: dir}
	id, key, err := s.loadOrCreateSelf()
	if err != nil {
		return nil, err
	}
	s.selfID, s.selfKey = id, key
	return s, nil
}

// DefaultStore opens the store in DefaultDir.
func DefaultStore() (*FileStore, error) {
	dir, err := DefaultDir()
	if err != nil {
		return nil, err
	}
	return Open(dir)
}

// Dir returns the store directory.
func (s *FileStore) Dir() string { return s.dir }

// Self returns the local identity. The key is loaded (or created) once
// by Open, so this never touches the disk.
func (s *FileStore) Self() (core.PeerID, ed25519.PrivateKey) {
	return s.selfID, s.selfKey
}

func (s *FileStore) loadOrCreateSelf() (core.PeerID, ed25519.PrivateKey, error) {
	path := filepath.Join(s.dir, "identity.key")
	seed, err := os.ReadFile(path)
	switch {
	case err == nil:
		if len(seed) != ed25519.SeedSize {
			return core.PeerID{}, nil, fmt.Errorf("identity: %s is corrupt (want %d bytes, got %d)", path, ed25519.SeedSize, len(seed))
		}
		priv := ed25519.NewKeyFromSeed(seed)
		var id core.PeerID
		copy(id[:], priv.Public().(ed25519.PublicKey))
		return id, priv, nil
	case errors.Is(err, os.ErrNotExist):
		id, priv, err := GenerateKey()
		if err != nil {
			return core.PeerID{}, nil, err
		}
		if err := writeFileAtomic(path, priv.Seed(), 0o600); err != nil {
			return core.PeerID{}, nil, err
		}
		return id, priv, nil
	default:
		return core.PeerID{}, nil, fmt.Errorf("identity: cannot read %s: %w", path, err)
	}
}

// Root returns the network root key. Only the managing device holds the
// private half; every other device gets ErrNotManagingDevice (use
// RootPublic to verify signatures on a non-managing device).
func (s *FileStore) Root() (RootKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rf, err := s.loadRootLocked()
	if err != nil {
		return RootKey{}, err
	}
	if len(rf.Private) == 0 {
		return RootKey{}, ErrNotManagingDevice
	}
	return RootKey{
		Public:  ed25519.PublicKey(append([]byte(nil), rf.Public...)),
		Private: ed25519.NewKeyFromSeed(rf.Private),
	}, nil
}

// RootPublic returns the root public key (present on every member device).
func (s *FileStore) RootPublic() (ed25519.PublicKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rf, err := s.loadRootLocked()
	if err != nil {
		return nil, err
	}
	return ed25519.PublicKey(append([]byte(nil), rf.Public...)), nil
}

// RootGeneration returns the current root generation counter (1 at
// creation, +1 on every rotation). Zero means no root is stored yet.
func (s *FileStore) RootGeneration() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rf, err := s.loadRootLocked()
	if err != nil {
		if errors.Is(err, ErrNoRoot) {
			return 0, nil
		}
		return 0, err
	}
	return rf.Generation, nil
}

// Roster returns the roster, sorted by PeerID for stable output.
func (s *FileStore) Roster() ([]core.Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rf, err := s.loadRosterLocked()
	if err != nil {
		return nil, err
	}
	out := append([]core.Device(nil), rf.Devices...)
	sort.Slice(out, func(i, j int) bool {
		return bytes.Compare(out[i].PeerID[:], out[j].PeerID[:]) < 0
	})
	return out, nil
}

// RosterVersion returns the roster version counter (R126).
func (s *FileStore) RosterVersion() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rf, err := s.loadRosterLocked()
	if err != nil {
		return 0, err
	}
	return rf.Version, nil
}

// AddDevice verifies the root signature over the device entry and then
// adds (or updates) the device in the roster. A revoked PeerID is never
// re-added, even with a valid signature.
func (s *FileStore) AddDevice(d core.Device, sig []byte) error {
	if d.PeerID == (core.PeerID{}) {
		return errors.New("identity: device has a zero PeerID")
	}
	if d.Name == "" {
		return errors.New("identity: device has an empty name")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rf, err := s.loadRosterLocked()
	if err != nil {
		return err
	}
	if rf.isRevoked(d.PeerID) {
		return ErrDeviceRevoked
	}
	root, err := s.loadRootLocked()
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(root.Public), DeviceSigningBytes(d), sig) {
		return ErrBadRosterSignature
	}
	found := false
	for i := range rf.Devices {
		if rf.Devices[i].PeerID == d.PeerID {
			// Preserve per-address timestamps (I5-E2, m4):
			// stamps live outside the signature, so a synced
			// copy of an entry may carry none (or stale ones) —
			// a re-add must never wipe the manager's own record
			// of when an address was last seen. mergeAddrStamps
			// keeps the older FirstSeen and the newer LastSeen
			// per address, stamps first sight with now, and
			// drops stamps for addresses no longer listed.
			d.AddrStamps = mergeAddrStamps(rf.Devices[i].AddrStamps, d.AddrStamps, d.Addrs, time.Now())
			rf.Devices[i] = d
			found = true
		}
	}
	if !found {
		d.AddrStamps = mergeAddrStamps(nil, d.AddrStamps, d.Addrs, time.Now())
		rf.Devices = append(rf.Devices, d)
	}
	rf.Version++
	return s.saveRosterLocked(rf)
}

// FlipOnlineIfStale is the compare-and-swap behind the stale-offline
// sweep (I5-E, F1; review M-E1). It flips peer's Online flag to the
// value its CURRENT LastSeen implies, and only then: the read, the
// staleness re-check and the write all happen under s.mu, so a
// heartbeat (TouchDevice) landing between the sweep's Roster() read
// and this write cannot be clobbered — the race that made the sweep
// mark a live member offline for ~5 minutes.
//
// The caller supplies sig, the root signature over the entry as it
// read it (Online already flipped). Online and LastSeen live outside
// the signature, so the signature verifies against the stored entry
// exactly when the signed fields (name, version, addresses,
// capabilities) are unchanged; a re-announce that moved them makes
// verification fail and the call returns ErrStaleEntry. A caller
// that gets ErrStaleEntry re-reads and re-decides (next tick is
// soon enough: the sweep runs every 10 seconds).
//
// It returns (false, nil) when the stored entry already has the
// implied Online value — including when a heartbeat arrived after
// the caller's read — and (true, nil) when it flipped the flag (the
// roster version bumps, like AddDevice). Unknown peers fail with
// ErrNotInRoster.
func (s *FileStore) FlipOnlineIfStale(peer core.PeerID, now time.Time, offlineAfter time.Duration, sig []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rf, err := s.loadRosterLocked()
	if err != nil {
		return false, err
	}
	for i := range rf.Devices {
		if rf.Devices[i].PeerID != peer {
			continue
		}
		d := rf.Devices[i]
		wantOnline := now.Sub(d.LastSeen) <= offlineAfter
		if wantOnline == d.Online {
			return false, nil
		}
		d.Online = wantOnline
		root, err := s.loadRootLocked()
		if err != nil {
			return false, err
		}
		if !ed25519.Verify(ed25519.PublicKey(root.Public), DeviceSigningBytes(d), sig) {
			return false, ErrStaleEntry
		}
		rf.Devices[i] = d
		rf.Version++
		return true, s.saveRosterLocked(rf)
	}
	return false, ErrNotInRoster
}

// PruneAddrsIfStale is the compare-and-swap behind the address
// pruning (I5-E2, m4; review M-E1, same shape as FlipOnlineIfStale).
// It drops, from peer's entry, the addresses un-re-announced within
// ttl — re-decided from the STORED stamps under s.mu, so an announce
// that refreshed a stamp between the sweep's Roster() read and this
// write cannot have its address dropped. The caller supplies sig,
// the root signature over the entry as it read it (addresses already
// pruned); a re-announce that moved the signed fields makes
// verification fail and the call returns ErrStaleEntry.
//
// It returns (0, nil) when nothing is stale (including when the
// entry was re-announced after the caller's read), otherwise the
// number of addresses dropped (the roster version bumps, like
// AddDevice). Unknown peers fail with ErrNotInRoster.
func (s *FileStore) PruneAddrsIfStale(peer core.PeerID, now time.Time, ttl time.Duration, sig []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rf, err := s.loadRosterLocked()
	if err != nil {
		return 0, err
	}
	for i := range rf.Devices {
		if rf.Devices[i].PeerID != peer {
			continue
		}
		d := rf.Devices[i]
		kept, keptStamps, pruned := SplitStaleAddrs(d, now.Add(-ttl))
		if pruned == 0 {
			return 0, nil
		}
		updated := d
		updated.Addrs = kept
		updated.AddrStamps = keptStamps
		root, err := s.loadRootLocked()
		if err != nil {
			return 0, err
		}
		if !ed25519.Verify(ed25519.PublicKey(root.Public), DeviceSigningBytes(updated), sig) {
			return 0, ErrStaleEntry
		}
		rf.Devices[i] = updated
		rf.Version++
		return pruned, s.saveRosterLocked(rf)
	}
	return 0, ErrNotInRoster
}

// SplitStaleAddrs partitions d's addresses at cutoff: an address is
// kept when its stamp (or the entry LastSeen for an unstamped
// address, the pre-m4 rule) is after the cutoff. It returns the kept
// addresses, their stamps, and the pruned count. Pure: no I/O, shared
// by the relay sweep (which signs the pruned entry) and the store
// CAS (which re-decides under the lock), so the two can never drift
// apart on what "stale" means.
func SplitStaleAddrs(d core.Device, cutoff time.Time) (kept []netip.AddrPort, keptStamps map[netip.AddrPort]core.AddrStamp, pruned int) {
	kept = make([]netip.AddrPort, 0, len(d.Addrs))
	keptStamps = make(map[netip.AddrPort]core.AddrStamp, len(d.Addrs))
	for _, a := range d.Addrs {
		lastSeen := d.LastSeen
		if stamp, ok := d.AddrStamps[a]; ok && !stamp.LastSeen.IsZero() {
			lastSeen = stamp.LastSeen
		}
		if lastSeen.After(cutoff) {
			kept = append(kept, a)
			if stamp, ok := d.AddrStamps[a]; ok {
				keptStamps[a] = stamp
			}
			continue
		}
		pruned++
	}
	return kept, keptStamps, pruned
}

// mergeAddrStamps returns the stamps for addrs, merging an existing
// record (old) with an incoming one: per address the older FirstSeen
// and the newer LastSeen win; an address with no stamp at all is
// stamped now (first sight). Addresses not in addrs are dropped.
// A zero time on either side means "no record" and loses to a real
// timestamp.
func mergeAddrStamps(old, incoming map[netip.AddrPort]core.AddrStamp, addrs []netip.AddrPort, now time.Time) map[netip.AddrPort]core.AddrStamp {
	out := make(map[netip.AddrPort]core.AddrStamp, len(addrs))
	for _, a := range addrs {
		var stamp core.AddrStamp
		if s, ok := old[a]; ok {
			stamp = s
		}
		if s, ok := incoming[a]; ok {
			if stamp.FirstSeen.IsZero() || (!s.FirstSeen.IsZero() && s.FirstSeen.Before(stamp.FirstSeen)) {
				stamp.FirstSeen = s.FirstSeen
			}
			if s.LastSeen.After(stamp.LastSeen) {
				stamp.LastSeen = s.LastSeen
			}
		}
		// Fill a half-missing pair from its other half; a wholly
		// missing stamp is first sight, stamped now.
		if stamp.FirstSeen.IsZero() {
			stamp.FirstSeen = stamp.LastSeen
		}
		if stamp.LastSeen.IsZero() {
			stamp.LastSeen = stamp.FirstSeen
		}
		if stamp.FirstSeen.IsZero() {
			stamp = core.AddrStamp{FirstSeen: now, LastSeen: now}
		}
		out[a] = stamp
	}
	return out
}

// TouchAddrs refreshes the last-seen stamp of each listed address
// for peer, stamping first sight with now. It does NOT bump the
// roster version and does not re-sign: timestamps are outside the
// signature and are manager-local knowledge, so a stamp-only
// refresh (the announce no-change path, the manager's own
// per-minute refresh) must not churn the roster version for the
// whole network. Unknown peers fail with ErrNotInRoster; addresses
// not in the entry's Addrs list are skipped, never stamped —
// stamping one would leave an orphan stamp that survives until the
// next full entry write drops it (review m-E2).
func (s *FileStore) TouchAddrs(peer core.PeerID, addrs []netip.AddrPort, now time.Time) error {
	if len(addrs) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rf, err := s.loadRosterLocked()
	if err != nil {
		return err
	}
	for i := range rf.Devices {
		if rf.Devices[i].PeerID != peer {
			continue
		}
		stamps := rf.Devices[i].AddrStamps
		if stamps == nil {
			stamps = make(map[netip.AddrPort]core.AddrStamp, len(addrs))
		}
		changed := false
		for _, a := range addrs {
			// Unlisted address: not a stamp to refresh, skip
			// it rather than minting an orphan (review m-E2).
			listed := false
			for _, listedAddr := range rf.Devices[i].Addrs {
				if listedAddr == a {
					listed = true
					break
				}
			}
			if !listed {
				continue
			}
			stamp, ok := stamps[a]
			if !ok {
				stamps[a] = core.AddrStamp{FirstSeen: now, LastSeen: now}
				changed = true
				continue
			}
			if stamp.LastSeen.Before(now) {
				stamp.LastSeen = now
				stamps[a] = stamp
				changed = true
			}
		}
		if !changed {
			return nil
		}
		rf.Devices[i].AddrStamps = stamps
		return s.saveRosterLocked(rf)
	}
	return ErrNotInRoster
}

// TouchDevice refreshes a roster entry's LastSeen stamp (I5-E, F1).
// Like TouchAddrs it does NOT bump the roster version and does not
// re-sign: LastSeen lives outside the root signature (see
// DeviceSigningBytes), so a liveness-only refresh must not churn
// the roster version for the whole network. It is the write side of
// the liveness signal the stale-offline sweep reads: a member that
// reaches the manager (version query, pull, announce) proves it is
// alive now, and the manager records that here. Unknown peers fail
// with ErrNotInRoster; a stamp older than now is never moved
// backwards.
func (s *FileStore) TouchDevice(peer core.PeerID, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rf, err := s.loadRosterLocked()
	if err != nil {
		return err
	}
	for i := range rf.Devices {
		if rf.Devices[i].PeerID != peer {
			continue
		}
		if !rf.Devices[i].LastSeen.Before(now) {
			return nil
		}
		rf.Devices[i].LastSeen = now
		return s.saveRosterLocked(rf)
	}
	return ErrNotInRoster
}

// Revoke removes the peer from the roster (if present) and records the
// PeerID in the revocation list. Revoking an unknown peer still records
// it, so a later signed entry for that peer is refused. After this call
// IsRevoked reports true. What takes effect immediately: roster removal,
// relay refusal, and refusal to re-add the peer. What does NOT yet take
// effect: the connection layer (QUIC handshake) does not check
// revocation, so a revoked device's existing certificate is still
// accepted at dial time — that check is an I4 follow-up item, not part
// of this call.
func (s *FileStore) Revoke(peer core.PeerID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rf, err := s.loadRosterLocked()
	if err != nil {
		return err
	}
	kept := rf.Devices[:0]
	for _, d := range rf.Devices {
		if d.PeerID != peer {
			kept = append(kept, d)
		}
	}
	rf.Devices = kept
	if !rf.isRevoked(peer) {
		rf.Revoked = append(rf.Revoked, hex.EncodeToString(peer[:]))
	}
	rf.Version++
	return s.saveRosterLocked(rf)
}

// IsRevoked reports whether peer is in the revocation list.
func (s *FileStore) IsRevoked(peer core.PeerID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	rf, err := s.loadRosterLocked()
	if err != nil {
		return false
	}
	return rf.isRevoked(peer)
}

// ErrNoManager is returned by Manager when no manager has been recorded
// yet (this device joined with a binary older than the roster sync, or
// has never joined). The roster syncer treats it as "nothing to pull
// from" and reports it; re-joining records the manager.
var ErrNoManager = errors.New("identity: no manager recorded for this network; re-join to record it")

// ManagerRecord is the persisted identity of the network manager: the
// device the roster syncer pulls from (I2 Phase 1). PeerIDs and
// addresses are not secrets (the roster itself lists them), so
// manager.json is 0644 like roster.json.
type ManagerRecord struct {
	Peer  core.PeerID
	Addrs []netip.AddrPort
}

// managerFile is the on-disk form of the manager record.
type managerFile struct {
	PeerID      string   `json:"peer_id"` // hex-encoded PeerID
	Addrs       []string `json:"addrs"`
	UpdatedUnix int64    `json:"updated_unix"`
}

// SetManager records the managing device (called by `nexus join` once the
// join succeeds). The addresses are the last-known ones; the syncer
// prefers the manager's current addresses from the local roster and
// falls back to these.
func (s *FileStore) SetManager(peer core.PeerID, addrs []netip.AddrPort) error {
	if peer == (core.PeerID{}) {
		return errors.New("identity: cannot record a zero manager PeerID")
	}
	strs := make([]string, 0, len(addrs))
	for _, a := range addrs {
		strs = append(strs, a.String())
	}
	f := &managerFile{
		PeerID:      hex.EncodeToString(peer[:]),
		Addrs:       strs,
		UpdatedUnix: time.Now().Unix(),
	}
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return writeFileAtomic(filepath.Join(s.dir, "manager.json"), data, 0o644)
}

// Manager returns the recorded managing device.
func (s *FileStore) Manager() (ManagerRecord, error) {
	data, err := os.ReadFile(filepath.Join(s.dir, "manager.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ManagerRecord{}, ErrNoManager
		}
		return ManagerRecord{}, fmt.Errorf("identity: cannot read manager record: %w", err)
	}
	var f managerFile
	if err := json.Unmarshal(data, &f); err != nil {
		return ManagerRecord{}, fmt.Errorf("identity: manager record is corrupt: %w", err)
	}
	b, err := hex.DecodeString(f.PeerID)
	if err != nil || len(b) != 32 {
		return ManagerRecord{}, errors.New("identity: manager record has a bad peer id")
	}
	var rec ManagerRecord
	copy(rec.Peer[:], b)
	for _, a := range f.Addrs {
		if ap, err := netip.ParseAddrPort(a); err == nil {
			rec.Addrs = append(rec.Addrs, ap)
		}
	}
	return rec, nil
}

// Revoked lists the revoked PeerIDs.
func (s *FileStore) Revoked() ([]core.PeerID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rf, err := s.loadRosterLocked()
	if err != nil {
		return nil, err
	}
	out := make([]core.PeerID, 0, len(rf.Revoked))
	for _, h := range rf.Revoked {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 32 {
			continue
		}
		var id core.PeerID
		copy(id[:], b)
		out = append(out, id)
	}
	return out, nil
}

// InitAsManager creates the network root key (generation 1) and records
// this device in the roster, signed by the new root. It is idempotent:
// if a root already exists the existing key is returned unchanged.
//
// The root write and the roster write are two files, so they cannot be
// one atomic commit: a crash between them leaves root saved with no
// self entry in the roster (N7). Re-running InitAsManager repairs
// exactly that state instead of failing: when the root already exists
// but the roster has no self entry, the self entry is appended (with
// the same "self" placeholder the fresh path writes; cmd/nexus init
// then fixes it up with the real name and addresses) and the existing
// root is returned. A root that already has its self entry is returned
// unchanged, as before.
func (s *FileStore) InitAsManager() (RootKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rf, err := s.loadRootLocked(); err == nil && len(rf.Public) == 32 {
		if len(rf.Private) == 0 {
			return RootKey{}, ErrNotManagingDevice
		}
		root := RootKey{
			Public:  ed25519.PublicKey(append([]byte(nil), rf.Public...)),
			Private: ed25519.NewKeyFromSeed(rf.Private),
		}
		// Idempotent repair (N7): root saved, roster missing self
		// (crash between the two writes on the first run). Append
		// the self entry instead of returning a half-initialised
		// store; the caller (cmd/nexus init) replaces this
		// placeholder with the real device entry.
		roster, err := s.loadRosterLocked()
		if err != nil {
			return RootKey{}, err
		}
		if !rosterHasSelf(roster, s.selfID) {
			roster.Devices = append(roster.Devices, core.Device{PeerID: s.selfID, Name: "self", Version: versionString})
			roster.Version++
			if err := s.saveRosterLocked(roster); err != nil {
				return RootKey{}, err
			}
		}
		return root, nil
	} else if err != nil && !errors.Is(err, ErrNoRoot) {
		return RootKey{}, err
	}
	id, priv, err := GenerateKey()
	if err != nil {
		return RootKey{}, err
	}
	root := RootKey{Public: ed25519.PublicKey(id[:]), Private: priv}
	if err := s.saveRootLocked(&rootFile{
		Public:     root.Public,
		Private:    priv.Seed(),
		Generation: 1,
	}); err != nil {
		return RootKey{}, err
	}
	// R144: a fresh network has a fresh code that nobody has copied
	// yet; drop any verification record left by a previous network.
	s.resetRecoveryCheckLocked()
	// Record this device in the roster. The manager writes its own entry
	// directly (it holds the root key); entries arriving from elsewhere
	// always go through AddDevice and its signature check.
	rf, err := s.loadRosterLocked()
	if err != nil {
		return RootKey{}, err
	}
	self := core.Device{PeerID: s.selfID, Name: "self", Version: versionString}
	if !rosterHasSelf(rf, s.selfID) {
		// A roster file can pre-date this root (e.g. a previous
		// network's roster left behind after its root was removed):
		// never record self twice.
		rf.Devices = append(rf.Devices, self)
		rf.Version++
	}
	if err := s.saveRosterLocked(rf); err != nil {
		return RootKey{}, err
	}
	return root, nil
}

// rosterHasSelf reports whether roster records peer as a device.
func rosterHasSelf(rf *rosterFile, peer core.PeerID) bool {
	for _, d := range rf.Devices {
		if d.PeerID == peer {
			return true
		}
	}
	return false
}

// RotateResult describes a root rotation (R75).
type RotateResult struct {
	// NewRoot is the new root key (managing device only).
	NewRoot RootKey
	// Generation is the new root generation counter.
	Generation uint64
	// RecoveryRecopyRequired is always true after a rotation: shares
	// split from the old root no longer verify (R144) and the new
	// recovery code must be copied down again.
	RecoveryRecopyRequired bool
}

// RotateRoot generates a new root key, bumps the roster version and the
// root generation, and invalidates every recovery share split from the
// old root. Callers must re-split and re-copy the recovery code
// (RecoveryRecopyRequired) before considering the rotation complete.
func (s *FileStore) RotateRoot() (RotateResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, err := s.loadRootLocked()
	if err != nil {
		return RotateResult{}, err
	}
	if len(old.Private) == 0 {
		return RotateResult{}, ErrNotManagingDevice
	}
	id, priv, err := GenerateKey()
	if err != nil {
		return RotateResult{}, err
	}
	newRoot := RootKey{Public: ed25519.PublicKey(id[:]), Private: priv}
	gen := old.Generation + 1
	if err := s.saveRootLocked(&rootFile{
		Public:     newRoot.Public,
		Private:    priv.Seed(),
		Generation: gen,
	}); err != nil {
		return RotateResult{}, err
	}
	// R144: the new generation has a new code nobody has copied yet;
	// the old verification record must not carry over.
	s.resetRecoveryCheckLocked()
	rf, err := s.loadRosterLocked()
	if err != nil {
		return RotateResult{}, err
	}
	rf.Version++
	if err := s.saveRosterLocked(rf); err != nil {
		return RotateResult{}, err
	}
	return RotateResult{NewRoot: newRoot, Generation: gen, RecoveryRecopyRequired: true}, nil
}

// DeviceSigningBytes returns the canonical bytes a root signature covers
// for a roster entry: a domain separator plus PeerID, name, version,
// candidate addresses (in order) and capabilities (sorted by key), each
// length-prefixed so no two distinct entries collide.
//
// Deliberately NOT covered: MachineID, LastSeen, Online and AddrStamps.
// They are local/ephemeral annotations, not membership claims —
// AddrStamps change on every re-announcement, so covering them would
// invalidate the entry each time (I5-E2, m4). A caller that changes
// only those fields needs no re-signing.
//
// v2 (I4, N8): addresses and capabilities are covered. v1 covered PeerID,
// name and version only, so a signed entry could have its addresses or
// capabilities swapped without invalidating the signature — a roster
// entry's addresses decide where peers dial, and its caps decide relay
// candidacy, so both are security-relevant. Signatures made over the v1
// bytes do not verify against v2 bytes (the domain separator changed):
// every signer and verifier in the tree moved to v2 together
// (JoinHandler, `nexus init`, NodeService.InitNetwork), and roster
// entries are re-signed on every join, so no persisted signature needs
// migration. A network whose manager still runs a v1 binary admits
// entries its own members (v2) then refuse — upgrade the manager first.
func DeviceSigningBytes(d core.Device) []byte {
	var b bytes.Buffer
	b.WriteString("nexus-go/roster-device/v2\x00")
	b.Write(d.PeerID[:])
	writePrefixed(&b, []byte(d.Name))
	writePrefixed(&b, []byte(d.Version))
	// Candidate addresses, in order: the order is part of the entry
	// (dial tries them in order), so reordering changes the bytes.
	writeCount(&b, len(d.Addrs))
	for _, a := range d.Addrs {
		writePrefixed(&b, []byte(a.String()))
	}
	// Capabilities, sorted by key: map iteration order is random, so
	// the canonical form must sort, or the same entry would sign
	// differently on every call.
	keys := make([]string, 0, len(d.Caps))
	for k := range d.Caps {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	writeCount(&b, len(keys))
	for _, k := range keys {
		writePrefixed(&b, []byte(k))
		writePrefixed(&b, []byte(d.Caps[k]))
	}
	return b.Bytes()
}

// writeCount writes n as a 4-byte big-endian count prefix.
func writeCount(b *bytes.Buffer, n int) {
	var c [4]byte
	c[0] = byte(n >> 24)
	c[1] = byte(n >> 16)
	c[2] = byte(n >> 8)
	c[3] = byte(n)
	b.Write(c[:])
}

// SignDevice signs a roster entry with the root private key. Only the
// managing device can do this.
func SignDevice(root RootKey, d core.Device) ([]byte, error) {
	if len(root.Private) == 0 {
		return nil, ErrNotManagingDevice
	}
	return ed25519.Sign(root.Private, DeviceSigningBytes(d)), nil
}

func writePrefixed(b *bytes.Buffer, v []byte) {
	var lenBuf [4]byte
	n := len(v)
	lenBuf[0] = byte(n >> 24)
	lenBuf[1] = byte(n >> 16)
	lenBuf[2] = byte(n >> 8)
	lenBuf[3] = byte(n)
	b.Write(lenBuf[:])
	b.Write(v)
}

// --- on-disk helpers (caller holds s.mu) ---

func (s *FileStore) loadRootLocked() (*rootFile, error) {
	data, err := os.ReadFile(filepath.Join(s.dir, "root.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNoRoot
		}
		return nil, fmt.Errorf("identity: cannot read root key: %w", err)
	}
	var rf rootFile
	if err := json.Unmarshal(data, &rf); err != nil {
		return nil, fmt.Errorf("identity: root key file is corrupt: %w", err)
	}
	if len(rf.Public) != ed25519.PublicKeySize {
		return nil, errors.New("identity: root key file has a bad public key")
	}
	if len(rf.Private) != 0 && len(rf.Private) != ed25519.SeedSize {
		return nil, errors.New("identity: root key file has a bad private seed")
	}
	return &rf, nil
}

func (s *FileStore) saveRootLocked(rf *rootFile) error {
	data, err := json.Marshal(rf)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(s.dir, "root.json"), data, 0o600)
}

func (s *FileStore) loadRosterLocked() (*rosterFile, error) {
	data, err := os.ReadFile(filepath.Join(s.dir, "roster.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &rosterFile{}, nil
		}
		return nil, fmt.Errorf("identity: cannot read roster: %w", err)
	}
	var rf rosterFile
	if err := json.Unmarshal(data, &rf); err != nil {
		return nil, fmt.Errorf("identity: roster file is corrupt: %w", err)
	}
	return &rf, nil
}

func (s *FileStore) saveRosterLocked(rf *rosterFile) error {
	data, err := json.Marshal(rf)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(s.dir, "roster.json"), data, 0o644)
}

func (rf *rosterFile) isRevoked(peer core.PeerID) bool {
	h := hex.EncodeToString(peer[:])
	for _, r := range rf.Revoked {
		if r == h {
			return true
		}
	}
	return false
}

// writeFileAtomic writes data to a temp file in the same directory and
// renames it over path, so readers never see a partial write. The temp
// file gets perm before the rename so the final file has the right mode
// even when it did not exist before.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("identity: cannot create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("identity: cannot write temp file: %w", err)
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return fmt.Errorf("identity: cannot chmod temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("identity: cannot close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("identity: cannot install %s: %w", path, err)
	}
	return nil
}
