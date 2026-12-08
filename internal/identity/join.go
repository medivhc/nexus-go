// Join codes: how a code binds a new device to the network (DESIGN M2,
// SCOPE §2, R62/R02).
//
// A 12-character code cannot carry a signature, so the code itself is only
// a short random credential. The binding lives on the managing device:
//
//   - IssueJoinCode generates the code (NewJoinCode), stores only its
//     SHA-256 hash plus expiry in joincodes.json, and hands the code to
//     the user (typed, or scanned as a QR code — same credential, R79).
//   - VerifyJoinCode, called by the managing device when a joiner
//     presents the code (over the M6 rendezvous), checks the hash, the
//     expiry, and that the code has not been used or revoked, then marks
//     it used. A code is single-use: once verified, it can never admit a
//     second device.
//   - CheckJoinCode / ConsumeJoinCode split that step in two for callers
//     that must not burn the code on a later failure (relay.JoinHandler:
//     check first, sign and send the response, consume only after the
//     response is on the wire). VerifyJoinCode is Check followed by
//     Consume, kept for the local join path.
//   - The joiner then receives the roster (RosterEntry) over the
//     rendezvous and persists it with ApplyJoinResult.
//
// Security rests on three properties: the code is random (31-symbol
// alphabet, ~59 bits of entropy), it lives only a short time (caller
// picks the TTL; minutes, not days), and the managing device — not the
// code — decides admission. A leaked joincodes.json yields hashes, not
// codes. The network leg itself (M6) must run over the manager's
// authenticated channel; identity never writes network code.
package identity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// Join-code errors. Each is a sentinel so callers can distinguish "the
// code expired, issue a new one" from "the code was never issued".
var (
	// ErrJoinCodeInvalid is returned when the code fails the format check.
	ErrJoinCodeInvalid = errors.New("identity: join code has the wrong format (want XXXXXX-XXXXXX)")
	// ErrJoinCodeNotFound is returned when no issued code matches.
	ErrJoinCodeNotFound = errors.New("identity: join code was never issued (or this device is not the manager)")
	// ErrJoinCodeExpired is returned when the code is past its TTL.
	ErrJoinCodeExpired = errors.New("identity: join code expired; issue a new one")
	// ErrJoinCodeUsed is returned when a single-use code is presented again.
	ErrJoinCodeUsed = errors.New("identity: join code was already used")
	// ErrJoinCodeRevoked is returned when the code was revoked.
	ErrJoinCodeRevoked = errors.New("identity: join code was revoked")
)

// joinCodeRecord is one issued code, stored by hash only. Expiry is in
// Unix milliseconds: join-code TTLs are short (seconds to minutes) and
// second granularity would let a just-expired code verify.
type joinCodeRecord struct {
	Hash          string `json:"hash"` // sha256 hex of the code
	ExpiresUnixMs int64  `json:"expires_unix_ms"`
	Used          bool   `json:"used"`
	Revoked       bool   `json:"revoked"`
}

type joinCodeFile struct {
	Codes []joinCodeRecord `json:"codes"`
}

// ValidateJoinCodeFormat checks the 6+6 shape and alphabet without
// consulting any store. The joining device runs this before spending a
// rendezvous round-trip on a mistyped code.
func ValidateJoinCodeFormat(code string) error {
	const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	if len(code) != 13 || code[6] != '-' {
		return ErrJoinCodeInvalid
	}
	for i, c := range code {
		if i == 6 {
			continue
		}
		if !strings.ContainsRune(alphabet, c) {
			return ErrJoinCodeInvalid
		}
	}
	return nil
}

func joinCodeHash(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// IssueJoinCode generates a fresh single-use join code with the given TTL
// and records its hash on the managing device. Only the managing device
// can issue codes (it must hold the root private key).
func (s *FileStore) IssueJoinCode(ttl time.Duration) (string, error) {
	root, err := s.Root()
	if err != nil {
		return "", err
	}
	code, err := NewJoinCode(root, ttl)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.loadJoinCodesLocked()
	if err != nil {
		return "", err
	}
	// Opportunistic prune: drop records expired more than an hour ago so
	// the file does not grow without bound.
	now := time.Now()
	kept := f.Codes[:0]
	for _, r := range f.Codes {
		if r.ExpiresUnixMs < now.Add(-time.Hour).UnixMilli() {
			continue
		}
		kept = append(kept, r)
	}
	f.Codes = kept
	f.Codes = append(f.Codes, joinCodeRecord{
		Hash:          joinCodeHash(code),
		ExpiresUnixMs: now.Add(ttl).UnixMilli(),
	})
	if err := s.saveJoinCodesLocked(f); err != nil {
		return "", err
	}
	return code, nil
}

// checkJoinCodeRecord finds the stored record for code's hash and
// validates it (revoked / already used / expired) without mutating it.
// It is the shared check behind CheckJoinCode and ConsumeJoinCode.
func checkJoinCodeRecord(f *joinCodeFile, code string) (*joinCodeRecord, error) {
	h := joinCodeHash(code)
	for i := range f.Codes {
		if f.Codes[i].Hash != h {
			continue
		}
		r := &f.Codes[i]
		switch {
		case r.Revoked:
			return nil, ErrJoinCodeRevoked
		case r.Used:
			return nil, ErrJoinCodeUsed
		case time.Now().UnixMilli() > r.ExpiresUnixMs:
			return nil, ErrJoinCodeExpired
		}
		return r, nil
	}
	return nil, ErrJoinCodeNotFound
}

// CheckJoinCode checks a presented code against the manager's issuance
// records without consuming it: hash, expiry, unused, unrevoked. A code
// that passes here is still usable; call ConsumeJoinCode once the join
// it admitted has succeeded.
func (s *FileStore) CheckJoinCode(code string) error {
	if err := ValidateJoinCodeFormat(code); err != nil {
		return err
	}
	if _, err := s.Root(); err != nil {
		return err // only the manager can check: it holds the records
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.loadJoinCodesLocked()
	if err != nil {
		return err
	}
	_, err = checkJoinCodeRecord(f, code)
	return err
}

// ConsumeJoinCode marks a presented code used so it can never admit a
// second device. It re-validates the code first (revoked / already used /
// expired / unknown all fail without mutating anything), so a concurrent
// spend of the same code loses here instead of admitting twice.
func (s *FileStore) ConsumeJoinCode(code string) error {
	if err := ValidateJoinCodeFormat(code); err != nil {
		return err
	}
	if _, err := s.Root(); err != nil {
		return err // only the manager can consume: it holds the records
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.loadJoinCodesLocked()
	if err != nil {
		return err
	}
	r, err := checkJoinCodeRecord(f, code)
	if err != nil {
		return err
	}
	r.Used = true
	return s.saveJoinCodesLocked(f)
}

// VerifyJoinCode checks a presented code against the manager's issuance
// records and, on success, marks it used so it can never admit a second
// device. This runs on the managing device, called by the M6 rendezvous
// when a joiner presents its code.
//
// It is CheckJoinCode followed by ConsumeJoinCode: atomic enough for the
// local join path (no network write in between). The network join handler
// must not use it — a failed response write after VerifyJoinCode would
// burn the code — and calls Check/Consume around the response instead.
func (s *FileStore) VerifyJoinCode(code string) error {
	if err := s.CheckJoinCode(code); err != nil {
		return err
	}
	return s.ConsumeJoinCode(code)
}

// RevokeJoinCode invalidates an issued code before it is used.
func (s *FileStore) RevokeJoinCode(code string) error {
	if err := ValidateJoinCodeFormat(code); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.loadJoinCodesLocked()
	if err != nil {
		return err
	}
	h := joinCodeHash(code)
	for i := range f.Codes {
		if f.Codes[i].Hash == h {
			f.Codes[i].Revoked = true
			return s.saveJoinCodesLocked(f)
		}
	}
	return ErrJoinCodeNotFound
}

// Join performs the local half of joining with a code: it validates the
// code format and verifies it against this store's issuance records, then
// assembles the RosterEntry the joiner learns (itself as recorded, the
// root public key, the roster, and the roster version).
//
// This is the manager-side / self-join path. A remote joiner talks to
// the manager over the M6 rendezvous instead: the manager checks the
// code, ships the RosterEntry, and consumes the code only after the
// response is sent (see relay.JoinHandler), and the joiner persists it
// with ApplyJoinCodeResult (see ApplyJoinResult). No network code lives in
// this package.
func (s *FileStore) Join(code string) (RosterEntry, error) {
	if err := ValidateJoinCodeFormat(code); err != nil {
		return RosterEntry{}, err
	}
	if err := s.VerifyJoinCode(code); err != nil {
		return RosterEntry{}, err
	}
	rootPub, err := s.RootPublic()
	if err != nil {
		return RosterEntry{}, err
	}
	roster, err := s.Roster()
	if err != nil {
		return RosterEntry{}, err
	}
	version, err := s.RosterVersion()
	if err != nil {
		return RosterEntry{}, err
	}
	self := core.Device{PeerID: s.selfID, Version: versionString}
	for _, d := range roster {
		if d.PeerID == s.selfID {
			self = d
			break
		}
	}
	return RosterEntry{
		Self:    self,
		Root:    ed25519.PublicKey(rootPub),
		Roster:  roster,
		Version: version,
		Manager: s.selfID, // a local join runs on the managing device itself
	}, nil
}

// Join is the package-level join: it opens the default store and runs
// the local join half described on (*FileStore).Join.
func Join(code string) (RosterEntry, error) {
	s, err := DefaultStore()
	if err != nil {
		return RosterEntry{}, err
	}
	return s.Join(code)
}

// ApplyJoinResult persists a RosterEntry received from the manager over
// the M6 rendezvous: the root public key (no private half — this device
// is not the manager), the roster, and its version. The entry must be
// for this device (entry.Self.PeerID must equal the local PeerID).
//
// Note: RosterEntry carries no per-device root signatures in the frozen
// struct, so this function cannot re-verify each roster row itself. It
// trusts the rendezvous channel (M6 delivers the entry over the
// manager's authenticated QUIC connection). If the frozen RosterEntry
// later gains signatures, verify them here before persisting.
//
// Revocations already recorded locally are preserved: a join must never
// un-revoke a peer this device already knows is revoked.
func (s *FileStore) ApplyJoinResult(entry RosterEntry) error {
	if len(entry.Root) != ed25519.PublicKeySize {
		return errors.New("identity: join result has no root public key")
	}
	if entry.Self.PeerID != s.selfID {
		return errors.New("identity: join result is for a different device")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, err := s.loadRosterLocked()
	if err != nil {
		return err
	}
	return s.applyRosterLocked(entry, old.Revoked)
}

// ApplySyncedRoster persists a roster pulled from the manager by the
// roster syncer (I2 Phase 1). It is ApplyJoinResult plus two sync-only
// rules:
//
//   - No rollback: a manager version older than the local version is
//     refused, not written. A manager whose state was restored from an
//     old backup must not drag members backwards; an operator fixes
//     that on the manager instead.
//   - Revocation merge: the revocation list stored is the union of the
//     manager's list and whatever this device already recorded.
//     Revocation is permanent — there is no un-revoke operation — so
//     the union can only grow, never shrink, either side's knowledge.
//
// The root check is the same as ApplyJoinResult: the synced root public
// key must match the one already stored (or be stored, when this device
// has none yet); a roster from a different network is refused. Per-entry
// root signatures are still absent (I4 item), so the synced roster is
// trusted exactly as far as the manager's authenticated QUIC channel.
func (s *FileStore) ApplySyncedRoster(entry RosterEntry, revoked []core.PeerID) error {
	if len(entry.Root) != ed25519.PublicKeySize {
		return errors.New("identity: synced roster has no root public key")
	}
	if entry.Self.PeerID != s.selfID {
		return errors.New("identity: synced roster is for a different device")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, err := s.loadRosterLocked()
	if err != nil {
		return err
	}
	if entry.Version < old.Version {
		return fmt.Errorf("identity: synced roster version %d is older than local version %d; refusing to roll back", entry.Version, old.Version)
	}
	merged := append([]string(nil), old.Revoked...)
	seen := make(map[string]bool, len(merged))
	for _, h := range merged {
		seen[h] = true
	}
	for _, p := range revoked {
		h := hex.EncodeToString(p[:])
		if !seen[h] {
			seen[h] = true
			merged = append(merged, h)
		}
	}
	return s.applyRosterLocked(entry, merged)
}

// applyRosterLocked is the shared persist step of ApplyJoinResult and
// ApplySyncedRoster (caller holds s.mu): store the root public key
// (refusing a different network's root), then replace the roster with
// entry's devices and version, keep revoked exactly as given, and append
// the local self entry when the received roster lacks it.
func (s *FileStore) applyRosterLocked(entry RosterEntry, revoked []string) error {
	existing, err := s.loadRootLocked()
	switch {
	case err == nil && len(existing.Private) != 0:
		// This device already manages a network; refuse to overwrite
		// its root with another network's.
		if string(existing.Public) != string(entry.Root) {
			return errors.New("identity: this device already manages a different network")
		}
	case err == nil:
		// Already a member of a network; refuse to switch networks
		// by joining another one.
		if string(existing.Public) != string(entry.Root) {
			return errors.New("identity: this device is already a member of a different network")
		}
	case errors.Is(err, ErrNoRoot):
		if err := s.saveRootLocked(&rootFile{
			Public:     append([]byte(nil), entry.Root...),
			Generation: 0, // unknown to a non-manager; recovery re-checks on use
		}); err != nil {
			return err
		}
	default:
		return err
	}
	rf := &rosterFile{
		Version: entry.Version,
		Devices: append([]core.Device(nil), entry.Roster...),
		Revoked: append([]string(nil), revoked...),
	}
	found := false
	for _, d := range rf.Devices {
		if d.PeerID == s.selfID {
			found = true
		}
	}
	if !found {
		rf.Devices = append(rf.Devices, entry.Self)
	}
	return s.saveRosterLocked(rf)
}

func (s *FileStore) loadJoinCodesLocked() (*joinCodeFile, error) {
	data, err := os.ReadFile(filepath.Join(s.dir, "joincodes.json"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &joinCodeFile{}, nil
		}
		return nil, fmt.Errorf("identity: cannot read join codes: %w", err)
	}
	var f joinCodeFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("identity: join codes file is corrupt: %w", err)
	}
	return &f, nil
}

func (s *FileStore) saveJoinCodesLocked(f *joinCodeFile) error {
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(s.dir, "joincodes.json"), data, 0o600)
}
