// Recovery codes: the root key split into copyable Shamir shares
// (R64/R144/R145/R162).
//
// A recovery code is 3 shares, threshold 2: lose any one share and the
// root still recovers; lose two and it is gone, with an explicit error
// (never a silent wrong key). Each share renders as Crockford base32
// grouped in fours, e.g. XXXX-XXXX-XXXX-... Crockford's alphabet
// (0-9, A-Z minus I, L, O, U) has no easily-confused characters, and
// decoding additionally tolerates O→0 and I/L→1 for hand copies.
//
// Share payload (39 bytes, base32 → 63 chars):
//
//	version (1) | root generation, big-endian (4) | x (1) | y (32) | checksum (1)
//
// The generation binds a share to one root generation: after RotateRoot
// the generation advances and old shares fail with
// ErrStaleRecoveryCode, forcing a fresh copy (R144). The checksum is
// the first byte of SHA-256 over everything before it, so a single
// mistyped character is caught at parse time, before any key material
// is derived.
//
// Recovery codes NEVER enter the Vault (R145): they are the thing that
// rebuilds the root the Vault's encryption depends on. SplitRoot and
// CombineRoot are pure functions on key material; the store methods
// below add the generation bookkeeping. Never log, print, or persist a
// share outside the moment the user copies it down.
package identity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	// recoveryShareCount is the number of shares a recovery code splits into.
	recoveryShareCount = 3
	// recoveryThreshold is how many shares are needed to rebuild the root.
	recoveryThreshold = 2
	// recoveryShareVersion is the payload version byte.
	recoveryShareVersion = 1
)

var (
	// ErrStaleRecoveryCode is returned when shares were split from a
	// root generation that has since been rotated. The holder must copy
	// the current recovery code, not the old one.
	ErrStaleRecoveryCode = errors.New("identity: recovery shares are from an older root key (rotated); copy the current recovery code")
	// ErrRecoveryMismatch is returned when combined shares rebuild a
	// different root key than the one this store holds.
	ErrRecoveryMismatch = errors.New("identity: recovery shares do not match this network's root key")
	// ErrBadShare is returned when a share string fails to parse or its
	// checksum does not match (a copying error).
	ErrBadShare = errors.New("identity: recovery share is malformed or mistyped")
)

// crockfordBase32 is base32 with Crockford's unambiguous alphabet and no
// padding.
var crockfordBase32 = base32.NewEncoding("0123456789ABCDEFGHJKMNPQRSTVWXYZ").WithPadding(base32.NoPadding)

// SplitRoot splits the root private key into 3 copyable shares (threshold
// 2) bound to the given root generation. The caller is responsible for
// showing the shares to the user exactly once and never storing them.
func SplitRoot(root RootKey, generation uint64) ([]string, error) {
	if len(root.Private) == 0 {
		return nil, ErrNotManagingDevice
	}
	if generation > 0xFFFFFFFF {
		return nil, errors.New("identity: root generation does not fit in a recovery share")
	}
	seed := root.Private.Seed()
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("identity: root private key has a bad seed")
	}
	raw, err := splitSecret(seed, recoveryShareCount, recoveryThreshold)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(raw))
	for i, sh := range raw {
		payload := make([]byte, 0, 39)
		payload = append(payload, recoveryShareVersion)
		var gen [4]byte
		binary.BigEndian.PutUint32(gen[:], uint32(generation))
		payload = append(payload, gen[:]...)
		payload = append(payload, sh...) // x (1) + y (32)
		sum := sha256.Sum256(payload)
		payload = append(payload, sum[0])
		out[i] = renderShare(payload)
	}
	return out, nil
}

// CombineRoot rebuilds the root key from at least 2 shares and returns
// the root generation the shares belong to. One share alone, shares
// from different codes, or a mistyped share all fail.
func CombineRoot(shares []string) (RootKey, uint64, error) {
	if len(shares) < recoveryThreshold {
		return RootKey{}, 0, fmt.Errorf("identity: need at least %d recovery shares, got %d", recoveryThreshold, len(shares))
	}
	raw := make([][]byte, 0, len(shares))
	var generation uint64
	for i, s := range shares {
		payload, err := parseShare(s)
		if err != nil {
			return RootKey{}, 0, err
		}
		gen := uint64(binary.BigEndian.Uint32(payload[1:5]))
		if i == 0 {
			generation = gen
		} else if gen != generation {
			return RootKey{}, 0, errors.New("identity: recovery shares are from different root generations")
		}
		raw = append(raw, payload[5:38]) // x (1) + y (32)
	}
	seed, err := combineSecret(raw, recoveryThreshold)
	if err != nil {
		return RootKey{}, 0, err
	}
	if len(seed) != ed25519.SeedSize {
		return RootKey{}, 0, errors.New("identity: recovered root key has the wrong length")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return RootKey{
		Public:  ed25519.PublicKey(priv.Public().(ed25519.PublicKey)),
		Private: priv,
	}, generation, nil
}

// RecoveryCheck is the transcription-verification state (R144) for the
// current root generation: whether the operator has copied the recovery
// code down and proved the copy by re-entering it (`nexus recover
// --verify`). The record is a single local fact, not a secret — it
// holds only the generation and the verification time, never a share.
// A rotation (or a fresh network) resets it: the new code has not been
// copied until the operator says so.
type RecoveryCheck struct {
	// Generation is the root generation this record is about (the
	// current one at read time, even when Verified is false).
	Generation uint64
	// VerifiedAt is when the current generation's code was verified
	// by re-entry. Zero when it has not been verified.
	VerifiedAt time.Time
	// Verified is true only when the recorded generation equals the
	// current root generation and a verification time is recorded.
	Verified bool
}

// recoveryCheckFile is the verification record, next to root.json.
// 0600 like the rest of the store — it is not a secret, but the store
// directory holds the root key and keeps one permission for all files.
const recoveryCheckFile = "recovery-check.json"

// RecoveryCheck reads the transcription-verification state for the
// current root generation. No record (or a record for an older
// generation, left by a rotation) reads as unverified, never as an
// error: the absence of proof is the normal pre-verification state.
func (s *FileStore) RecoveryCheck() (RecoveryCheck, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rf, err := s.loadRootLocked()
	if err != nil {
		return RecoveryCheck{}, err
	}
	check := RecoveryCheck{Generation: rf.Generation}
	raw, err := os.ReadFile(filepath.Join(s.dir, recoveryCheckFile))
	if err != nil {
		if os.IsNotExist(err) {
			return check, nil
		}
		return RecoveryCheck{}, err
	}
	var rec struct {
		Generation     uint64 `json:"generation"`
		VerifiedAtUnix int64  `json:"verified_at_unix"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		return RecoveryCheck{}, err
	}
	if rec.Generation == rf.Generation && rec.VerifiedAtUnix > 0 {
		check.Verified = true
		check.VerifiedAt = time.Unix(rec.VerifiedAtUnix, 0)
	}
	return check, nil
}

// RecordRecoveryVerified records that the current generation's
// recovery code was verified by re-entry (R144). Call only after
// VerifyRecoveryShares has accepted the copied shares: the record
// asserts "the copy in the operator's hands rebuilds this root".
func (s *FileStore) RecordRecoveryVerified() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rf, err := s.loadRootLocked()
	if err != nil {
		return err
	}
	rec := struct {
		Generation     uint64 `json:"generation"`
		VerifiedAtUnix int64  `json:"verified_at_unix"`
	}{Generation: rf.Generation, VerifiedAtUnix: time.Now().Unix()}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	// Atomic write (tmp + rename, like upgrade.json): a reader
	// must never see a torn file.
	tmp := filepath.Join(s.dir, recoveryCheckFile+".tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.dir, recoveryCheckFile))
}

// resetRecoveryCheckLocked removes the verification record (R144): a
// new root generation has a new code that nobody has copied yet. The
// removal is best-effort — a stale record never verifies anyway,
// because RecoveryCheck requires the generation to match.
func (s *FileStore) resetRecoveryCheckLocked() {
	_ = os.Remove(filepath.Join(s.dir, recoveryCheckFile))
}

// SplitRecoveryShares splits this store's root key into the 3-share
// recovery code for the current generation.
func (s *FileStore) SplitRecoveryShares() ([]string, error) {
	root, err := s.Root()
	if err != nil {
		return nil, err
	}
	gen, err := s.RootGeneration()
	if err != nil {
		return nil, err
	}
	return SplitRoot(root, gen)
}

// RecoverRoot rebuilds the root key from recovery shares and installs it
// in this store, making this device the managing device. Shares from a
// rotated generation are refused with ErrStaleRecoveryCode; shares that
// rebuild a different key than the stored root are refused with
// ErrRecoveryMismatch. Installing on a device that already holds the
// same root is a no-op success.
func (s *FileStore) RecoverRoot(shares []string) error {
	root, generation, err := CombineRoot(shares)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, err := s.loadRootLocked()
	switch {
	case err == nil && len(existing.Private) != 0:
		if existing.Generation != 0 && existing.Generation != generation {
			return ErrStaleRecoveryCode
		}
		if string(existing.Public) != string(root.Public) {
			return ErrRecoveryMismatch
		}
		return nil // already recovered
	case err == nil:
		// Public-only root (ordinary member): the shares must rebuild
		// that same public key, or they belong to another network.
		if string(existing.Public) != string(root.Public) {
			return ErrRecoveryMismatch
		}
		// Fall through and install the private half.
	case !errors.Is(err, ErrNoRoot):
		return err
	}
	gen := generation
	if gen == 0 {
		gen = 1
	}
	return s.saveRootLocked(&rootFile{
		Public:     append([]byte(nil), root.Public...),
		Private:    root.Private.Seed(),
		Generation: gen,
	})
}

// VerifyRecoveryShares checks that the given shares transcribe correctly
// and rebuild the root key this store already holds (R144 copy check).
// It installs nothing. On a store with no root yet it only verifies
// format, checksums and that the shares belong to one generation.
func (s *FileStore) VerifyRecoveryShares(shares []string) error {
	root, generation, err := CombineRoot(shares)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, err := s.loadRootLocked()
	if errors.Is(err, ErrNoRoot) {
		return nil
	}
	if err != nil {
		return err
	}
	if existing.Generation != 0 && existing.Generation != generation {
		return ErrStaleRecoveryCode
	}
	if string(existing.Public) != string(root.Public) {
		return ErrRecoveryMismatch
	}
	return nil
}

// IsRecoveryShare reports whether s parses as one recovery share
// (R145 detection: a single share is 63 Crockford base32 characters
// with a valid version byte and checksum — see parseShare). It is the
// single source of truth for "does this value look like recovery
// material"; the Vault refuses anything it matches, so a share can
// never be stored as a secret.
func IsRecoveryShare(s string) bool {
	_, err := parseShare(s)
	return err == nil
}

// ContainsRecoveryShare reports whether s is a recovery share, or
// contains one or more of them: a full recovery code is three shares
// separated by whitespace, commas or newlines (how a user copies it),
// so the value is split on those separators and every token is
// checked, as well as the whole value (one share on its own). A
// random secret essentially never matches: a share needs the exact
// 63-character shape, version byte 1 and a SHA-256 checksum byte.
//
// A share embedded in a longer token — e.g. a JSON blob
// {"share":"XXXX-…"} — survives neither the whole-value check nor
// the token split (the token carries the "share":" prefix and the
// closing quote), so after those fail the value is also scanned for
// the share's shape: the grouped form (15 groups of 4 + 1 of 3,
// dashes) and the bare 63-character form, over the strict Crockford
// alphabet. Every candidate is validated with IsRecoveryShare
// (version + checksum), so a random 63-character run cannot pass.
// Known limit: a bare share glued directly to other Crockford
// letters with no separator can still be missed (the leftmost
// 63-character window wins); the grouped form is unaffected because
// its dashes anchor the match (m5, fix-i4-review1).
func ContainsRecoveryShare(s string) bool {
	if IsRecoveryShare(s) {
		return true
	}
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ',' || r == ';'
	}) {
		if tok != "" && IsRecoveryShare(tok) {
			return true
		}
	}
	for _, cand := range shareShapeRegexp.FindAllString(s, -1) {
		if IsRecoveryShare(cand) {
			return true
		}
	}
	return false
}

// shareShapeRegexp matches a share's shape over the strict Crockford
// alphabet (0-9, A-Z minus I, L, O, U): the grouped form (15 groups
// of 4 + 1 of 3, dashes) or the bare 63-character form. It matches
// shape only — IsRecoveryShare still has to validate the candidate.
var shareShapeRegexp = regexp.MustCompile(`(?:[0-9A-HJKMNP-TV-Z]{4}-){15}[0-9A-HJKMNP-TV-Z]{3}|[0-9A-HJKMNP-TV-Z]{63}`)

// renderShare encodes a share payload as Crockford base32 grouped in
// fours with '-'.
func renderShare(payload []byte) string {
	enc := crockfordBase32.EncodeToString(payload)
	var b strings.Builder
	for i, c := range enc {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// parseShare decodes a share string, tolerating separators, spaces,
// lower case, and the Crockford O→0 / I,L→1 confusions. It verifies the
// version byte and checksum; a mistyped character fails here, before
// any key is derived.
func parseShare(s string) ([]byte, error) {
	cleaned := strings.Map(func(r rune) rune {
		switch {
		case r == '-' || r == ' ' || r == '\t' || r == '\n':
			return -1
		case r >= 'a' && r <= 'z':
			return r - 'a' + 'A'
		case r == 'O':
			return '0'
		case r == 'I' || r == 'L':
			return '1'
		case r >= '0' && r <= '9' || r >= 'A' && r <= 'Z':
			return r
		default:
			return -1
		}
	}, s)
	if len(cleaned) != 63 { // 39 payload bytes -> 63 base32 chars
		return nil, fmt.Errorf("%w: want 63 characters, got %d", ErrBadShare, len(cleaned))
	}
	payload, err := crockfordBase32.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadShare, err)
	}
	if len(payload) != 39 {
		return nil, fmt.Errorf("%w: bad length %d", ErrBadShare, len(payload))
	}
	if payload[0] != recoveryShareVersion {
		return nil, fmt.Errorf("%w: unsupported share version %d", ErrBadShare, payload[0])
	}
	sum := sha256.Sum256(payload[:38])
	if payload[38] != sum[0] {
		return nil, fmt.Errorf("%w: checksum mismatch (a character was copied wrong)", ErrBadShare)
	}
	return payload, nil
}
