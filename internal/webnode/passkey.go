package webnode

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// WebAuthn passkeys (R29), server side.
//
// Subset, stated honestly because a browser login must not pretend
// to be more than it is:
//
//   - RP ID is the Origin host (loopback console: 127.0.0.1 or
//     localhost). The origin is checked on every ceremony.
//   - Credential creation accepts attestation fmt "none" and
//     "packed" self-attestation (signature verified against the
//     credential public key). fmt "packed" with an x5c attestation
//     certificate, and every other fmt, are rejected: this daemon
//     carries no attestation CA roots, and silently accepting an
//     unverified attestation would be worse than refusing it.
//   - Public-key algorithms: ES256 (COSE -7, P-256) and EdDSA
//     (COSE -8, ed25519). RS256 is not accepted (no RSA verify
//     need in a browser-passkey login; a platform authenticator
//     that only offers RS256 gets a clear error, not a silent
//     fallback).
//   - Signature counter: enforced only when both sides report a
//     counter > 0 (authenticators that always send 0 are common;
//     rejecting them would break real logins).
//   - User verification is required at ceremony time (the browser
//     enforces it via authenticatorSelection.userVerification in
//     the frontend); the server checks the UV flag on the
//     authenticator data it receives.
//
// The server stores only public keys (passkeys.json, 0600): a
// credential id, a user-chosen label, the algorithm, the raw public
// key bytes and the last signature counter. Private keys never
// leave the authenticator, so this file contains no secret.

var b64url = base64.RawURLEncoding

// passkeyCredential is one registered passkey.
type passkeyCredential struct {
	ID        string `json:"id"` // base64url credential id
	Name      string `json:"name"`
	Alg       int    `json:"alg"`        // COSE alg: -7 ES256, -8 EdDSA
	PublicKey []byte `json:"public_key"` // ES256: 65-byte uncompressed point; EdDSA: 32-byte key
	SignCount uint32 `json:"sign_count"`
	CreatedAt int64  `json:"created_unix"`
}

// passkeyStore is the on-disk credential registry plus the
// in-memory pending challenges (5-minute expiry).
type passkeyStore struct {
	mu    sync.Mutex
	dir   string
	creds []passkeyCredential
	// pending challenges: base64url(challenge) -> purpose+expiry.
	pending map[string]pendingChallenge
}

type pendingChallenge struct {
	purpose string // "register" | "auth"
	expires time.Time
	rpID    string
	origin  string
}

func passkeysPath(dir string) string { return filepath.Join(dir, "passkeys.json") }

func loadPasskeys(dir string) (*passkeyStore, error) {
	s := &passkeyStore{dir: dir, pending: map[string]pendingChallenge{}}
	data, err := os.ReadFile(passkeysPath(dir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, fmt.Errorf("webnode: read passkeys: %w", err)
	}
	var f struct {
		Credentials []passkeyCredential `json:"credentials"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("webnode: passkeys file is corrupt: %w", err)
	}
	s.creds = f.Credentials
	return s, nil
}

func (s *passkeyStore) save() error {
	data, err := json.Marshal(struct {
		Credentials []passkeyCredential `json:"credentials"`
	}{Credentials: s.creds})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, ".passkeys-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, passkeysPath(s.dir)); err != nil {
		return err
	}
	return nil
}

func (s *passkeyStore) newChallenge(purpose, rpID, origin string) (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	ch := b64url.EncodeToString(b[:])
	s.mu.Lock()
	s.pending[ch] = pendingChallenge{purpose: purpose, expires: time.Now().Add(5 * time.Minute), rpID: rpID, origin: origin}
	s.mu.Unlock()
	return ch, nil
}

func (s *passkeyStore) takeChallenge(ch, purpose string) (pendingChallenge, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pending[ch]
	if !ok || p.purpose != purpose || time.Now().After(p.expires) {
		return pendingChallenge{}, false
	}
	delete(s.pending, ch)
	return p, true
}

func (s *passkeyStore) list() []passkeyCredential {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]passkeyCredential, len(s.creds))
	copy(out, s.creds)
	return out
}

func (s *passkeyStore) find(id string) (passkeyCredential, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.creds {
		if c.ID == id {
			return c, true
		}
	}
	return passkeyCredential{}, false
}

func (s *passkeyStore) add(c passkeyCredential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, old := range s.creds {
		if old.ID == c.ID {
			s.creds[i] = c
			return s.save()
		}
	}
	s.creds = append(s.creds, c)
	return s.save()
}

func (s *passkeyStore) remove(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.creds[:0]
	found := false
	for _, c := range s.creds {
		if c.ID == id {
			found = true
			continue
		}
		kept = append(kept, c)
	}
	if !found {
		return false, nil
	}
	s.creds = kept
	return true, s.save()
}

func (s *passkeyStore) updateCounter(id string, count uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, c := range s.creds {
		if c.ID == id {
			s.creds[i].SignCount = count
			return s.save()
		}
	}
	return fmt.Errorf("webnode: unknown credential %q", id)
}

// --- minimal CBOR reader (definite-length only) ---
//
// Only what WebAuthn needs: maps with int/text keys, byte/text
// strings, unsigned/negative ints, arrays, booleans. Indefinite
// lengths and tags are rejected — authenticators emit definite
// forms, and accepting indefinite input would widen the parser
// for no benefit.

type cborReader struct {
	b []byte
	i int
}

func (r *cborReader) u8() (byte, error) {
	if r.i >= len(r.b) {
		return 0, errors.New("cbor: unexpected end")
	}
	c := r.b[r.i]
	r.i++
	return c, nil
}

func (r *cborReader) bytes(n int) ([]byte, error) {
	if n < 0 || r.i+n > len(r.b) {
		return nil, errors.New("cbor: unexpected end")
	}
	out := r.b[r.i : r.i+n]
	r.i += n
	return out, nil
}

// head returns (major type, argument).
func (r *cborReader) head() (int, uint64, error) {
	c, err := r.u8()
	if err != nil {
		return 0, 0, err
	}
	mt := int(c >> 5)
	ai := c & 0x1f
	switch {
	case ai < 24:
		return mt, uint64(ai), nil
	case ai == 24:
		v, err := r.u8()
		return mt, uint64(v), err
	case ai == 25:
		v, err := r.bytes(2)
		if err != nil {
			return 0, 0, err
		}
		return mt, uint64(binary.BigEndian.Uint16(v)), nil
	case ai == 26:
		v, err := r.bytes(4)
		if err != nil {
			return 0, 0, err
		}
		return mt, uint64(binary.BigEndian.Uint32(v)), nil
	case ai == 27:
		v, err := r.bytes(8)
		if err != nil {
			return 0, 0, err
		}
		return mt, binary.BigEndian.Uint64(v), nil
	default:
		return 0, 0, errors.New("cbor: indefinite length not supported")
	}
}

// value decodes one CBOR value into a Go value: uint64/int64,
// []byte, string, bool, nil, []any, map[any]any (keys int64 or string).
func (r *cborReader) value() (any, error) {
	mt, arg, err := r.head()
	if err != nil {
		return nil, err
	}
	switch mt {
	case 0:
		// WebAuthn payloads only carry small ints (COSE labels,
		// counters); decoding them as int64 keeps map keys
		// uniform with the negative ints of major type 1.
		return int64(arg), nil
	case 1:
		return -1 - int64(arg), nil
	case 2:
		return r.bytes(int(arg))
	case 3:
		b, err := r.bytes(int(arg))
		return string(b), err
	case 4:
		out := make([]any, 0, arg)
		for i := uint64(0); i < arg; i++ {
			v, err := r.value()
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case 5:
		out := make(map[any]any, arg)
		for i := uint64(0); i < arg; i++ {
			k, err := r.value()
			if err != nil {
				return nil, err
			}
			v, err := r.value()
			if err != nil {
				return nil, err
			}
			out[k] = v
		}
		return out, nil
	case 7:
		switch arg {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22, 23:
			return nil, nil
		}
		return nil, fmt.Errorf("cbor: unsupported simple value %d", arg)
	}
	return nil, fmt.Errorf("cbor: unsupported major type %d", mt)
}

func cborDecode(b []byte) (any, error) {
	r := &cborReader{b: b}
	v, err := r.value()
	if err != nil {
		return nil, err
	}
	if r.i != len(b) {
		return nil, errors.New("cbor: trailing bytes")
	}
	return v, nil
}

func cborMapGet(m map[any]any, key any) (any, bool) {
	v, ok := m[key]
	return v, ok
}

// --- attestation / assertion verification ---

type clientData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin"`
}

// parseClientDataWithChallenge checks type, challenge and origin
// against the pending challenge record.
func parseClientDataWithChallenge(raw []byte, wantType, challengeB64 string, p pendingChallenge) ([]byte, error) {
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return nil, fmt.Errorf("webnode: clientDataJSON is not JSON: %w", err)
	}
	if cd.Type != wantType {
		return nil, fmt.Errorf("webnode: clientData type %q, want %q", cd.Type, wantType)
	}
	want, err := b64url.DecodeString(challengeB64)
	if err != nil {
		return nil, err
	}
	got, err := b64url.DecodeString(cd.Challenge)
	if err != nil {
		return nil, fmt.Errorf("webnode: clientData challenge is not base64url: %w", err)
	}
	if !bytes.Equal(got, want) {
		return nil, errors.New("webnode: challenge mismatch")
	}
	if cd.Origin != p.origin {
		return nil, fmt.Errorf("webnode: origin %q does not match %q", cd.Origin, p.origin)
	}
	h := sha256.Sum256(raw)
	return h[:], nil
}

// authData is the parsed authenticator data.
type authData struct {
	rpIDHash []byte
	flags    byte
	counter  uint32
	// attested credential data (registration only)
	aaguid  []byte
	credID  []byte
	coseKey map[any]any
}

func parseAuthData(b []byte, rpID string) (*authData, error) {
	if len(b) < 37 {
		return nil, errors.New("webnode: authenticator data too short")
	}
	ad := &authData{rpIDHash: b[:32], flags: b[32], counter: binary.BigEndian.Uint32(b[33:37])}
	wantHash := sha256.Sum256([]byte(rpID))
	if !bytes.Equal(ad.rpIDHash, wantHash[:]) {
		return nil, errors.New("webnode: rpIdHash mismatch")
	}
	if ad.flags&0x01 == 0 { // UP
		return nil, errors.New("webnode: user presence flag not set")
	}
	if ad.flags&0x04 == 0 { // UV
		return nil, errors.New("webnode: user verification flag not set")
	}
	if ad.flags&0x40 != 0 { // AT: attested credential data follows
		rest := b[37:]
		if len(rest) < 18 {
			return nil, errors.New("webnode: attested credential data too short")
		}
		ad.aaguid = rest[:16]
		credLen := int(binary.BigEndian.Uint16(rest[16:18]))
		rest = rest[18:]
		if len(rest) < credLen {
			return nil, errors.New("webnode: credential id truncated")
		}
		ad.credID = rest[:credLen]
		rest = rest[credLen:]
		v, err := cborDecode(rest)
		if err != nil {
			return nil, fmt.Errorf("webnode: COSE key is not CBOR: %w", err)
		}
		m, ok := v.(map[any]any)
		if !ok {
			return nil, errors.New("webnode: COSE key is not a map")
		}
		ad.coseKey = m
	}
	return ad, nil
}

// cosePublicKey extracts (alg, raw public key) from a COSE key map.
// ES256: x||y -> 65-byte uncompressed P-256 point. EdDSA: x -> 32 bytes.
func cosePublicKey(m map[any]any) (alg int, pub []byte, err error) {
	kty, _ := cborMapGet(m, int64(1))
	algV, ok := cborMapGet(m, int64(3))
	if !ok {
		return 0, nil, errors.New("webnode: COSE key has no alg")
	}
	alg64, ok := algV.(int64)
	if !ok {
		return 0, nil, errors.New("webnode: COSE alg is not an int")
	}
	alg = int(alg64)
	switch {
	case kty == int64(2) && alg == -7: // EC2 / ES256
		crv, _ := cborMapGet(m, int64(-1))
		if crv != int64(1) {
			return 0, nil, errors.New("webnode: ES256 key is not P-256")
		}
		xv, _ := cborMapGet(m, int64(-2))
		yv, _ := cborMapGet(m, int64(-3))
		x, _ := xv.([]byte)
		y, _ := yv.([]byte)
		if len(x) != 32 || len(y) != 32 {
			return 0, nil, errors.New("webnode: ES256 key coordinates are not 32 bytes")
		}
		pub = append([]byte{0x04}, append(append([]byte{}, x...), y...)...)
		return alg, pub, nil
	case kty == int64(1) && alg == -8: // OKP / EdDSA
		crv, _ := cborMapGet(m, int64(-1))
		if crv != int64(6) {
			return 0, nil, errors.New("webnode: EdDSA key is not Ed25519")
		}
		xv, _ := cborMapGet(m, int64(-2))
		x, _ := xv.([]byte)
		if len(x) != 32 {
			return 0, nil, errors.New("webnode: EdDSA key is not 32 bytes")
		}
		return alg, append([]byte{}, x...), nil
	default:
		return 0, nil, fmt.Errorf("webnode: unsupported COSE key kty=%v alg=%d (want ES256 or EdDSA)", kty, alg)
	}
}

// verifySignature checks sig over signed (authData || clientDataHash).
func verifySignature(alg int, pub, signed, sig []byte) error {
	switch alg {
	case -7:
		x, y := elliptic.Unmarshal(elliptic.P256(), pub)
		if x == nil {
			return errors.New("webnode: bad ES256 public key")
		}
		h := sha256.Sum256(signed)
		if !ecdsa.VerifyASN1(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, h[:], sig) {
			return errors.New("webnode: ES256 signature verification failed")
		}
		return nil
	case -8:
		if len(pub) != ed25519.PublicKeySize {
			return errors.New("webnode: bad EdDSA public key")
		}
		if !ed25519.Verify(ed25519.PublicKey(pub), signed, sig) {
			return errors.New("webnode: EdDSA signature verification failed")
		}
		return nil
	default:
		return fmt.Errorf("webnode: unsupported alg %d", alg)
	}
}

// verifyRegistration checks a create ceremony and returns the new
// credential. challengeB64 is the pending challenge string.
func (h *Handler) verifyRegistration(req registerFinishRequest, challengeB64 string, p pendingChallenge) (passkeyCredential, error) {
	clientDataJSON, err := b64url.DecodeString(req.Response.ClientDataJSON)
	if err != nil {
		return passkeyCredential{}, fmt.Errorf("webnode: clientDataJSON is not base64url: %w", err)
	}
	clientDataHash, err := parseClientDataWithChallenge(clientDataJSON, "webauthn.create", challengeB64, p)
	if err != nil {
		return passkeyCredential{}, err
	}
	attObjRaw, err := b64url.DecodeString(req.Response.AttestationObject)
	if err != nil {
		return passkeyCredential{}, fmt.Errorf("webnode: attestationObject is not base64url: %w", err)
	}
	v, err := cborDecode(attObjRaw)
	if err != nil {
		return passkeyCredential{}, fmt.Errorf("webnode: attestationObject is not CBOR: %w", err)
	}
	attObj, ok := v.(map[any]any)
	if !ok {
		return passkeyCredential{}, errors.New("webnode: attestationObject is not a map")
	}
	fmtRaw, _ := cborMapGet(attObj, "fmt")
	fmtV, _ := fmtRaw.(string)
	authRaw, _ := cborMapGet(attObj, "authData")
	authDataRaw, _ := authRaw.([]byte)
	if authDataRaw == nil {
		return passkeyCredential{}, errors.New("webnode: attestationObject has no authData")
	}
	ad, err := parseAuthData(authDataRaw, p.rpID)
	if err != nil {
		return passkeyCredential{}, err
	}
	if ad.credID == nil {
		return passkeyCredential{}, errors.New("webnode: registration has no attested credential")
	}
	alg, pub, err := cosePublicKey(ad.coseKey)
	if err != nil {
		return passkeyCredential{}, err
	}
	switch fmtV {
	case "none":
		// Nothing more to check.
	case "packed":
		stmtRaw, _ := cborMapGet(attObj, "attStmt")
		attStmtV, _ := stmtRaw.(map[any]any)
		if attStmtV == nil {
			return passkeyCredential{}, errors.New("webnode: packed attestation has no attStmt")
		}
		if _, hasX5c := cborMapGet(attStmtV, "x5c"); hasX5c {
			return passkeyCredential{}, errors.New("webnode: packed attestation with x5c is not accepted (no attestation CA roots in V1; use a platform authenticator that offers fmt=none or self-attestation)")
		}
		sigRaw, _ := cborMapGet(attStmtV, "sig")
		sig, _ := sigRaw.([]byte)
		algRaw, _ := cborMapGet(attStmtV, "alg")
		algV, _ := algRaw.(int64)
		if sig == nil || int(algV) != alg {
			return passkeyCredential{}, errors.New("webnode: packed self-attestation is malformed")
		}
		signed := append(append([]byte{}, authDataRaw...), clientDataHash...)
		if err := verifySignature(alg, pub, signed, sig); err != nil {
			return passkeyCredential{}, fmt.Errorf("webnode: packed self-attestation: %w", err)
		}
	default:
		return passkeyCredential{}, fmt.Errorf("webnode: attestation fmt %q is not accepted in V1 (want none or packed self-attestation)", fmtV)
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "通行密钥"
	}
	return passkeyCredential{
		ID:        req.ID,
		Name:      name,
		Alg:       alg,
		PublicKey: pub,
		SignCount: ad.counter,
		CreatedAt: h.now().Unix(),
	}, nil
}

// verifyAssertion checks a get ceremony and returns the credential id.
func (h *Handler) verifyAssertion(req authFinishRequest, challengeB64 string, p pendingChallenge) (string, error) {
	clientDataJSON, err := b64url.DecodeString(req.Response.ClientDataJSON)
	if err != nil {
		return "", fmt.Errorf("webnode: clientDataJSON is not base64url: %w", err)
	}
	clientDataHash, err := parseClientDataWithChallenge(clientDataJSON, "webauthn.get", challengeB64, p)
	if err != nil {
		return "", err
	}
	authDataRaw, err := b64url.DecodeString(req.Response.AuthenticatorData)
	if err != nil {
		return "", fmt.Errorf("webnode: authenticatorData is not base64url: %w", err)
	}
	ad, err := parseAuthData(authDataRaw, p.rpID)
	if err != nil {
		return "", err
	}
	sig, err := b64url.DecodeString(req.Response.Signature)
	if err != nil {
		return "", fmt.Errorf("webnode: signature is not base64url: %w", err)
	}
	cred, ok := h.passkeys.find(req.ID)
	if !ok {
		return "", errors.New("webnode: unknown credential")
	}
	signed := append(append([]byte{}, authDataRaw...), clientDataHash...)
	if err := verifySignature(cred.Alg, cred.PublicKey, signed, sig); err != nil {
		return "", err
	}
	if ad.counter > 0 && cred.SignCount > 0 && ad.counter <= cred.SignCount {
		return "", errors.New("webnode: signature counter did not advance (possible cloned authenticator)")
	}
	if ad.counter > 0 {
		_ = h.passkeys.updateCounter(req.ID, ad.counter)
	}
	return req.ID, nil
}

// originOf returns the request Origin, falling back to
// http://<host> for non-browser callers.
func originOf(origin, host string) string {
	if origin != "" {
		return origin
	}
	return "http://" + host
}

// rpIDFromOrigin derives the WebAuthn RP ID from an origin URL:
// its host, without port. An empty result is an error at the call
// site.
func rpIDFromOrigin(origin string) string {
	rest := strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
	rest = strings.SplitN(rest, "/", 2)[0]
	if h, _, ok := strings.Cut(rest, ":"); ok {
		return h
	}
	return rest
}
