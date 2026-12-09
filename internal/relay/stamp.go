package relay

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// Verifiable originator stamps (I4, Mj1): the 32-byte originator stamp in
// a RelayFrame establishment payload is now a signed attestation, so a
// member can no longer stamp another member's PeerID and have the
// terminating node believe it.
//
// Wire format (RelayFrame.payload, no proto change — the payload is an
// opaque byte field the protocol already owns):
//
//	[0x02][originator 32][unixSec 8][sig 64][signer 32]   (137 bytes)
//
// sig = ed25519.Sign(signerPriv,
//
//	"nexus-go/relay-originator/v1\x00" || target(32) || originator(32) || unixSec(8BE))
//
// Two shapes share the format; they differ only in who the signer is:
//
//   - Self-stamp: signer == originator. The dialer signs its own stamp
//     when it opens the relayed connection (PoolImpl, which holds the
//     local identity key). Only the originator holds its device key, so
//     a member cannot fabricate another member's self-stamp.
//   - Relay attestation: signer is a roster member that is NOT the
//     originator. A relay creates one when it forwards a stream whose
//     establishment frame carried no verifiable stamp (empty payload, or
//     a first-join marker): it attests its authenticated immediate peer
//     as the originator. A relay can only ever attest the peer its TLS
//     handshake authenticated — the attestation is the relay's word
//     about its own direct peer, nothing more.
//
// Verification (every hop, fail-closed): the payload must be exactly
// 137 bytes with version 0x02; the timestamp must be within ±stampMaxSkew
// of now; and the signature must verify under the signer's public key
// (the signer PeerID IS its ed25519 public key). Roster membership is
// required only for relay attestations (signer != originator): a
// self-stamp's signature is itself the proof — only the originator holds
// its device key — so a not-yet-member joiner can self-stamp through the
// relay fallback and the manager still learns the joiner's true identity
// (admission stays the join code's job). A bad stamp refuses the stream
// at the first honest hop.
//
// What this closes (Mj1): a member as *requester* forging another
// member's stamp — fabrication is impossible without the victim's key,
// and the old bare 32-byte stamp is never believed any more (see below).
// What it does not close, stated plainly: a member that OBSERVED a valid
// stamp (i.e. a relay on the victim's path — it terminates TLS from the
// victim and sees the stamp in the clear) can replay it to another relay
// within the timestamp window; the timestamp bounds that window to
// ±stampMaxSkew, and a relay on the path can already read and modify the
// victim's traffic, so replay is inside the relay-trust boundary, not
// outside it. The bare-stamp forgery Mj1 names needed no observation at
// all — that is what is closed here.
//
// Legacy (pre-I4) 32-byte stamps are NOT believed: a frame carrying one
// is treated exactly like an unstamped frame (originator = the
// authenticated immediate peer) and logged. Old relays keep working in
// that degraded direction; old clients' streams still terminate, only
// attributed to their immediate peer instead of the claimed originator.
const (
	// stampVersion is the first byte of a verifiable stamp payload.
	stampVersion byte = 0x02
	// stampLen is the total length of a verifiable stamp payload.
	stampLen = 1 + 32 + 8 + 64 + 32 // version + originator + unixSec + sig + signer
	// stampMaxSkew bounds how old or futuristic a stamp may be
	// (±stampMaxSkew around now). Basis: multi-hop establishment takes
	// seconds; 120s tolerates skewed clocks without leaving a usable
	// replay window open for long.
	stampMaxSkew = 120 * time.Second
)

// stampDomain is the domain separator for originator-stamp signatures.
const stampDomain = "nexus-go/relay-originator/v1\x00"

// stampSigningBytes is the exact byte string a stamp signature covers.
func stampSigningBytes(target, originator core.PeerID, unixSec int64) []byte {
	var b bytes.Buffer
	b.WriteString(stampDomain)
	b.Write(target[:])
	b.Write(originator[:])
	var t [8]byte
	binary.BigEndian.PutUint64(t[:], uint64(unixSec))
	b.Write(t[:])
	return b.Bytes()
}

// SignOriginatorStamp builds a verifiable stamp payload: originator
// attested by signer (signer == originator for a self-stamp, a relay for
// an attestation). now supplies the timestamp; callers pass time.Now().
func SignOriginatorStamp(signerPriv ed25519.PrivateKey, signer, target, originator core.PeerID, now time.Time) []byte {
	unixSec := now.Unix()
	sig := ed25519.Sign(signerPriv, stampSigningBytes(target, originator, unixSec))
	out := make([]byte, 0, stampLen)
	out = append(out, stampVersion)
	out = append(out, originator[:]...)
	var t [8]byte
	binary.BigEndian.PutUint64(t[:], uint64(unixSec))
	out = append(out, t[:]...)
	out = append(out, sig...)
	out = append(out, signer[:]...)
	return out
}

// stampParts is a parsed verifiable stamp.
type stampParts struct {
	originator core.PeerID
	signer     core.PeerID
	unixSec    int64
	sig        []byte
}

// parseStamp parses and structurally validates a stamp payload: length,
// version byte, timestamp window. It does NOT verify the signature or
// the signer's membership — verifyStamp does that.
func parseStamp(payload []byte, now time.Time) (stampParts, error) {
	var st stampParts
	if len(payload) != stampLen {
		return st, fmt.Errorf("stamp is %d bytes, want %d", len(payload), stampLen)
	}
	if payload[0] != stampVersion {
		return st, fmt.Errorf("stamp version 0x%02x, want 0x%02x", payload[0], stampVersion)
	}
	copy(st.originator[:], payload[1:33])
	st.unixSec = int64(binary.BigEndian.Uint64(payload[33:41]))
	st.sig = payload[41:105]
	copy(st.signer[:], payload[105:137])
	if d := now.Unix() - st.unixSec; d > int64(stampMaxSkew/time.Second) || d < -int64(stampMaxSkew/time.Second) {
		return st, fmt.Errorf("stamp timestamp %d is %d seconds from now (max skew %d)", st.unixSec, d, int64(stampMaxSkew/time.Second))
	}
	return st, nil
}

// verifyStamp fully verifies a stamp payload for target: structure,
// timestamp, and signature under the signer's key. It returns the
// attested originator. Any failure is an error: the caller must refuse
// the stream, not fall back to the claimed originator.
//
// Roster membership is required ONLY for relay attestations (signer !=
// originator): an attestation is a member's word about its direct peer,
// so the attester must be a member. A self-stamp (signer == originator)
// needs no membership check — the signature itself proves the sender
// holds the originator's device key, and the admission check the caller
// already ran (member, or a first-join marker bearer) decides whether
// that sender may use the relay at all. That distinction is what lets a
// first-time joiner self-stamp through the relay fallback: the manager
// has no roster entry for the joiner yet, but the stamp still proves
// the joiner's identity, and the join code still decides admission.
func verifyStamp(payload []byte, target core.PeerID, isMember func(core.PeerID) bool, now time.Time) (core.PeerID, error) {
	st, err := parseStamp(payload, now)
	if err != nil {
		return core.PeerID{}, fmt.Errorf("bad originator stamp: %w", err)
	}
	if !ed25519.Verify(ed25519.PublicKey(st.signer[:]), stampSigningBytes(target, st.originator, st.unixSec), st.sig) {
		return core.PeerID{}, errors.New("bad originator stamp: signature does not verify under the signer")
	}
	if st.signer != st.originator && !isMember(st.signer) {
		return core.PeerID{}, fmt.Errorf("bad originator stamp: attesting signer %x is not a roster member", st.signer)
	}
	return st.originator, nil
}
