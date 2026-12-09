package relay

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	nexusv1 "github.com/medivhc/nexus-go/gen/nexus/v1"
	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
)

// JoinResponse signatures (I4, legacy 3 — the proto half of
// m2-security-proto-proposal.md). The wire JoinResponse carries two
// signature fields:
//
//   - roster_signatures[i]: the ROOT key's signature over
//     DeviceSigningBytes(v2, roster[i]) — the same signature the
//     manager computed at admit time (AddDevice verified it). The
//     store does not persist entry signatures, so the manager
//     re-signs each entry when it builds the response; ed25519 is
//     deterministic, so the bytes are identical to the admit-time
//     signature.
//   - response_signature: the MANAGER's device-key signature over
//     the whole response (domain || root || version || the sha256 of
//     each roster signature). It binds root + version + every
//     per-entry signature, so the response cannot be replaced or
//     spliced across networks. The verification key is the manager
//     PeerID — the device public key — which the joiner already
//     knows from --expect-peer, the identify pre-flight, the direct
//     TLS peer, or the roster-recorded manager.
//
// What it proves: the roster contents came from the holder of the
// root key, and the response as a whole came from the holder of the
// manager's device key. What it does not prove: anything about the
// Self entry (field 1, not covered by roster_signatures) beyond
// its PeerID matching the joiner's own identity, which
// toRosterEntry checks separately.

// joinResponseDomain is the domain separator for response signatures
// (same literal-\x00 style as identifyDomain and stampDomain).
const joinResponseDomain = "nexus-go/join-response/v1\\x00"

// joinResponseSigningBytes is the exact byte string a response
// signature covers: domain || root public key || uvarint version ||
// concat_i(sha256(roster_signatures[i])).
func joinResponseSigningBytes(root []byte, version uint64, rosterSigs [][]byte) []byte {
	var b bytes.Buffer
	b.WriteString(joinResponseDomain)
	b.Write(root)
	var vbuf [binary.MaxVarintLen64]byte
	b.Write(vbuf[:binary.PutUvarint(vbuf[:], version)])
	for _, sig := range rosterSigs {
		sum := sha256.Sum256(sig)
		b.Write(sum[:])
	}
	return b.Bytes()
}

// signJoinResponse builds a signed JoinResponse for self over roster
// at version. The manager's store supplies both keys: the root key
// signs each roster entry, the device key signs the whole response.
func signJoinResponse(store identity.Store, self core.Device, roster []core.Device, version uint64) (*nexusv1.JoinResponse, error) {
	root, err := store.Root()
	if err != nil {
		return nil, fmt.Errorf("sign response: read root key: %w", err)
	}
	_, priv := store.Self()
	if len(priv) == 0 {
		return nil, errors.New("sign response: this device has no identity key")
	}
	rosterSigs := make([][]byte, len(roster))
	for i, d := range roster {
		sig, err := SignRosterEntry(root, d)
		if err != nil {
			return nil, fmt.Errorf("sign response: sign roster entry %d: %w", i, err)
		}
		rosterSigs[i] = sig
	}
	resp := &nexusv1.JoinResponse{
		Self:             deviceToProto(self),
		RootPublicKey:    append([]byte(nil), root.Public...),
		Roster:           devicesToProto(roster),
		RosterVersion:    version,
		RosterSignatures: rosterSigs,
	}
	resp.ResponseSignature = ed25519.Sign(priv, joinResponseSigningBytes(root.Public, version, rosterSigs))
	return resp, nil
}

// verifyJoinResponse checks a received JoinResponse's signatures.
//
// managerPeer is the anchor key for response_signature (identified
// manager, --expect-peer, the direct TLS peer, or the
// roster-recorded manager, in that order); zero means unknown.
// expectSet is true when the joiner named an expectation
// (--expect-peer / --expect-root-fingerprint). identified is true
// when the manager authenticated via the identify pre-flight, so an
// unsigned response from it can only be a substitution. logf, when
// non-nil, receives the downgrade note when an unsigned response
// from an old manager is accepted.
//
//   - No signatures at all: fail-closed when expectSet or
//     identified; otherwise accept per the legacy trust model and
//     log the downgrade (old manager, rolling upgrade).
//   - Signatures present: length must match the roster, every entry
//     signature must verify under the response's root key, and the
//     response signature must verify under managerPeer. Any failure
//     refuses the response, in both cases.
func verifyJoinResponse(resp *nexusv1.JoinResponse, managerPeer core.PeerID, expectSet, identified bool, logf func(string, ...any)) error {
	sigs := resp.GetRosterSignatures()
	respSig := resp.GetResponseSignature()
	if len(sigs) == 0 && len(respSig) == 0 {
		// Old manager: no signatures at all.
		if expectSet {
			return errors.New("manager sent an unsigned response; refusing under the expected identity (upgrade the manager to a build that signs responses)")
		}
		if identified {
			return errors.New("manager authenticated via identify but sent an unsigned response; refusing (response substituted?)")
		}
		if logf != nil {
			logf("manager sent an unsigned response; accepted per the legacy trust model (upgrade the manager to a build that signs responses)")
		}
		return nil
	}
	if len(sigs) != len(resp.GetRoster()) {
		return fmt.Errorf("response carries %d roster signatures for %d roster entries", len(sigs), len(resp.GetRoster()))
	}
	if len(respSig) == 0 {
		return errors.New("response carries roster signatures but no response signature")
	}
	root := resp.GetRootPublicKey()
	if len(root) != ed25519.PublicKeySize {
		return fmt.Errorf("response root public key is %d bytes, want %d", len(root), ed25519.PublicKeySize)
	}
	for i, pd := range resp.GetRoster() {
		d, err := deviceFromProto(pd)
		if err != nil {
			return fmt.Errorf("bad roster entry %d: %w", i, err)
		}
		if !VerifyRosterEntry(root, d, sigs[i]) {
			return fmt.Errorf("roster entry %d (%x) has a root signature that does not verify", i, d.PeerID)
		}
	}
	if managerPeer == (core.PeerID{}) {
		return errors.New("cannot verify the response signature: the manager identity is unknown")
	}
	if !ed25519.Verify(managerPeer[:], joinResponseSigningBytes(root, resp.GetRosterVersion(), sigs), respSig) {
		return fmt.Errorf("response signature does not verify under manager %x", managerPeer)
	}
	return nil
}
