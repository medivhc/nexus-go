package relay

import (
	"crypto/ed25519"
	"strings"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
)

// Roster-entry signatures (R126: roster entries carry a root signature).
//
// Canonical bytes for one roster entry:
//
//	peer_id (32 bytes) || 0x00 || name || 0x00 || addrs joined by "," ||
//	0x00 || caps sorted "k=v" joined by "," || 0x00 || version
//
// This layout is the alignment point with M2: identity.Store.AddDevice
// verifies the root signature, and both sides must sign/verify the same
// bytes. If M2 picks a different canonical form, only this function
// changes; callers are unaffected.
func SignedRosterBytes(d core.Device) []byte {
	var b []byte
	b = append(b, d.PeerID[:]...)
	b = append(b, 0x00)
	b = append(b, string(d.Name)...)
	b = append(b, 0x00)
	addrStrs := make([]string, len(d.Addrs))
	for i, a := range d.Addrs {
		addrStrs[i] = a.String()
	}
	b = append(b, strings.Join(addrStrs, ",")...)
	b = append(b, 0x00)
	keys := make([]string, 0, len(d.Caps))
	for k := range d.Caps {
		keys = append(keys, k)
	}
	// Deterministic order without importing sort in the hot path of a
	// tiny helper: insertion-sort the (few) keys.
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	pairs := make([]string, len(keys))
	for i, k := range keys {
		pairs[i] = k + "=" + d.Caps[k]
	}
	b = append(b, strings.Join(pairs, ",")...)
	b = append(b, 0x00)
	b = append(b, d.Version...)
	return b
}

// SignRosterEntry signs a roster entry with the root private key. Only the
// managing device holds it (identity.ErrNotManagingDevice otherwise).
func SignRosterEntry(root identity.RootKey, d core.Device) ([]byte, error) {
	if len(root.Private) == 0 {
		return nil, identity.ErrNotManagingDevice
	}
	return ed25519.Sign(root.Private, SignedRosterBytes(d)), nil
}

// VerifyRosterEntry checks a root signature over a roster entry.
func VerifyRosterEntry(rootPub ed25519.PublicKey, d core.Device, sig []byte) bool {
	if len(rootPub) == 0 || len(sig) == 0 {
		return false
	}
	return ed25519.Verify(rootPub, SignedRosterBytes(d), sig)
}
