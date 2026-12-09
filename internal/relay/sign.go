package relay

import (
	"crypto/ed25519"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
)

// Roster-entry signatures (R126: roster entries carry a root signature).
//
// The canonical bytes are owned by M2: identity.DeviceSigningBytes.
// M6 previously had its own layout (peer || name || addrs || caps ||
// version); it did NOT match M2's, so a manager signing with M6's bytes
// failed M2's AddDevice verification and every join was refused. The
// integration (I1) deleted the duplicate and delegates here, so there is
// exactly one canonical form. Since I4 the form (v2) covers addresses and
// capabilities as well as PeerID, name and version (N8): an entry's
// addresses decide where peers dial and its caps decide relay candidacy,
// so a signature that did not cover them let a signed entry be re-aimed
// or re-capped without invalidating the signature.
func SignedRosterBytes(d core.Device) []byte {
	return identity.DeviceSigningBytes(d)
}

// SignRosterEntry signs a roster entry with the root private key. Only the
// managing device holds it (identity.ErrNotManagingDevice otherwise).
func SignRosterEntry(root identity.RootKey, d core.Device) ([]byte, error) {
	return identity.SignDevice(root, d)
}

// VerifyRosterEntry checks a root signature over a roster entry.
func VerifyRosterEntry(rootPub ed25519.PublicKey, d core.Device, sig []byte) bool {
	if len(rootPub) == 0 || len(sig) == 0 {
		return false
	}
	return ed25519.Verify(rootPub, identity.DeviceSigningBytes(d), sig)
}
