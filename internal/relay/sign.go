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
// exactly one canonical form. Note M2's form covers PeerID, name and
// version only — addresses and capabilities ride along in the roster
// entry but are not covered by the signature; they are trusted because
// the entry arrives over the manager's authenticated QUIC channel (the
// same accepted I1 limitation as RosterEntry itself).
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
