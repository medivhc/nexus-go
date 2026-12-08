// Package identity owns ed25519 identity, the root key, the roster, join
// codes and recovery (DESIGN M2). Trust model (SCOPE §2): a join code opens
// the door; inside the network there are no gates.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"

	"github.com/medivhc/nexus-go/internal/core"
)

// RootKey is the network root key. Private is only present on the managing
// device; every other device holds Public for verification.
type RootKey struct {
	Public  ed25519.PublicKey
	Private ed25519.PrivateKey
}

// Store is the identity persistence boundary.
type Store interface {
	Self() (core.PeerID, ed25519.PrivateKey)
	Root() (RootKey, error)
	Roster() ([]core.Device, error)
	AddDevice(d core.Device, sig []byte) error // verifies the root signature
	Revoke(peer core.PeerID) error
}

// ErrNotManagingDevice is returned when an operation needs the root private
// key on a device that does not hold it.
var ErrNotManagingDevice = errors.New("identity: this device does not hold the root key")

// GenerateKey creates a fresh ed25519 identity. The PeerID is the public
// key itself.
func GenerateKey() (core.PeerID, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return core.PeerID{}, nil, err
	}
	var id core.PeerID
	copy(id[:], pub)
	return id, priv, nil
}

// NewJoinCode returns a short join code (6+6 characters, unambiguous
// alphabet). The Wave 1 implementation binds the code to a root signature
// with a short TTL; this scaffold returns the code format only.
func NewJoinCode() (string, error) {
	const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b[:6]) + "-" + string(b[6:]), nil
}
