// Package identity owns ed25519 identity, the root key, the roster, join
// codes and recovery (DESIGN M2). Trust model (SCOPE §2): a join code opens
// the door; inside the network there are no gates.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// RootKey is the network root key. Private is only present on the managing
// device; every other device holds Public for verification.
type RootKey struct {
	Public  ed25519.PublicKey
	Private ed25519.PrivateKey
}

// Credentials is the TLS material M1 needs to establish QUIC connections
// (D4). The local certificate is self-signed; its public key is the local
// PeerID and its SAN carries the PeerID. A peer is accepted only when the
// public key in its certificate equals the PeerID it claims.
type Credentials interface {
	// Certificate returns the local self-signed TLS certificate.
	Certificate() (tls.Certificate, error)
	// PeerIDFromCertificate extracts the PeerID bound to a peer
	// certificate. It errors when the certificate carries no ed25519 key.
	PeerIDFromCertificate(cert *x509.Certificate) (core.PeerID, error)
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

// RosterEntry is what a device learns by joining with a code: itself as
// recorded in the roster, the network root public key, the roster, and its
// version. The network contact itself happens in M6 (rendezvous); identity
// only verifies the root signature on what comes back.
//
// Manager is the PeerID of the managing device that admitted this entry
// (filled in by relay.Join from the authenticated connection peer; the
// local self-join path fills in self). Members persist it (FileStore
// SetManager) so the roster syncer knows where to pull from; zero means
// "unknown" (e.g. an entry built by an older binary) and the syncer
// reports that instead of guessing.
type RosterEntry struct {
	Self    core.Device
	Root    ed25519.PublicKey
	Roster  []core.Device
	Version uint64
	Manager core.PeerID
}

// NewJoinCode returns a short join code (6+6 characters, unambiguous
// alphabet) with the given TTL.
//
// The code itself carries no signature — 12 characters cannot hold one.
// The binding lives on the managing device: IssueJoinCode records the
// code's hash and expiry, and VerifyJoinCode checks a presented code
// against those records (single-use). See join.go for the full design.
// root is validated (a public key must be present) and ttl must be
// positive; a code with no expiry would be a standing credential.
func NewJoinCode(root RootKey, ttl time.Duration) (string, error) {
	if len(root.Public) != ed25519.PublicKeySize {
		return "", errors.New("identity: join code needs a root public key")
	}
	if ttl <= 0 {
		return "", errors.New("identity: join code TTL must be positive")
	}
	const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	// Rejection sampling: 256 is not a multiple of len(alphabet) (31),
	// so a plain byte%31 would make the first 8 symbols slightly more
	// likely. Reject byte values >= 248 (= 256 - 256%31) and resample,
	// so every symbol is equally likely.
	limit := byte(256 - 256%len(alphabet)) // 248; byte values >= limit are rejected
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		for b[i] >= limit {
			var one [1]byte
			if _, err := rand.Read(one[:]); err != nil {
				return "", err
			}
			b[i] = one[0]
		}
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b[:6]) + "-" + string(b[6:]), nil
}
