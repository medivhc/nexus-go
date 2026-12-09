// Root-signed connection configuration (I4, legacy 16; R126).
//
// The connection policy — which relays may be used, whether rendezvous /
// transit are allowed, how many hops a transit may take — is decided by
// the holder of the root key and distributed with a version number.
// Members apply only a config whose root signature verifies against the
// stored root public key, and never roll back to an older version.
//
// Wire format: this is control-plane state, not a proto message. The
// signed bytes are canonical JSON with a domain separator (same shape as
// identity.DeviceSigningBytes); distribution rides the existing roster
// sync pull in a later step — this file is the sign/verify/apply core,
// and Pool.ApplyConnectionConfig is the enforcement point.
package relay

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
)

// ConnectionConfig is the root-signed connection policy (R126).
type ConnectionConfig struct {
	// Version is monotonic: a member applies a config only when its
	// version is strictly greater than the one it holds.
	Version uint64 `json:"version"`
	// Relays is the relay allowlist. Empty means "any roster member
	// advertising relay=1" (the I1 default); non-empty restricts
	// Candidates/DialViaAny to these peers.
	Relays []core.PeerID `json:"relays,omitempty"`
	// Rendezvous lists the rendezvous (hole-punch coordination)
	// endpoints members may use. Empty means "the manager".
	Rendezvous []string `json:"rendezvous,omitempty"`
	// TransitAllowed gates Peer Transit (R132). When false, DialTransit
	// and the transit endpoint refuse.
	TransitAllowed bool `json:"transit_allowed"`
	// MaxHops caps a transit chain (number of relays, not counting the
	// target). 0 means the default (2).
	MaxHops int `json:"max_hops,omitempty"`
}

// DefaultConnectionConfig is the policy in force before any root-signed
// config arrives: everything the code already does.
func DefaultConnectionConfig() ConnectionConfig {
	return ConnectionConfig{Version: 0, TransitAllowed: true, MaxHops: 2}
}

// MaxHopsEffective returns the hop cap with the default applied.
func (c ConnectionConfig) MaxHopsEffective() int {
	if c.MaxHops <= 0 {
		return 2
	}
	return c.MaxHops
}

// SigningBytes returns the canonical bytes the root signature covers:
// a domain separator plus the JSON encoding, so a config for one
// network cannot be replayed as another kind of signed object.
func (c ConnectionConfig) SigningBytes() ([]byte, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("relay: marshal connection config: %w", err)
	}
	var out bytes.Buffer
	out.WriteString("nexus-go/connection-config/v1\x00")
	out.Write(b)
	return out.Bytes(), nil
}

// SignConnectionConfig signs cfg with the root private key. Only the
// managing device can do this (len(Private)==0 is ErrNotManagingDevice).
func SignConnectionConfig(root identity.RootKey, cfg ConnectionConfig) ([]byte, error) {
	if len(root.Private) == 0 {
		return nil, identity.ErrNotManagingDevice
	}
	b, err := cfg.SigningBytes()
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(root.Private, b), nil
}

// VerifyConnectionConfig checks sig against the stored root public key.
// A nil/empty public key or a bad signature is an error, never a pass.
func VerifyConnectionConfig(rootPub ed25519.PublicKey, cfg ConnectionConfig, sig []byte) error {
	if len(rootPub) == 0 {
		return errors.New("relay: no root public key to verify connection config against")
	}
	if len(sig) != ed25519.SignatureSize {
		return errors.New("relay: connection config signature has wrong length")
	}
	b, err := cfg.SigningBytes()
	if err != nil {
		return err
	}
	if !ed25519.Verify(rootPub, b, sig) {
		return errors.New("relay: connection config signature does not verify")
	}
	return nil
}

// SignedConnectionConfig is a config plus its root signature: the unit
// that travels (roster sync) and is stored.
type SignedConnectionConfig struct {
	Config    ConnectionConfig `json:"config"`
	Signature []byte           `json:"signature"`
}

// Verify checks the embedded signature against rootPub.
func (s SignedConnectionConfig) Verify(rootPub ed25519.PublicKey) error {
	return VerifyConnectionConfig(rootPub, s.Config, s.Signature)
}
