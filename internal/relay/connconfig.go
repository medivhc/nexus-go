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
// sync pull (a trailing section on op 0x02 pull, gated by the 0x02
// query-versions request — see roster_sync.go), persistence is
// connconfig.json in the state dir, and Pool.ApplyConnectionConfig is
// the enforcement point.
package relay

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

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

// ConnConfigFileName is the persisted signed config in the daemon state
// dir (same directory as the identity store): on the manager it is the
// last issued config, on a member the last received-and-applied one.
// The file is the durable half of the R126 closed loop — the daemon
// loads it at startup, the roster syncer rewrites it on receipt, and
// the manager serves it fresh from disk on every pull, so a config
// issued while a member is offline still reaches it on the next sync.
const ConnConfigFileName = "connconfig.json"

// LoadSignedConnConfig reads the persisted signed config from dir. A
// missing file is not an error: it returns (nil, nil) and the caller
// keeps the default policy. A present-but-unreadable file is an error.
func LoadSignedConnConfig(dir string) (*SignedConnectionConfig, error) {
	b, err := os.ReadFile(filepath.Join(dir, ConnConfigFileName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("relay: read connection config: %w", err)
	}
	var signed SignedConnectionConfig
	if err := json.Unmarshal(b, &signed); err != nil {
		return nil, fmt.Errorf("relay: parse connection config: %w", err)
	}
	return &signed, nil
}

// SaveSignedConnConfig atomically persists signed in dir (write to a
// temp file, rename), mode 0600: the file carries a root signature
// over the network's connection policy.
func SaveSignedConnConfig(dir string, signed SignedConnectionConfig) error {
	b, err := json.Marshal(signed)
	if err != nil {
		return fmt.Errorf("relay: marshal connection config: %w", err)
	}
	tmp := filepath.Join(dir, ConnConfigFileName+".tmp")
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return fmt.Errorf("relay: write connection config: %w", err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, ConnConfigFileName)); err != nil {
		return fmt.Errorf("relay: install connection config: %w", err)
	}
	return nil
}
