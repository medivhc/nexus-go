// FileStore is a provisional file-backed implementation of the
// doctor.IdentityReader interface, reading the state directory directly.
//
// PROVISIONAL: M2 owns the canonical on-disk identity format and will ship
// its own Store. Until then, doctor needs something to read so `nexus
// doctor` works end to end. When M2's Store lands, delete this file and
// wire that Store into the CLI instead; the checks themselves only depend
// on the IdentityReader interface and will not change.
//
// Layout under the state directory (default ~/.nexus, or $NEXUS_HOME):
//
//	identity.key  ed25519 private key: raw 64-byte private key, or a
//	              32-byte seed (ed25519.NewKeyFromSeed)
//	root.pub      root public key: raw 32-byte ed25519 public key
//	root.key      root private key (managing device only): same raw
//	              formats as identity.key; absent on other devices
//	roster.json   JSON array of roster entries:
//	              [{"peer_id":"<64 hex chars>","name":"xc",
//	                "addrs":["10.0.0.2:4433"],"version":"0.1.0",
//	                "last_seen":"2026-12-09T00:00:00Z","online":true}]
//
// A missing roster.json means "not joined yet" and reads as an empty
// roster, not an error. Missing identity.key / root.pub are errors: those
// files must exist once a device has joined.
package doctor

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
)

// FileStore reads identity state from plain files in a state directory.
type FileStore struct {
	dir string
}

// NewFileStore returns a FileStore reading dir.
func NewFileStore(dir string) *FileStore { return &FileStore{dir: dir} }

// Self returns the local identity key.
func (s *FileStore) Self() (core.PeerID, ed25519.PrivateKey) {
	priv, err := readPrivateKey(filepath.Join(s.dir, "identity.key"))
	if err != nil {
		return core.PeerID{}, nil
	}
	pub := priv.Public().(ed25519.PublicKey)
	var id core.PeerID
	copy(id[:], pub)
	return id, priv
}

// Root returns the root key: Public always (when present), Private only on
// a managing device (when root.key exists).
func (s *FileStore) Root() (identity.RootKey, error) {
	raw, err := os.ReadFile(filepath.Join(s.dir, "root.pub"))
	if err != nil {
		return identity.RootKey{}, fmt.Errorf("read root.pub: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return identity.RootKey{}, fmt.Errorf("root.pub has %d bytes, want %d", len(raw), ed25519.PublicKeySize)
	}
	root := identity.RootKey{Public: ed25519.PublicKey(raw)}
	if priv, err := readPrivateKey(filepath.Join(s.dir, "root.key")); err == nil {
		root.Private = priv
	}
	return root, nil
}

// Roster returns the roster, or an empty roster when roster.json is absent
// (device has not joined yet).
func (s *FileStore) Roster() ([]core.Device, error) {
	raw, err := os.ReadFile(filepath.Join(s.dir, "roster.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return []core.Device{}, nil
		}
		return nil, fmt.Errorf("read roster.json: %w", err)
	}
	var entries []rosterEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("parse roster.json: %w", err)
	}
	devices := make([]core.Device, 0, len(entries))
	for _, e := range entries {
		d, err := e.device()
		if err != nil {
			return nil, fmt.Errorf("parse roster.json entry %q: %w", e.Name, err)
		}
		devices = append(devices, d)
	}
	return devices, nil
}

// rosterEntry is the JSON form of one roster device.
type rosterEntry struct {
	PeerID   string   `json:"peer_id"`
	Name     string   `json:"name"`
	Addrs    []string `json:"addrs"`
	Version  string   `json:"version"`
	LastSeen string   `json:"last_seen"`
	Online   bool     `json:"online"`
}

func (e rosterEntry) device() (core.Device, error) {
	raw, err := hex.DecodeString(e.PeerID)
	if err != nil {
		return core.Device{}, fmt.Errorf("peer_id is not hex: %w", err)
	}
	if len(raw) != 32 {
		return core.Device{}, fmt.Errorf("peer_id is %d bytes, want 32", len(raw))
	}
	var id core.PeerID
	copy(id[:], raw)
	addrs := make([]netip.AddrPort, 0, len(e.Addrs))
	for _, a := range e.Addrs {
		ap, err := netip.ParseAddrPort(a)
		if err != nil {
			return core.Device{}, fmt.Errorf("addr %q: %w", a, err)
		}
		addrs = append(addrs, ap)
	}
	var lastSeen time.Time
	if e.LastSeen != "" {
		lastSeen, err = time.Parse(time.RFC3339, e.LastSeen)
		if err != nil {
			return core.Device{}, fmt.Errorf("last_seen %q: %w", e.LastSeen, err)
		}
	}
	return core.Device{
		PeerID:   id,
		Name:     core.NodeID(e.Name),
		Addrs:    addrs,
		Version:  e.Version,
		LastSeen: lastSeen,
		Online:   e.Online,
	}, nil
}

// readPrivateKey reads an ed25519 private key file: either a raw 64-byte
// private key or a 32-byte seed.
func readPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	switch len(raw) {
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	default:
		return nil, fmt.Errorf("%s has %d bytes, want %d (private key) or %d (seed)",
			filepath.Base(path), len(raw), ed25519.PrivateKeySize, ed25519.SeedSize)
	}
}

// Compile-time check: FileStore satisfies the reader interface doctor uses.
// The reader interface is exactly the read side of identity.Store, so M2's
// Store can replace FileStore without touching the checks.
var _ IdentityReader = (*FileStore)(nil)
