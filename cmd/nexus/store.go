// File-backed identity store for the CLI (cmd/nexus).
//
// I1 PLACEHOLDER: identity persistence belongs to M2. Until M2 lands its
// Store implementation (SQLite per DESIGN §3), the CLI keeps its state in
// a JSON file so `nexus init / join / daemon` are usable end to end. When
// M2 lands, this file is deleted and the commands switch to the M2 store;
// the relay package only depends on the identity.Store interface, so it
// is unaffected.
//
// State file: ~/.nexus/state.json (NEXUS_STATE overrides the path).
// Directory 0700, file 0600: it holds the device private key and, on the
// managing device, the root private key. Secrets are never printed or
// logged; only the join code (a short-lived credential by design) is
// shown by `nexus init`.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
)

var errStateMissing = errors.New("no nexus state found; run `nexus init <name>` first")

type deviceJSON struct {
	PeerID       string            `json:"peer_id"`
	Name         string            `json:"name"`
	Addrs        []string          `json:"addrs"`
	Caps         map[string]string `json:"caps,omitempty"`
	Version      string            `json:"version,omitempty"`
	LastSeenUnix int64             `json:"last_seen_unix"`
	Online       bool              `json:"online"`
	Sig          string            `json:"sig,omitempty"`
}

type codeJSON struct {
	Code        string `json:"code"`
	ExpiresUnix int64  `json:"expires_unix"`
	Revoked     bool   `json:"revoked"`
}

type stateJSON struct {
	SelfPeerID     string       `json:"self_peer_id"`
	SelfPrivateKey string       `json:"self_private_key"`
	SelfName       string       `json:"self_name"`
	SelfAddrs      []string     `json:"self_addrs"`
	RootPublicKey  string       `json:"root_public_key,omitempty"`
	RootPrivateKey string       `json:"root_private_key,omitempty"`
	Roster         []deviceJSON `json:"roster,omitempty"`
	RosterVersion  uint64       `json:"roster_version"`
	Codes          []codeJSON   `json:"codes,omitempty"`
}

func statePath() (string, error) {
	if p := os.Getenv("NEXUS_STATE"); p != "" {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find home directory: %w", err)
	}
	return filepath.Join(home, ".nexus", "state.json"), nil
}

// fileStore is a JSON-file identity.Store. It additionally implements
// relay.JoinCodeVerifier (issued-code registry) and relay.RosterVersioner.
type fileStore struct {
	path  string
	mu    sync.Mutex
	state stateJSON
}

func openStore() (*fileStore, error) {
	p, err := statePath()
	if err != nil {
		return nil, err
	}
	fs := &fileStore{path: p}
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errStateMissing
		}
		return nil, fmt.Errorf("read state: %w", err)
	}
	if err := json.Unmarshal(b, &fs.state); err != nil {
		return nil, fmt.Errorf("parse state: %w", err)
	}
	return fs, nil
}

func newStore() (*fileStore, error) {
	p, err := statePath()
	if err != nil {
		return nil, err
	}
	return &fileStore{path: p}, nil
}

func (fs *fileStore) save() error {
	if err := os.MkdirAll(filepath.Dir(fs.path), 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	b, err := json.MarshalIndent(fs.state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	if err := os.WriteFile(fs.path, b, 0o600); err != nil {
		return fmt.Errorf("write state: %w", err)
	}
	return nil
}

func decodePeer(s string) (core.PeerID, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return core.PeerID{}, fmt.Errorf("bad peer id %q", s)
	}
	var id core.PeerID
	copy(id[:], b)
	return id, nil
}

// InitSelf creates the local identity (once). It errors if the state
// already holds an identity, so init never silently overwrites one.
func (fs *fileStore) InitSelf(name string, addrs []string) (core.PeerID, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.state.SelfPeerID != "" {
		return core.PeerID{}, errors.New("this device already has an identity")
	}
	id, priv, err := identity.GenerateKey()
	if err != nil {
		return core.PeerID{}, err
	}
	fs.state.SelfPeerID = hex.EncodeToString(id[:])
	fs.state.SelfPrivateKey = hex.EncodeToString(priv)
	fs.state.SelfName = name
	fs.state.SelfAddrs = addrs
	return id, fs.save()
}

// SetRoot stores the root key (private only on the managing device).
func (fs *fileStore) SetRoot(root identity.RootKey) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.state.RootPublicKey = hex.EncodeToString(root.Public)
	if len(root.Private) > 0 {
		fs.state.RootPrivateKey = hex.EncodeToString(root.Private)
	}
	return fs.save()
}

// Self implements identity.Store.
func (fs *fileStore) Self() (core.PeerID, ed25519.PrivateKey) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	id, err := decodePeer(fs.state.SelfPeerID)
	if err != nil {
		return core.PeerID{}, nil
	}
	priv, err := hex.DecodeString(fs.state.SelfPrivateKey)
	if err != nil {
		return core.PeerID{}, nil
	}
	return id, ed25519.PrivateKey(priv)
}

// Root implements identity.Store.
func (fs *fileStore) Root() (identity.RootKey, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.state.RootPublicKey == "" {
		return identity.RootKey{}, identity.ErrNotManagingDevice
	}
	pub, err := hex.DecodeString(fs.state.RootPublicKey)
	if err != nil {
		return identity.RootKey{}, fmt.Errorf("bad stored root public key: %w", err)
	}
	root := identity.RootKey{Public: ed25519.PublicKey(pub)}
	if fs.state.RootPrivateKey != "" {
		priv, err := hex.DecodeString(fs.state.RootPrivateKey)
		if err != nil {
			return identity.RootKey{}, fmt.Errorf("bad stored root private key: %w", err)
		}
		root.Private = ed25519.PrivateKey(priv)
	}
	return root, nil
}

// Roster implements identity.Store.
func (fs *fileStore) Roster() ([]core.Device, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	out := make([]core.Device, 0, len(fs.state.Roster))
	for _, dj := range fs.state.Roster {
		d, err := deviceFromJSON(dj)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// AddDevice implements identity.Store: the root signature is verified
// before admission, so a bad signature refuses the entry.
func (fs *fileStore) AddDevice(d core.Device, sig []byte) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.state.RootPublicKey == "" {
		return errors.New("no root public key: cannot verify roster entry")
	}
	pub, err := hex.DecodeString(fs.state.RootPublicKey)
	if err != nil {
		return err
	}
	if !relay.VerifyRosterEntry(ed25519.PublicKey(pub), d, sig) {
		return errors.New("bad root signature on roster entry")
	}
	dj := deviceToJSON(d, sig)
	for i, e := range fs.state.Roster {
		if e.PeerID == dj.PeerID {
			fs.state.Roster[i] = dj
			return fs.save()
		}
	}
	fs.state.Roster = append(fs.state.Roster, dj)
	fs.state.RosterVersion++
	return fs.save()
}

// Revoke implements identity.Store.
func (fs *fileStore) Revoke(peer core.PeerID) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	hexID := hex.EncodeToString(peer[:])
	for i, e := range fs.state.Roster {
		if e.PeerID == hexID {
			fs.state.Roster = append(fs.state.Roster[:i], fs.state.Roster[i+1:]...)
			fs.state.RosterVersion++
			return fs.save()
		}
	}
	return fmt.Errorf("peer %x not in roster", peer)
}

// RosterVersion implements relay.RosterVersioner.
func (fs *fileStore) RosterVersion() uint64 {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.state.RosterVersion
}

// IssueCode records a join code issued by this (managing) device.
func (fs *fileStore) IssueCode(code string, ttl time.Duration) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.state.Codes = append(fs.state.Codes, codeJSON{
		Code:        code,
		ExpiresUnix: time.Now().Add(ttl).Unix(),
	})
	return fs.save()
}

// VerifyCode implements relay.JoinCodeVerifier.
func (fs *fileStore) VerifyCode(code string) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	for _, c := range fs.state.Codes {
		if c.Code != code {
			continue
		}
		if c.Revoked {
			return errors.New("join code revoked")
		}
		if time.Now().Unix() > c.ExpiresUnix {
			return errors.New("join code expired")
		}
		return nil
	}
	return errors.New("unknown join code")
}

// RevokeCode marks an issued code revoked.
func (fs *fileStore) RevokeCode(code string) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	for i, c := range fs.state.Codes {
		if c.Code == code {
			fs.state.Codes[i].Revoked = true
			return fs.save()
		}
	}
	return errors.New("unknown join code")
}

// ImportJoin persists a Join result: root public key + roster + version.
// The joining device holds no root private key.
func (fs *fileStore) ImportJoin(entry *identity.RosterEntry) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.state.RootPublicKey = hex.EncodeToString(entry.Root)
	fs.state.RootPrivateKey = ""
	fs.state.Roster = nil
	for _, d := range entry.Roster {
		fs.state.Roster = append(fs.state.Roster, deviceToJSON(d, nil))
	}
	fs.state.RosterVersion = entry.Version
	return fs.save()
}

// SelfDevice returns the local device as a roster entry.
func (fs *fileStore) SelfDevice() core.Device {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	id, _ := decodePeer(fs.state.SelfPeerID)
	return core.Device{
		PeerID:   id,
		Name:     core.NodeID(fs.state.SelfName),
		Addrs:    parseAddrStrings(fs.state.SelfAddrs),
		Caps:     relay.DefaultCaps(),
		Version:  relay.Version,
		LastSeen: time.Now(),
		Online:   true,
	}
}

func deviceToJSON(d core.Device, sig []byte) deviceJSON {
	addrs := make([]string, len(d.Addrs))
	for i, a := range d.Addrs {
		addrs[i] = a.String()
	}
	return deviceJSON{
		PeerID:       hex.EncodeToString(d.PeerID[:]),
		Name:         string(d.Name),
		Addrs:        addrs,
		Caps:         d.Caps,
		Version:      d.Version,
		LastSeenUnix: d.LastSeen.Unix(),
		Online:       d.Online,
		Sig:          hex.EncodeToString(sig),
	}
}

func deviceFromJSON(dj deviceJSON) (core.Device, error) {
	id, err := decodePeer(dj.PeerID)
	if err != nil {
		return core.Device{}, err
	}
	return core.Device{
		PeerID:   id,
		Name:     core.NodeID(dj.Name),
		Addrs:    parseAddrStrings(dj.Addrs),
		Caps:     dj.Caps,
		Version:  dj.Version,
		LastSeen: time.Unix(dj.LastSeenUnix, 0),
		Online:   dj.Online,
	}, nil
}
