package vault

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
)

// Vault sync (M8, R74): secrets move between the owner's devices over
// the M1 control stream (0x01) by calling the peer's VaultService —
// the same three RPCs the CLI and console use, so there is exactly
// one Put/Get/List implementation and one place where R145 is enforced
// (SCOPE §1: one fact, one place). No new wire protocol is invented:
// the pull + push-notice + periodic cadence mirrors the I2 roster
// distribution (relay.RosterSyncHandler / Syncer / RosterWatcher).
//
//   - Push: after a local PutSecret the daemon calls PushSecret,
//     which dials every roster peer's control plane and PutSecrets
//     the value there. Best-effort: a peer that is offline misses
//     the push and converges on its next pull.
//   - Pull: SyncOnce lists each peer's secrets and fetches the names
//     missing locally. A name already present locally is never
//     overwritten by a pull (first-writer-wins per device): without
//     versions in the frozen proto there is no safe way to decide
//     which of two concurrent same-name writes is newer, so V1
//     assumes one writer at a time for a given name and documents
//     the limit here instead of guessing.
//   - Periodic: Run pulls on start, every Interval, and on Trigger
//     (roster change, manager connection). The 5-minute cadence is
//     the same basis as the roster syncer's: secrets change rarely,
//     and the push makes the common case converge in seconds.
//
// The syncer never logs secret values — only device names, secret
// names (metadata, same as ListSecrets returns) and counts.
const VaultSyncInterval = 5 * time.Minute

// pullPeerTimeout bounds one peer's pull (dial + ListSecrets + the
// GetSecrets that follow) and pushPeerTimeout one peer's push.
const (
	pullPeerTimeout = 30 * time.Second
	pushPeerTimeout = 30 * time.Second
)

// RemoteVault is one peer's VaultService as the syncer sees it: the
// same three methods, reached over that peer's control plane (QUIC
// 0x01 control stream, control.DialPeer in production). The daemon
// wires it; tests inject a fake.
type RemoteVault interface {
	ListSecrets(ctx context.Context) ([]string, error)
	GetSecret(ctx context.Context, name string) ([]byte, error)
	PutSecret(ctx context.Context, name string, secret []byte) error
}

// Syncer pulls secrets from roster peers and pushes local puts to them.
type Syncer struct {
	// Store names the roster peers (identity.Store.Roster).
	Store identity.Store
	// Vault is the local vault (pulls write here, pushes read here).
	Vault Vault
	// Self is this device's PeerID; it is skipped in the peer list.
	Self core.PeerID
	// DialPeer dials one peer's VaultService. Required: SyncOnce and
	// PushSecret fail without it. The returned close func closes the
	// underlying stream; the syncer always calls it.
	DialPeer func(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (RemoteVault, func(), error)
	// Interval is the periodic pull cadence; zero means VaultSyncInterval.
	Interval time.Duration
	// Logger, if non-nil, receives one line per attempt outcome.
	Logger interface {
		Printf(format string, args ...any)
	}

	mu        sync.Mutex
	triggerCh chan struct{}
	once      sync.Once
}

func (s *Syncer) logf(format string, args ...any) {
	if s.Logger != nil {
		s.Logger.Printf(format, args...)
	}
}

func (s *Syncer) interval() time.Duration {
	if s.Interval > 0 {
		return s.Interval
	}
	return VaultSyncInterval
}

func (s *Syncer) init() {
	s.once.Do(func() {
		s.triggerCh = make(chan struct{}, 1)
	})
}

// Trigger requests an immediate pull. It never blocks: concurrent
// triggers coalesce into one pending pull.
func (s *Syncer) Trigger() {
	s.init()
	select {
	case s.triggerCh <- struct{}{}:
	default:
	}
}

// Run pulls immediately, then every Interval and on every Trigger,
// until ctx ends. A failed pull is logged and retried next time; the
// local vault is never touched by a failure.
func (s *Syncer) Run(ctx context.Context) {
	s.init()
	s.syncOnce(ctx)
	ticker := time.NewTicker(s.interval())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.syncOnce(ctx)
		case <-s.triggerCh:
			s.syncOnce(ctx)
		}
	}
}

// SyncOnce runs one pull across all roster peers and returns how many
// new secrets arrived. It returns an error only when the roster cannot
// be read, DialPeer is unset, or every peer failed; a single peer's
// failure is logged and the other peers still sync.
func (s *Syncer) SyncOnce(ctx context.Context) (int, error) {
	s.init()
	return s.syncOnce(ctx)
}

func (s *Syncer) syncOnce(ctx context.Context) (int, error) {
	if s.DialPeer == nil {
		return 0, fmt.Errorf("vault sync: no DialPeer configured (daemon wiring)")
	}
	roster, err := s.Store.Roster()
	if err != nil {
		return 0, fmt.Errorf("vault sync: cannot read roster: %w", err)
	}
	var pulled int
	var failed int
	for _, dev := range roster {
		if dev.PeerID == s.Self || len(dev.Addrs) == 0 {
			continue
		}
		n, err := s.pullFromPeer(ctx, dev)
		if err != nil {
			failed++
			s.logf("vault sync: pull from %s failed: %v", dev.Name, err)
			continue
		}
		pulled += n
	}
	if pulled > 0 {
		s.logf("vault sync: pulled %d new secret(s)", pulled)
	}
	if failed > 0 {
		return pulled, fmt.Errorf("vault sync: %d peer(s) failed to pull", failed)
	}
	return pulled, nil
}

// pullFromPeer fetches the names this device lacks from one peer.
func (s *Syncer) pullFromPeer(ctx context.Context, dev core.Device) (int, error) {
	pctx, cancel := context.WithTimeout(ctx, pullPeerTimeout)
	defer cancel()
	remote, closeFn, err := s.DialPeer(pctx, dev.PeerID, dev.Addrs)
	if err != nil {
		return 0, err
	}
	defer closeFn()
	names, err := remote.ListSecrets(pctx)
	if err != nil {
		return 0, fmt.Errorf("list secrets on %s: %w", dev.Name, err)
	}
	local, err := s.Vault.List(pctx)
	if err != nil {
		return 0, fmt.Errorf("list local secrets: %w", err)
	}
	have := make(map[string]bool, len(local))
	for _, n := range local {
		have[n] = true
	}
	var pulled int
	for _, name := range names {
		if have[name] {
			continue
		}
		secret, err := remote.GetSecret(pctx, name)
		if err != nil {
			s.logf("vault sync: get %q from %s failed: %v", name, dev.Name, err)
			continue
		}
		if err := s.Vault.Put(pctx, name, secret); err != nil {
			s.logf("vault sync: store %q from %s failed: %v", name, dev.Name, err)
			continue
		}
		pulled++
	}
	return pulled, nil
}

// PushSecret pushes one locally-stored secret to every roster peer
// (best-effort): it is called after a local PutSecret, so the common
// case converges in seconds instead of waiting for the peer's next
// periodic pull. It returns an error when any peer's push failed;
// the caller logs it — a failed push is never fatal, the peer's
// periodic pull is the backstop.
func (s *Syncer) PushSecret(ctx context.Context, name string) error {
	if s.DialPeer == nil {
		return fmt.Errorf("vault sync: no DialPeer configured (daemon wiring)")
	}
	secret, err := s.Vault.Get(ctx, name)
	if err != nil {
		return fmt.Errorf("vault sync: push %q: %w", name, err)
	}
	roster, err := s.Store.Roster()
	if err != nil {
		return fmt.Errorf("vault sync: cannot read roster: %w", err)
	}
	var failed int
	var pushed int
	for _, dev := range roster {
		if dev.PeerID == s.Self || len(dev.Addrs) == 0 {
			continue
		}
		pctx, cancel := context.WithTimeout(ctx, pushPeerTimeout)
		remote, closeFn, err := s.DialPeer(pctx, dev.PeerID, dev.Addrs)
		if err != nil {
			cancel()
			failed++
			s.logf("vault sync: push %q to %s failed (dial): %v", name, dev.Name, err)
			continue
		}
		err = remote.PutSecret(pctx, name, secret)
		closeFn()
		cancel()
		if err != nil {
			failed++
			s.logf("vault sync: push %q to %s failed: %v", name, dev.Name, err)
			continue
		}
		pushed++
	}
	if failed > 0 {
		return fmt.Errorf("vault sync: push %q reached %d peer(s), %d failed", name, pushed, failed)
	}
	return nil
}
