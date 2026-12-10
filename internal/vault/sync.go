package vault

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
)

// Vault sync (M8, R74): secrets move between the owner's devices over
// the M1 control stream (0x01) by calling the peer's VaultService —
// the same three RPCs the CLI and console use, so there is exactly
// one Put/Get/List implementation and one place where R145 is enforced
// (SCOPE §1: one fact, one place). No new wire protocol is invented:
// the pull + push-notice + periodic cadence mirrors the I2 roster
// distribution (relay.RosterSyncHandler / Syncer / RosterWatcher).
//
//   - Push: after a local PutSecret the daemon calls
//     PushSecretWithRetry, which dials every roster peer's control
//     plane and PutSecrets the value there. Best-effort: a peer that
//     is offline misses the push and converges on its next pull.
//     Two guards stop the push from becoming a storm (acceptance
//     M-1): the VaultService fires OnPut only when the stored value
//     actually changes (an identical re-Put from a peer never
//     re-fires), and the syncer backs off per peer (exponential
//     cooldown, capped — the circuit breaker) instead of hot
//     retrying a failing dial.
//   - Pull: SyncOnce lists each peer's secrets and fetches the ones
//     that are missing locally or newer than the local copy: the
//     fetched version decides (remote wins only when strictly
//     newer; a legacy version-0 value never overwrites a versioned
//     local one). A name already present locally at an equal or
//     newer version is never overwritten by a pull. Before versions
//     (I5-E1) the pull was first-writer-wins per device, which left
//     a node that missed a push holding a stale value forever.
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
// pushPeerTimeout is 10s (I5-D2, M-1; was 30s): the dial fans out
// across the peer's addresses in parallel and a healthy handshake
// completes in ~1s even to the far node (~330ms RTT), so 10s is
// generous for a live peer — and a dead peer used to stall the whole
// serial round for the full 30s, dragging every other peer's push
// behind it (A4: one slow peer held the echo at 10 rounds/minute).
// The daemon's OnPut context (30s) is the outer bound on a retry
// call; the per-peer breaker still opens on failure.
const (
	pullPeerTimeout = 30 * time.Second
	pushPeerTimeout = 10 * time.Second
)

// RemoteVault is one peer's VaultService as the syncer sees it: the
// same three methods, reached over that peer's control plane (QUIC
// 0x01 control stream, control.DialPeer in production). The daemon
// wires it; tests inject a fake.
//
// Versioned (I5-E1): GetSecret returns the stored version with the
// value, and PutSecret carries the version the value was stored
// under — the receiver adopts it only when newer. A version-0 value
// is a legacy entry; the sender stamps its own PeerID as the origin
// (see PushSecret) so the receiver can still order it against
// other legacy writes.
type RemoteVault interface {
	ListSecrets(ctx context.Context) ([]string, error)
	GetSecret(ctx context.Context, name string) ([]byte, Version, error)
	PutSecret(ctx context.Context, name string, secret []byte, ver Version) error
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
	// PushBaseDelay is the first backoff delay after a failed push
	// to a peer (default 1s); PushMaxDelay caps the per-peer
	// cooldown (default 5m); PushMaxAttempts caps one
	// PushSecretWithRetry call (default 5). Zero means the default.
	// See PushSecret: the per-peer cooldown is the circuit breaker
	// (it opens on failure and half-opens at nextTry), and the
	// 5-minute periodic pull is the recovery probe after the retry
	// budget is spent.
	PushBaseDelay   time.Duration
	PushMaxDelay    time.Duration
	PushMaxAttempts int

	mu        sync.Mutex
	triggerCh chan struct{}
	once      sync.Once

	// pushMu guards pushState: the per-peer push circuit breaker.
	pushMu    sync.Mutex
	pushState map[core.PeerID]pushPeerState
}

// pushPeerState is one peer's push breaker: failures counts
// consecutive failed pushes, nextTry is when the peer may be dialed
// again (the half-open probe time).
type pushPeerState struct {
	failures int
	nextTry  time.Time
}

func (s *Syncer) pushBaseDelay() time.Duration {
	if s.PushBaseDelay > 0 {
		return s.PushBaseDelay
	}
	return time.Second
}

func (s *Syncer) pushMaxDelay() time.Duration {
	if s.PushMaxDelay > 0 {
		return s.PushMaxDelay
	}
	return 5 * time.Minute
}

func (s *Syncer) pushMaxAttempts() int {
	if s.PushMaxAttempts > 0 {
		return s.PushMaxAttempts
	}
	return 5
}

// pushCooldown returns the delay for a peer with n consecutive
// failures: base doubling, capped at the max.
func (s *Syncer) pushCooldown(n int) time.Duration {
	d := s.pushBaseDelay()
	for i := 1; i < n; i++ {
		d *= 2
		if d >= s.pushMaxDelay() {
			return s.pushMaxDelay()
		}
	}
	if d > s.pushMaxDelay() {
		return s.pushMaxDelay()
	}
	return d
}

// inPushCooldown reports whether a peer's breaker is open, and when
// it half-opens.
func (s *Syncer) inPushCooldown(peer core.PeerID) (bool, time.Time) {
	s.pushMu.Lock()
	defer s.pushMu.Unlock()
	st, ok := s.pushState[peer]
	if !ok {
		return false, time.Time{}
	}
	if time.Now().Before(st.nextTry) {
		return true, st.nextTry
	}
	return false, time.Time{}
}

// recordPushFailure opens (or extends) a peer's breaker.
func (s *Syncer) recordPushFailure(peer core.PeerID) {
	s.pushMu.Lock()
	defer s.pushMu.Unlock()
	if s.pushState == nil {
		s.pushState = map[core.PeerID]pushPeerState{}
	}
	st := s.pushState[peer]
	st.failures++
	st.nextTry = time.Now().Add(s.pushCooldown(st.failures))
	s.pushState[peer] = st
}

// resetPushState closes a peer's breaker after a successful push.
func (s *Syncer) resetPushState(peer core.PeerID) {
	s.pushMu.Lock()
	defer s.pushMu.Unlock()
	delete(s.pushState, peer)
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

// pullFromPeer fetches the names this device lacks — or holds at an
// older version — from one peer. The fetched version decides: a
// remote value is adopted only when its version is strictly newer
// than the local one (or the name is missing locally). A legacy
// version-0 value never overwrites a versioned local copy, and a
// local value at an equal version is never overwritten (same write
// event, same value).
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
		secret, ver, err := remote.GetSecret(pctx, name)
		if err != nil {
			s.logf("vault sync: get %q from %s failed: %v", name, dev.Name, err)
			continue
		}
		if have[name] {
			localVer, err := s.Vault.Version(pctx, name)
			if err != nil {
				s.logf("vault sync: version %q failed: %v", name, err)
				continue
			}
			if ver.Compare(localVer) <= 0 {
				continue
			}
		}
		changed, err := s.Vault.PutVersioned(pctx, name, secret, ver)
		if err != nil {
			s.logf("vault sync: store %q from %s failed: %v", name, dev.Name, err)
			continue
		}
		if changed {
			pulled++
		}
	}
	return pulled, nil
}

// PushSecret pushes one locally-stored secret to every roster peer
// (best-effort): it is called after a local PutSecret, so the common
// case converges in seconds instead of waiting for the peer's next
// periodic pull. It returns an error when any peer's push failed;
// the caller logs it — a failed push is never fatal, the peer's
// periodic pull is the backstop.
//
// Hot-retry guard (acceptance M-1, fix-i4-review1): a peer whose push
// just failed is NOT dialed again until its cooldown expires
// (exponential backoff, capped — the circuit breaker); a skipped peer
// is logged, not an error. When every peer is skipped (all breakers
// open) the call returns an error so a retrying caller keeps waiting
// instead of reporting a success that pushed nothing. Use
// PushSecretWithRetry for the bounded retry loop; a single PushSecret
// is one round only.
//
// Concurrency (I5-D2, M-1): peers are pushed concurrently, not in a
// serial loop — one slow or dead peer used to stall the whole round
// behind its own dial timeout, delaying the push to healthy peers
// (and, in the echo, throttling the storm instead of bounding it).
// Each peer still gets its own timeout and its own breaker state;
// the round's wall time is the slowest peer's, not the sum.
func (s *Syncer) PushSecret(ctx context.Context, name string) error {
	if s.DialPeer == nil {
		return fmt.Errorf("vault sync: no DialPeer configured (daemon wiring)")
	}
	// Versioned (I5-E1): the push carries the version the value was
	// stored under, so the receiver can refuse a stale echo. A
	// legacy entry has the zero version; the push stamps the
	// sender's own PeerID as its origin (counter stays 0) so the
	// receiver can still order it against other legacy writes —
	// the version travels with the value, never re-assigned by a
	// forwarder, except for this zero-origin stamp.
	secret, ver, err := s.Vault.GetVersioned(ctx, name)
	if err != nil {
		return fmt.Errorf("vault sync: push %q: %w", name, err)
	}
	if ver.Origin == (core.PeerID{}) {
		ver.Origin = s.Self
	}
	roster, err := s.Store.Roster()
	if err != nil {
		return fmt.Errorf("vault sync: cannot read roster: %w", err)
	}
	var targets []core.Device
	for _, dev := range roster {
		if dev.PeerID == s.Self || len(dev.Addrs) == 0 {
			continue
		}
		targets = append(targets, dev)
	}
	var mu sync.Mutex
	var failed, pushed, skipped int
	var wg sync.WaitGroup
	for _, dev := range targets {
		dev := dev
		if inCooldown, nextTry := s.inPushCooldown(dev.PeerID); inCooldown {
			skipped++
			s.logf("vault sync: push %q to %s skipped (backoff until %s)", name, dev.Name, nextTry.Format(time.RFC3339))
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			pctx, cancel := context.WithTimeout(ctx, pushPeerTimeout)
			defer cancel()
			remote, closeFn, err := s.DialPeer(pctx, dev.PeerID, dev.Addrs)
			if err != nil {
				mu.Lock()
				failed++
				mu.Unlock()
				s.recordPushFailure(dev.PeerID)
				s.logf("vault sync: push %q to %s failed (dial) [dial:%s]: %v", name, dev.Name, relay.ClassifyDialError(err), err)
				return
			}
			err = remote.PutSecret(pctx, name, secret, ver)
			closeFn()
			if err != nil {
				mu.Lock()
				failed++
				mu.Unlock()
				s.recordPushFailure(dev.PeerID)
				s.logf("vault sync: push %q to %s failed: %v", name, dev.Name, err)
				return
			}
			s.resetPushState(dev.PeerID)
			mu.Lock()
			pushed++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if failed > 0 {
		return fmt.Errorf("vault sync: push %q reached %d peer(s), %d failed", name, pushed, failed)
	}
	if pushed == 0 && skipped > 0 {
		return fmt.Errorf("vault sync: push %q skipped for all %d peer(s) (backoff)", name, skipped)
	}
	return nil
}

// PushSecretWithRetry pushes with exponential backoff: up to
// PushMaxAttempts rounds, sleeping base, base*2, base*4… (capped at
// PushMaxDelay) between rounds, ctx-aware. It returns nil as soon as
// a round succeeds (or has nothing left to push) and the last error
// when the budget is spent — after that the push stops (the breaker
// stays open) until the next local put or the peer's periodic pull
// probes again. The daemon's OnPut hook calls this, not PushSecret.
func (s *Syncer) PushSecretWithRetry(ctx context.Context, name string) error {
	attempts := s.pushMaxAttempts()
	delay := s.pushBaseDelay()
	var lastErr error
	for i := 0; i < attempts; i++ {
		if err := s.PushSecret(ctx, name); err == nil {
			return nil
		} else {
			lastErr = err
		}
		if i+1 < attempts {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
			delay *= 2
			if delay > s.pushMaxDelay() {
				delay = s.pushMaxDelay()
			}
		}
	}
	return lastErr
}
