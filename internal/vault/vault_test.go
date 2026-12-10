package vault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
	"github.com/medivhc/nexus-go/internal/identity"
	"github.com/medivhc/nexus-go/internal/relay"
)

func TestFileVaultRoundTrip(t *testing.T) {
	ctx := context.Background()
	v, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put(ctx, "github-token", []byte("ghp-test-secret-value")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := v.Get(ctx, "github-token")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got) != "ghp-test-secret-value" {
		t.Fatalf("Get = %q, want the stored secret", got)
	}
	// Overwrite replaces (last writer wins).
	if err := v.Put(ctx, "github-token", []byte("second-value")); err != nil {
		t.Fatalf("Put overwrite: %v", err)
	}
	got, err = v.Get(ctx, "github-token")
	if err != nil || string(got) != "second-value" {
		t.Fatalf("Get after overwrite = %q, %v", got, err)
	}
	// List is sorted and holds names only.
	if err := v.Put(ctx, "aaa", []byte("1")); err != nil {
		t.Fatal(err)
	}
	if err := v.Put(ctx, "zzz", []byte("2")); err != nil {
		t.Fatal(err)
	}
	names, err := v.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"aaa", "github-token", "zzz"}
	if len(names) != len(want) {
		t.Fatalf("List = %v, want %v", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("List = %v, want %v", names, want)
		}
	}
}

func TestFileVaultGetMissing(t *testing.T) {
	ctx := context.Background()
	v, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Get(ctx, "no-such-secret")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get missing = %v, want ErrNotFound", err)
	}
}

func TestFileVaultNameValidation(t *testing.T) {
	ctx := context.Background()
	v, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", ".", "..", "a/b", "a\\b", "a b", "a:b", "-lead", ".lead", strings.Repeat("a", 129)} {
		if err := v.Put(ctx, bad, []byte("x")); !errors.Is(err, ErrInvalidName) {
			t.Errorf("Put(%q) = %v, want ErrInvalidName", bad, err)
		}
		if _, err := v.Get(ctx, bad); !errors.Is(err, ErrInvalidName) {
			t.Errorf("Get(%q) = %v, want ErrInvalidName", bad, err)
		}
	}
	// Edge-valid names store fine.
	for _, good := range []string{"a", "a.b-c_d", "UPPER-1.2_3"} {
		if err := v.Put(ctx, good, []byte("x")); err != nil {
			t.Errorf("Put(%q) = %v, want nil", good, err)
		}
	}
}

func TestFileVaultRejectsEmptyAndOversize(t *testing.T) {
	ctx := context.Background()
	v, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put(ctx, "empty", nil); !errors.Is(err, ErrEmptySecret) {
		t.Fatalf("Put empty = %v, want ErrEmptySecret", err)
	}
	if err := v.Put(ctx, "big", bytes.Repeat([]byte("x"), MaxSecretBytes+1)); !errors.Is(err, ErrSecretTooLarge) {
		t.Fatalf("Put oversize = %v, want ErrSecretTooLarge", err)
	}
}

// TestFileVaultRejectsRecoveryCode (R145) uses REAL recovery shares
// from a manager store: one share alone, and the full three-share
// code, must both be refused — whatever the secret is named.
func TestFileVaultRejectsRecoveryCode(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	mgr, err := identity.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.InitAsManager(); err != nil {
		t.Fatal(err)
	}
	shares, err := mgr.SplitRecoveryShares()
	if err != nil {
		t.Fatal(err)
	}
	if len(shares) != 3 {
		t.Fatalf("SplitRecoveryShares returned %d shares, want 3", len(shares))
	}

	v, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// One share as the whole value.
	if err := v.Put(ctx, "my-backup", []byte(shares[0])); !errors.Is(err, ErrRecoveryCode) {
		t.Fatalf("Put(one share) = %v, want ErrRecoveryCode", err)
	}
	// The full code, shares separated by newlines (how a user copies it).
	if err := v.Put(ctx, "my-backup", []byte(strings.Join(shares, "\n"))); !errors.Is(err, ErrRecoveryCode) {
		t.Fatalf("Put(full code) = %v, want ErrRecoveryCode", err)
	}
	// A share embedded in a longer value is still a recovery code.
	if err := v.Put(ctx, "notes", []byte("my code is "+shares[1]+" keep it safe")); !errors.Is(err, ErrRecoveryCode) {
		t.Fatalf("Put(embedded share) = %v, want ErrRecoveryCode", err)
	}
	// And the error message must say why, in plain language.
	err = v.Put(ctx, "x", []byte(shares[2]))
	if err == nil || !strings.Contains(err.Error(), "R145") {
		t.Fatalf("Put(share) error = %v, want it to name R145", err)
	}
	// Nothing was stored: List stays empty.
	names, err := v.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 0 {
		t.Fatalf("List after refused puts = %v, want empty", names)
	}
	// An ordinary secret with a recovery-sounding NAME still stores:
	// the check is on the value, not the name.
	if err := v.Put(ctx, "recovery-code", []byte("not-a-real-share")); err != nil {
		t.Fatalf("Put ordinary value under recovery-ish name = %v, want nil", err)
	}
}

// TestFileVaultCiphertextHidesPlaintext is the M12 redaction proof at
// the storage layer: after a Put, no file under the state directory
// contains the secret in the clear — not the .enc file, not the key
// file — and both are 0600.
func TestFileVaultCiphertextHidesPlaintext(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	v, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("s3cr3t-plaintext-marker-9f27")
	if err := v.Put(ctx, "api-key", secret); err != nil {
		t.Fatal(err)
	}
	var files []string
	if err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() {
			files = append(files, p)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no files written under the state directory")
	}
	for _, p := range files {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, secret) {
			t.Fatalf("file %s contains the secret in plaintext", p)
		}
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("file %s has mode %o, want 0600", p, st.Mode().Perm())
		}
	}
	// The key file exists and is 32 bytes of non-secret randomness.
	key, err := os.ReadFile(filepath.Join(dir, keyFileName))
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != keyLen {
		t.Fatalf("key file = %d bytes, want %d", len(key), keyLen)
	}
	if bytes.Contains(key, secret) {
		t.Fatal("key file contains the secret")
	}
}

func TestFileVaultCorruptFile(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	v, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put(ctx, "k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	encPath := filepath.Join(dir, secretsDirName, "k.enc")
	raw, err := os.ReadFile(encPath)
	if err != nil {
		t.Fatal(err)
	}
	// Flip a ciphertext byte: GCM authentication must fail.
	raw[len(raw)-1] ^= 0xff
	if err := os.WriteFile(encPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Get(ctx, "k"); err == nil {
		t.Fatal("Get tampered file succeeded, want a decryption error")
	}
	// Bad magic is refused, never decrypted as if it were ours.
	if err := os.WriteFile(encPath, []byte("GARBAGEGARBAGEGARBAGE"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Get(ctx, "k"); err == nil {
		t.Fatal("Get bad-magic file succeeded, want an error")
	}
}

func TestFileVaultConcurrent(t *testing.T) {
	ctx := context.Background()
	v, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := fmt.Sprintf("key-%d", i)
			if err := v.Put(ctx, name, []byte(fmt.Sprintf("value-%d", i))); err != nil {
				t.Errorf("Put %s: %v", name, err)
				return
			}
			got, err := v.Get(ctx, name)
			if err != nil {
				t.Errorf("Get %s: %v", name, err)
				return
			}
			if string(got) != fmt.Sprintf("value-%d", i) {
				t.Errorf("Get %s = %q, want value-%d", name, got, i)
			}
		}(i)
	}
	wg.Wait()
}

// --- syncer tests: two FileVaults, a fake DialPeer ---

// fakeRemoteVault adapts a Vault to the RemoteVault interface. It
// routes through the versioned store calls, like the real RPC path
// does (clientVault -> VaultService.PutSecret with version fields).
type fakeRemoteVault struct{ v Vault }

func (f fakeRemoteVault) ListSecrets(ctx context.Context) ([]string, error) {
	return f.v.List(ctx)
}
func (f fakeRemoteVault) GetSecret(ctx context.Context, name string) ([]byte, Version, error) {
	return f.v.GetVersioned(ctx, name)
}
func (f fakeRemoteVault) PutSecret(ctx context.Context, name string, secret []byte, ver Version) error {
	_, err := f.v.PutVersioned(ctx, name, secret, ver)
	return err
}

// newTwoDeviceStore builds a manager store whose roster holds self
// plus one peer (the pattern control's newManagerStore uses): the
// syncer reads its peer list from here.
func newTwoDeviceStore(t *testing.T, dir, selfName, peerName string) (*identity.FileStore, core.PeerID, core.PeerID) {
	t.Helper()
	s, err := identity.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	root, err := s.InitAsManager()
	if err != nil {
		t.Fatal(err)
	}
	self, _ := s.Self()
	add := func(id core.PeerID, name string) {
		dev := core.Device{
			PeerID:  id,
			Name:    core.NodeID(name),
			Addrs:   []netip.AddrPort{netip.MustParseAddrPort("10.144.144.9:4433")},
			Caps:    core.CapabilitySet(relay.DefaultCaps()),
			Version: relay.Version,
			Online:  true,
		}
		sig, err := identity.SignDevice(root, dev)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.AddDevice(dev, sig); err != nil {
			t.Fatal(err)
		}
	}
	add(self, selfName)
	peerID, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	add(peerID, peerName)
	return s, self, peerID
}

func TestSyncerPullsMissingSecrets(t *testing.T) {
	ctx := context.Background()
	local, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	remote, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Put(ctx, "shared-one", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := remote.Put(ctx, "shared-two", []byte("two")); err != nil {
		t.Fatal(err)
	}
	// Local already has shared-two with its own value: a pull must
	// NOT overwrite it (first-writer-wins per device, sync.go).
	if err := local.Put(ctx, "shared-two", []byte("local-value")); err != nil {
		t.Fatal(err)
	}
	if err := local.Put(ctx, "local-only", []byte("mine")); err != nil {
		t.Fatal(err)
	}

	store, self, peerID := newTwoDeviceStore(t, t.TempDir(), "local-dev", "peer-dev")
	syncer := &Syncer{
		Store: store,
		Vault: local,
		Self:  self,
		DialPeer: func(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (RemoteVault, func(), error) {
			if peer != peerID {
				t.Errorf("DialPeer called for unexpected peer %x", peer)
			}
			return fakeRemoteVault{remote}, func() {}, nil
		},
	}
	pulled, err := syncer.SyncOnce(ctx)
	if err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}
	if pulled != 1 {
		t.Fatalf("SyncOnce pulled %d, want 1 (shared-one only)", pulled)
	}
	got, err := local.Get(ctx, "shared-one")
	if err != nil || string(got) != "one" {
		t.Fatalf("Get shared-one after pull = %q, %v", got, err)
	}
	got, err = local.Get(ctx, "shared-two")
	if err != nil || string(got) != "local-value" {
		t.Fatalf("Get shared-two after pull = %q (local value must survive), %v", got, err)
	}
}

func TestSyncerPushesOnPut(t *testing.T) {
	ctx := context.Background()
	local, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	remote, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := local.Put(ctx, "pushed", []byte("push-value")); err != nil {
		t.Fatal(err)
	}
	store, self, _ := newTwoDeviceStore(t, t.TempDir(), "local-dev", "peer-dev")
	var dials int
	syncer := &Syncer{
		Store: store,
		Vault: local,
		Self:  self,
		DialPeer: func(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (RemoteVault, func(), error) {
			dials++
			return fakeRemoteVault{remote}, func() {}, nil
		},
	}
	if err := syncer.PushSecret(ctx, "pushed"); err != nil {
		t.Fatalf("PushSecret: %v", err)
	}
	if dials != 1 {
		t.Fatalf("PushSecret dialed %d peers, want 1", dials)
	}
	got, err := remote.Get(ctx, "pushed")
	if err != nil || string(got) != "push-value" {
		t.Fatalf("remote Get pushed = %q, %v", got, err)
	}
	// Pushing a name with no local secret is an error, not a silent no-op.
	if err := syncer.PushSecret(ctx, "absent"); err == nil {
		t.Fatal("PushSecret(absent) succeeded, want an error")
	}
}

// TestPushSecretPushesPeersConcurrently (I5-D2, M-1): a slow peer must
// not stall the push to a fast peer — the round's wall time is the
// slowest peer's, not the sum. One peer blocks 500ms in DialPeer;
// the round must finish well under 1000ms and both peers must still
// receive the secret.
func TestPushSecretPushesPeersConcurrently(t *testing.T) {
	ctx := context.Background()
	local, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	slowRemote, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fastRemote, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := local.Put(ctx, "pushed", []byte("push-value")); err != nil {
		t.Fatal(err)
	}
	store, self, _ := newTwoDeviceStore(t, t.TempDir(), "local-dev", "slow-dev")
	// Second peer: add a fast device to the same roster.
	root, err := store.Root()
	if err != nil {
		t.Fatal(err)
	}
	fastID, _, err := identity.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	fastDev := core.Device{
		PeerID:  fastID,
		Name:    core.NodeID("fast-dev"),
		Addrs:   []netip.AddrPort{netip.MustParseAddrPort("10.144.144.10:4433")},
		Caps:    core.CapabilitySet(relay.DefaultCaps()),
		Version: relay.Version,
		Online:  true,
	}
	sig, err := identity.SignDevice(root, fastDev)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddDevice(fastDev, sig); err != nil {
		t.Fatal(err)
	}
	var dials int32
	syncer := &Syncer{
		Store: store,
		Vault: local,
		Self:  self,
		DialPeer: func(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (RemoteVault, func(), error) {
			atomic.AddInt32(&dials, 1)
			if peer == fastID {
				return fakeRemoteVault{fastRemote}, func() {}, nil
			}
			time.Sleep(500 * time.Millisecond)
			return fakeRemoteVault{slowRemote}, func() {}, nil
		},
	}
	start := time.Now()
	if err := syncer.PushSecret(ctx, "pushed"); err != nil {
		t.Fatalf("PushSecret: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 900*time.Millisecond {
		t.Fatalf("PushSecret took %v with one 500ms peer, want < 900ms (peers push concurrently)", elapsed)
	}
	if atomic.LoadInt32(&dials) != 2 {
		t.Fatalf("PushSecret dialed %d peers, want 2", dials)
	}
	for _, remote := range []Vault{slowRemote, fastRemote} {
		got, err := remote.Get(ctx, "pushed")
		if err != nil || string(got) != "push-value" {
			t.Fatalf("remote Get pushed = %q, %v", got, err)
		}
	}
}

func TestSyncerSurvivesPeerFailure(t *testing.T) {
	ctx := context.Background()
	local, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store, self, _ := newTwoDeviceStore(t, t.TempDir(), "local-dev", "peer-dev")
	var logs []string
	syncer := &Syncer{
		Store: store,
		Vault: local,
		Self:  self,
		DialPeer: func(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (RemoteVault, func(), error) {
			return nil, nil, fmt.Errorf("dial refused (test)")
		},
		Logger: testLogger{&logs},
	}
	_, err = syncer.SyncOnce(ctx)
	if err == nil {
		t.Fatal("SyncOnce with a failing peer succeeded, want an error")
	}
	if len(logs) == 0 {
		t.Fatal("SyncOnce logged nothing for the failed peer")
	}
	// The local vault is untouched by the failure.
	names, err := local.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 0 {
		t.Fatalf("List after failed sync = %v, want empty", names)
	}
}

type testLogger struct{ out *[]string }

func (l testLogger) Printf(format string, args ...any) {
	*l.out = append(*l.out, fmt.Sprintf(format, args...))
}

// --- M-1 backoff / breaker tests (fix-i4-review1) ---

// newBackoffSyncer builds a two-device syncer whose DialPeer fails
// until failTimes calls have happened, then serves remote. It returns
// the syncer, the dial counter, and the remote vault.
func newBackoffSyncer(t *testing.T, failTimes int, base, max time.Duration, attempts int) (*Syncer, *atomic.Int32, Vault) {
	t.Helper()
	ctx := context.Background()
	local, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	remote, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := local.Put(ctx, "k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	store, self, _ := newTwoDeviceStore(t, t.TempDir(), "local-dev", "peer-dev")
	var dials atomic.Int32
	syncer := &Syncer{
		Store: store, Vault: local, Self: self,
		PushBaseDelay: base, PushMaxDelay: max, PushMaxAttempts: attempts,
		DialPeer: func(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (RemoteVault, func(), error) {
			if dials.Add(1) <= int32(failTimes) {
				return nil, nil, errors.New("dial tcp 10.144.144.9:4433: connect: connection refused")
			}
			return fakeRemoteVault{remote}, func() {}, nil
		},
	}
	return syncer, &dials, remote
}

// TestPushSecretBackoffSkipsCooldownPeer: after a failed push the
// peer's breaker is open — an immediate second round dials nothing
// (the old code dialed again on every OnPut, ~10 rounds a second
// during the degradation).
func TestPushSecretBackoffSkipsCooldownPeer(t *testing.T) {
	ctx := context.Background()
	syncer, dials, _ := newBackoffSyncer(t, 1<<30, 5*time.Minute, 5*time.Minute, 5)
	if err := syncer.PushSecret(ctx, "k"); err == nil {
		t.Fatal("first push to a dead peer succeeded, want an error")
	}
	if dials.Load() != 1 {
		t.Fatalf("first push dialed %d times, want 1", dials.Load())
	}
	// Second round, immediately: all peers in backoff, no new dial.
	if err := syncer.PushSecret(ctx, "k"); err == nil {
		t.Fatal("second push reported success with all peers in backoff, want an error")
	}
	if dials.Load() != 1 {
		t.Fatalf("second push dialed %d times, want 1 (breaker open)", dials.Load())
	}
}

// TestPushSecretWithRetryBackoffGrows: the retry loop waits base,
// base*2, base*4… between rounds and lands the push when the peer
// recovers — without ever dialing during a cooldown.
func TestPushSecretWithRetryBackoffGrows(t *testing.T) {
	ctx := context.Background()
	syncer, dials, remote := newBackoffSyncer(t, 3, 20*time.Millisecond, time.Second, 5)
	start := time.Now()
	if err := syncer.PushSecretWithRetry(ctx, "k"); err != nil {
		t.Fatalf("PushSecretWithRetry: %v", err)
	}
	elapsed := time.Since(start)
	if dials.Load() != 4 {
		t.Fatalf("dialed %d times, want 4 (3 failures + 1 success)", dials.Load())
	}
	// Sleeps were 20ms + 40ms + 80ms = 140ms; the loop cannot finish
	// faster than its own backoff.
	if elapsed < 120*time.Millisecond {
		t.Fatalf("retry finished in %v, want at least ~120ms of backoff", elapsed)
	}
	got, err := remote.Get(ctx, "k")
	if err != nil || string(got) != "v" {
		t.Fatalf("remote Get k = %q, %v (the push never landed)", got, err)
	}
}

// TestPushSecretWithRetryGivesUp: a peer that never recovers is
// dialed exactly PushMaxAttempts times, then the call gives up —
// the breaker stays open and the periodic pull is the backstop.
func TestPushSecretWithRetryGivesUp(t *testing.T) {
	ctx := context.Background()
	syncer, dials, _ := newBackoffSyncer(t, 1<<30, 5*time.Millisecond, time.Second, 3)
	if err := syncer.PushSecretWithRetry(ctx, "k"); err == nil {
		t.Fatal("retry to a dead peer succeeded, want an error")
	}
	if dials.Load() != 3 {
		t.Fatalf("dialed %d times, want 3 (PushMaxAttempts)", dials.Load())
	}
}

// TestPushSecretRecoversAfterCooldown: once the cooldown expires the
// peer is dialed again (half-open probe) and a success closes the
// breaker.
func TestPushSecretRecoversAfterCooldown(t *testing.T) {
	ctx := context.Background()
	syncer, dials, remote := newBackoffSyncer(t, 1, 20*time.Millisecond, time.Second, 5)
	if err := syncer.PushSecret(ctx, "k"); err == nil {
		t.Fatal("first push to a dead peer succeeded, want an error")
	}
	time.Sleep(50 * time.Millisecond) // past the 20ms cooldown
	if err := syncer.PushSecret(ctx, "k"); err != nil {
		t.Fatalf("push after cooldown: %v", err)
	}
	if dials.Load() != 2 {
		t.Fatalf("dialed %d times, want 2 (failed once, probed once)", dials.Load())
	}
	got, err := remote.Get(ctx, "k")
	if err != nil || string(got) != "v" {
		t.Fatalf("remote Get k = %q, %v", got, err)
	}
}

// --- versioned writes (I5-E1, M1) ---

func testPeerID(seed byte) core.PeerID {
	var id core.PeerID
	for i := range id {
		id[i] = seed
	}
	return id
}

// TestFileVaultLocalPutsAssignVersions: each local Put stamps the
// next counter under Self, and Version reports it.
func TestFileVaultLocalPutsAssignVersions(t *testing.T) {
	ctx := context.Background()
	v, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	self := testPeerID(0xA1)
	v.Self = self
	for i, val := range []string{"v1", "v2", "v3"} {
		if err := v.Put(ctx, "k", []byte(val)); err != nil {
			t.Fatal(err)
		}
		ver, err := v.Version(ctx, "k")
		if err != nil {
			t.Fatal(err)
		}
		if ver.Counter != uint64(i+1) || ver.Origin != self {
			t.Fatalf("after put #%d version = %+v, want (%d, self)", i+1, ver, i+1)
		}
	}
	// A missing name reports the zero version.
	ver, err := v.Version(ctx, "absent")
	if err != nil || !ver.IsZero() {
		t.Fatalf("Version(absent) = %+v, %v, want zero, nil", ver, err)
	}
}

// TestFileVaultVersionSurvivesRestart: reopening the same state dir
// keeps the version, and the next local Put continues the counter.
func TestFileVaultVersionSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	self := testPeerID(0xA2)
	v, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	v.Self = self
	if err := v.Put(ctx, "k", []byte("v1")); err != nil {
		t.Fatal(err)
	}
	if err := v.Put(ctx, "k", []byte("v2")); err != nil {
		t.Fatal(err)
	}
	// Reopen: same dir, fresh handle (a daemon restart).
	v2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	v2.Self = self
	ver, err := v2.Version(ctx, "k")
	if err != nil {
		t.Fatal(err)
	}
	if ver.Counter != 2 || ver.Origin != self {
		t.Fatalf("version after reopen = %+v, want (2, self)", ver)
	}
	if err := v2.Put(ctx, "k", []byte("v3")); err != nil {
		t.Fatal(err)
	}
	ver, err = v2.Version(ctx, "k")
	if err != nil {
		t.Fatal(err)
	}
	if ver.Counter != 3 {
		t.Fatalf("version after post-restart put = %+v, want counter 3", ver)
	}
}

// TestFileVaultLegacyEntryReadsZeroVersion: a secret file without a
// .ver sidecar (written by a pre-version binary) reads as the zero
// version and its value is still readable.
func TestFileVaultLegacyEntryReadsZeroVersion(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	v, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	v.Self = testPeerID(0xA3)
	if err := v.Put(ctx, "k", []byte("legacy-value")); err != nil {
		t.Fatal(err)
	}
	// Strip the sidecar: this is what a pre-version store looks like.
	if err := os.Remove(filepath.Join(dir, secretsDirName, "k.ver")); err != nil {
		t.Fatal(err)
	}
	v2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	ver, err := v2.Version(ctx, "k")
	if err != nil || !ver.IsZero() {
		t.Fatalf("legacy Version = %+v, %v, want zero, nil", ver, err)
	}
	got, err := v2.Get(ctx, "k")
	if err != nil || string(got) != "legacy-value" {
		t.Fatalf("legacy Get = %q, %v, want legacy-value", got, err)
	}
	// A local Put over a legacy entry starts the clock at 1.
	if err := v2.Put(ctx, "k", []byte("new-value")); err != nil {
		t.Fatal(err)
	}
	ver, err = v2.Version(ctx, "k")
	if err != nil || ver.Counter != 1 {
		t.Fatalf("version after put over legacy = %+v, %v, want counter 1", ver, err)
	}
}

// TestFileVaultPutVersionedRules covers the adoption rule directly:
// stale ignored, newer adopted, newer-same-value updates the version
// without reporting a change, legacy zero-vs-zero adopts, equal
// non-zero versions are ignored.
func TestFileVaultPutVersionedRules(t *testing.T) {
	ctx := context.Background()
	v, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a := testPeerID(0xA4)
	b := testPeerID(0xA5)
	newer := Version{Counter: 5, Origin: a}
	older := Version{Counter: 1, Origin: a}

	changed, err := v.PutVersioned(ctx, "k", []byte("v5"), newer)
	if err != nil || !changed {
		t.Fatalf("PutVersioned(new) = %v, %v, want true, nil", changed, err)
	}
	// Stale: ignored, value and version untouched.
	changed, err = v.PutVersioned(ctx, "k", []byte("v1"), older)
	if err != nil || changed {
		t.Fatalf("PutVersioned(stale) = %v, %v, want false, nil", changed, err)
	}
	if got, _ := v.Get(ctx, "k"); string(got) != "v5" {
		t.Fatalf("Get after stale = %q, want v5", got)
	}
	ver, _ := v.Version(ctx, "k")
	if ver != newer {
		t.Fatalf("Version after stale = %+v, want %+v", ver, newer)
	}
	// Equal non-zero version, different value: ignored (same write
	// event cannot carry two values).
	changed, err = v.PutVersioned(ctx, "k", []byte("other"), newer)
	if err != nil || changed {
		t.Fatalf("PutVersioned(equal) = %v, %v, want false, nil", changed, err)
	}
	// Newer version, same value: version advances, no change.
	six := Version{Counter: 6, Origin: b}
	changed, err = v.PutVersioned(ctx, "k", []byte("v5"), six)
	if err != nil || changed {
		t.Fatalf("PutVersioned(newer, same value) = %v, %v, want false, nil", changed, err)
	}
	ver, _ = v.Version(ctx, "k")
	if ver != six {
		t.Fatalf("Version after newer-same-value = %+v, want %+v", ver, six)
	}
	if got, _ := v.Get(ctx, "k"); string(got) != "v5" {
		t.Fatalf("Get after newer-same-value = %q, want v5", got)
	}
	// Legacy zero-vs-zero adopts (old last-writer-wins).
	changed, err = v.PutVersioned(ctx, "legacy", []byte("old"), Version{})
	if err != nil || !changed {
		t.Fatalf("PutVersioned(legacy first) = %v, %v, want true, nil", changed, err)
	}
	changed, err = v.PutVersioned(ctx, "legacy", []byte("older-still"), Version{})
	if err != nil || !changed {
		t.Fatalf("PutVersioned(legacy second) = %v, %v, want true, nil (legacy last-writer-wins)", changed, err)
	}
	if got, _ := v.Get(ctx, "legacy"); string(got) != "older-still" {
		t.Fatalf("legacy Get = %q, want older-still", got)
	}
	// But a legacy write never overwrites a versioned entry.
	changed, err = v.PutVersioned(ctx, "k", []byte("legacy-echo"), Version{})
	if err != nil || changed {
		t.Fatalf("PutVersioned(legacy over versioned) = %v, %v, want false, nil", changed, err)
	}
	if got, _ := v.Get(ctx, "k"); string(got) != "v5" {
		t.Fatalf("Get after legacy-over-versioned = %q, want v5", got)
	}
}

// TestSyncerPullAdoptsNewerVersion (I5-E1): a pull adopts a remote
// value only when its version is strictly newer; a local value at a
// newer version survives, and a missing name is still pulled.
func TestSyncerPullAdoptsNewerVersion(t *testing.T) {
	ctx := context.Background()
	local, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	remote, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	localID := testPeerID(0xB1)
	remoteID := testPeerID(0xB2)
	local.Self = localID
	remote.Self = remoteID

	// Local is newer on "mine-newer": two puts (v2) vs remote's one.
	if err := local.Put(ctx, "mine-newer", []byte("local-1")); err != nil {
		t.Fatal(err)
	}
	if err := local.Put(ctx, "mine-newer", []byte("local-2")); err != nil {
		t.Fatal(err)
	}
	if err := remote.Put(ctx, "mine-newer", []byte("remote-1")); err != nil {
		t.Fatal(err)
	}
	// Remote is newer on "theirs-newer": remote two puts, local one.
	if err := local.Put(ctx, "theirs-newer", []byte("local-1")); err != nil {
		t.Fatal(err)
	}
	if err := remote.Put(ctx, "theirs-newer", []byte("remote-1")); err != nil {
		t.Fatal(err)
	}
	if err := remote.Put(ctx, "theirs-newer", []byte("remote-2")); err != nil {
		t.Fatal(err)
	}
	// Missing locally: pulled whatever the version.
	if err := remote.Put(ctx, "missing", []byte("remote-only")); err != nil {
		t.Fatal(err)
	}

	store, self, peerID := newTwoDeviceStore(t, t.TempDir(), "local-dev", "peer-dev")
	syncer := &Syncer{
		Store: store,
		Vault: local,
		Self:  self,
		DialPeer: func(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (RemoteVault, func(), error) {
			if peer != peerID {
				t.Errorf("DialPeer called for unexpected peer %x", peer)
			}
			return fakeRemoteVault{remote}, func() {}, nil
		},
	}
	pulled, err := syncer.SyncOnce(ctx)
	if err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}
	if pulled != 2 {
		t.Fatalf("SyncOnce pulled %d, want 2 (theirs-newer + missing)", pulled)
	}
	if got, _ := local.Get(ctx, "mine-newer"); string(got) != "local-2" {
		t.Fatalf("mine-newer = %q, want local-2 (local version is newer)", got)
	}
	if got, _ := local.Get(ctx, "theirs-newer"); string(got) != "remote-2" {
		t.Fatalf("theirs-newer = %q, want remote-2 (remote version is newer)", got)
	}
	if got, _ := local.Get(ctx, "missing"); string(got) != "remote-only" {
		t.Fatalf("missing = %q, want remote-only", got)
	}
}

// TestSyncerPushSendsVersion (I5-E1): a push lands on the peer with
// the sender's version attached, so the peer orders it correctly.
func TestSyncerPushSendsVersion(t *testing.T) {
	ctx := context.Background()
	local, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	remote, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	local.Self = testPeerID(0xB3)
	if err := local.Put(ctx, "pushed", []byte("v1")); err != nil {
		t.Fatal(err)
	}
	if err := local.Put(ctx, "pushed", []byte("v2")); err != nil {
		t.Fatal(err)
	}
	store, self, _ := newTwoDeviceStore(t, t.TempDir(), "local-dev", "peer-dev")
	syncer := &Syncer{
		Store: store,
		Vault: local,
		Self:  self,
		DialPeer: func(ctx context.Context, peer core.PeerID, addrs []netip.AddrPort) (RemoteVault, func(), error) {
			return fakeRemoteVault{remote}, func() {}, nil
		},
	}
	if err := syncer.PushSecret(ctx, "pushed"); err != nil {
		t.Fatalf("PushSecret: %v", err)
	}
	got, err := remote.Get(ctx, "pushed")
	if err != nil || string(got) != "v2" {
		t.Fatalf("remote Get pushed = %q, %v", got, err)
	}
	lv, err := local.Version(ctx, "pushed")
	if err != nil {
		t.Fatal(err)
	}
	rv, err := remote.Version(ctx, "pushed")
	if err != nil {
		t.Fatal(err)
	}
	if rv != lv {
		t.Fatalf("remote version = %+v, want local version %+v", rv, lv)
	}
}
