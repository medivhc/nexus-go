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
	"testing"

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

// fakeRemoteVault adapts a Vault to the RemoteVault interface.
type fakeRemoteVault struct{ v Vault }

func (f fakeRemoteVault) ListSecrets(ctx context.Context) ([]string, error) {
	return f.v.List(ctx)
}
func (f fakeRemoteVault) GetSecret(ctx context.Context, name string) ([]byte, error) {
	return f.v.Get(ctx, name)
}
func (f fakeRemoteVault) PutSecret(ctx context.Context, name string, secret []byte) error {
	return f.v.Put(ctx, name, secret)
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
