// Package vault is the M8 Vault (DESIGN M8): encrypted secret storage
// synced between the owner's devices (R74). A secret is encrypted on
// this device with a device-local key and only then written to disk;
// sync transfers it over the authenticated QUIC control channel and
// the receiving device re-encrypts it with its own key.
//
//   - The device key lives at <state-dir>/vault.key: 32 random bytes,
//     written 0600 via temp-file + rename (atomic). It is never logged
//     and never leaves the device.
//   - Each secret lives at <state-dir>/vault/<name>.enc:
//     magic "NXV1" + 12-byte nonce + AES-256-GCM ciphertext.
//   - Recovery codes NEVER enter the Vault (R145): Put refuses any
//     value that is or contains a recovery share (identity.
//     ContainsRecoveryShare) with ErrRecoveryCode.
//   - Secrets NEVER enter logs: this package has no logger at all.
//     Callers must not log secret values either (M12 redaction);
//     only names and counts are safe to log.
//
// Trust model (SCOPE §2): inside the network there is no gate — any
// roster member may Put/Get/List on any other member's daemon, which
// is exactly what sync needs. The gate is at the network edge (join
// code), not between the owner's own devices.
package vault

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/medivhc/nexus-go/internal/identity"
)

var (
	// ErrNotFound is returned by Get for a name that holds no secret.
	ErrNotFound = errors.New("vault: no secret with that name")
	// ErrInvalidName is returned by Put for a name outside the safe
	// charset (it becomes a file name under vault/, so it must not
	// contain separators or traversal).
	ErrInvalidName = errors.New("vault: invalid secret name (want 1-128 characters of letters, digits, '.', '_' or '-', starting with a letter or digit)")
	// ErrEmptySecret is returned by Put for a zero-length secret.
	ErrEmptySecret = errors.New("vault: refusing to store an empty secret")
	// ErrSecretTooLarge is returned by Put for a secret over MaxSecretBytes.
	ErrSecretTooLarge = errors.New("vault: secret exceeds 1 MiB")
	// ErrRecoveryCode is returned by Put when the value is or
	// contains a recovery share (R145). Recovery codes rebuild the
	// root the Vault's encryption depends on; storing them in the
	// Vault would put the keys to the safe inside the safe.
	ErrRecoveryCode = errors.New("vault: refusing to store a recovery code (R145): recovery codes never enter the Vault — copy them to paper or offline storage, not here")
)

// MaxSecretBytes bounds one secret (1 MiB): a Vault is for credentials,
// not bulk data, and the bound keeps a damaged peer from OOMing the
// daemon through sync.
const MaxSecretBytes = 1 << 20

// Vault is the DESIGN M8 interface: Put/Get/List over secret names.
// Implementations never log secret values.
type Vault interface {
	Put(ctx context.Context, name string, secret []byte) error
	Get(ctx context.Context, name string) ([]byte, error)
	List(ctx context.Context) ([]string, error)
}

var validName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

const (
	// keyFileName is the device-local key, relative to the state dir.
	keyFileName = "vault.key"
	// secretsDirName holds one <name>.enc file per secret.
	secretsDirName = "vault"
	// keyLen is the AES-256 key length.
	keyLen = 32
	// fileMagic prefixes every .enc file; a wrong magic means the
	// file is not ours (or is damaged) and is refused, never
	// decrypted as if it were.
	fileMagic = "NXV1"
	// nonceLen is the AES-GCM nonce length.
	nonceLen = 12
)

// FileVault is the Vault backed by the local filesystem: one encrypted
// file per secret under <dir>/vault/, one device key at <dir>/vault.key.
type FileVault struct {
	dir        string
	secretsDir string
	keyPath    string

	mu  sync.Mutex // guards key load/create; file writes are atomic renames
	key []byte     // nil until loaded
}

// New opens (creating if needed) the vault in dir, the daemon state
// directory (identity.DefaultDir(), honours NEXUS_HOME). It creates
// the secrets directory and the device key when missing. The key is
// NOT generated here when the vault is only opened for reading: it is
// loaded lazily on first Put/Get so a read-only List never creates
// key material. New only fails on directory creation errors.
func New(dir string) (*FileVault, error) {
	if dir == "" {
		return nil, errors.New("vault: empty state directory")
	}
	secretsDir := filepath.Join(dir, secretsDirName)
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		return nil, fmt.Errorf("vault: cannot create secrets directory: %w", err)
	}
	return &FileVault{
		dir:        dir,
		secretsDir: secretsDir,
		keyPath:    filepath.Join(dir, keyFileName),
	}, nil
}

// Dir returns the state directory this vault lives in.
func (v *FileVault) Dir() string { return v.dir }

// loadKey returns the device key, generating and persisting it
// (0600, atomic) on first use. A pre-existing key file with wider
// permissions is tightened to 0600. A key file of the wrong length is
// refused, never silently replaced: replacing it would orphan every
// stored secret.
func (v *FileVault) loadKey() ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key != nil {
		return v.key, nil
	}
	raw, err := os.ReadFile(v.keyPath)
	switch {
	case err == nil:
		if len(raw) != keyLen {
			return nil, fmt.Errorf("vault: device key %s has %d bytes, want %d (move it aside and restart to generate a fresh key; stored secrets will be unreadable)", v.keyPath, len(raw), keyLen)
		}
		// Tighten a key file that was created with loose perms.
		if st, serr := os.Stat(v.keyPath); serr == nil && st.Mode().Perm() != 0o600 {
			_ = os.Chmod(v.keyPath, 0o600)
		}
		v.key = append([]byte(nil), raw...)
		return v.key, nil
	case errors.Is(err, os.ErrNotExist):
		key := make([]byte, keyLen)
		if _, rerr := rand.Read(key); rerr != nil {
			return nil, fmt.Errorf("vault: cannot generate device key: %w", rerr)
		}
		if werr := writeFileAtomic(v.keyPath, key, 0o600); werr != nil {
			return nil, werr
		}
		v.key = key
		return v.key, nil
	default:
		return nil, fmt.Errorf("vault: cannot read device key: %w", err)
	}
}

// ValidateName reports whether name is a safe secret name.
func ValidateName(name string) error {
	if name == "." || name == ".." || !validName.MatchString(name) {
		return ErrInvalidName
	}
	return nil
}

// Put encrypts secret under name and stores it. It refuses recovery
// codes (R145), empty secrets and over-large secrets. Overwriting an
// existing name replaces it (last writer wins); the write is atomic,
// so a concurrent Get never sees a partial file.
func (v *FileVault) Put(ctx context.Context, name string, secret []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateName(name); err != nil {
		return err
	}
	if len(secret) == 0 {
		return ErrEmptySecret
	}
	if len(secret) > MaxSecretBytes {
		return ErrSecretTooLarge
	}
	// R145: check the VALUE, not the name — a share pasted as a
	// secret is refused no matter what it is called.
	if identity.ContainsRecoveryShare(string(secret)) {
		return ErrRecoveryCode
	}
	key, err := v.loadKey()
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("vault: cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("vault: cipher: %w", err)
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("vault: cannot generate nonce: %w", err)
	}
	sealed := gcm.Seal(nil, nonce, secret, nil)
	out := make([]byte, 0, len(fileMagic)+nonceLen+len(sealed))
	out = append(out, fileMagic...)
	out = append(out, nonce...)
	out = append(out, sealed...)
	return writeFileAtomic(filepath.Join(v.secretsDir, name+".enc"), out, 0o600)
}

// Get decrypts and returns the secret under name.
func (v *FileVault) Get(ctx context.Context, name string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	key, err := v.loadKey()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(v.secretsDir, name+".enc"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %q", ErrNotFound, name)
		}
		return nil, fmt.Errorf("vault: cannot read secret %q: %w", name, err)
	}
	if len(raw) < len(fileMagic)+nonceLen || string(raw[:len(fileMagic)]) != fileMagic {
		return nil, fmt.Errorf("vault: secret %q is damaged (bad header, refusing to decrypt)", name)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("vault: cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("vault: cipher: %w", err)
	}
	nonce := raw[len(fileMagic) : len(fileMagic)+nonceLen]
	plain, err := gcm.Open(nil, nonce, raw[len(fileMagic)+nonceLen:], nil)
	if err != nil {
		return nil, fmt.Errorf("vault: secret %q cannot be decrypted (wrong device key or damaged file)", name)
	}
	return plain, nil
}

// List returns the stored secret names in sorted order. Names are
// metadata, not secrets — ListSecrets returns them over the API — but
// values are never listed, logged or included.
func (v *FileVault) List(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(v.secretsDir)
	if err != nil {
		return nil, fmt.Errorf("vault: cannot list secrets: %w", err)
	}
	names := []string{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		if strings.HasSuffix(n, ".enc") {
			names = append(names, strings.TrimSuffix(n, ".enc"))
		}
	}
	sort.Strings(names)
	return names, nil
}

// writeFileAtomic writes data to a temp file in the same directory and
// renames it over path, so readers never see a partial write. Same
// shape as identity.writeFileAtomic (unexported there, so repeated
// here rather than reaching across the package boundary).
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("vault: cannot create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("vault: cannot write temp file: %w", err)
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return fmt.Errorf("vault: cannot chmod temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("vault: cannot close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("vault: cannot install %s: %w", path, err)
	}
	return nil
}
