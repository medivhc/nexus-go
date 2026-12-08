package control

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/medivhc/nexus-go/internal/identity"
)

// R158 loopback token (I3): the daemon's loopback Connect API is
// protected by a single-use-per-boot token, so an arbitrary local
// process — or a web page that can reach 127.0.0.1 — cannot call
// Revoke / Exec / RotateRoot just because it is on the same machine.
//
// Contract (frozen by the I3 task brief; M11's `nexus ui` and the
// local CLI read the same file):
//
//   - File: ~/.nexus/control-token (0600), one line: the token.
//   - The daemon generates a fresh token on every start (32 crypto
//     random bytes, hex-encoded); the previous token dies with the
//     daemon restart. The daemon deletes the file on graceful stop.
//   - Loopback callers send it as HTTP header X-Nexus-Loopback-Token.
//     Missing or wrong -> Unauthenticated. The error never echoes the
//     token value, and the token is never written to any log.
//   - Loopback only: the QUIC face still authenticates by certificate
//     PeerID (D4); the token is never sent or checked there.
//   - The local CLI only reads the file, never writes it: the daemon
//     is the only writer.
//
// The helpers here are the shared read/write logic: the daemon uses
// Generate/Write/Remove, the CLI (control.DialLocal and M11's
// `nexus ui`) uses Read.

// LoopbackTokenFilename is the token file name inside the state dir.
const LoopbackTokenFilename = "control-token"

// LoopbackTokenHeader is the HTTP header carrying the token.
const LoopbackTokenHeader = "X-Nexus-Loopback-Token"

// LoopbackTokenQueryParam is the URL query parameter carrying the
// token when a browser is opened on the console (see cmd/nexus/ui.go):
// `nexus ui` opens http://127.0.0.1:<port>/?token=<hex>, and the
// console page reads the same value and sends it back as the
// X-Nexus-Loopback-Token header on API calls. The value is the same
// token as the file and the header.
const LoopbackTokenQueryParam = "token"

// ErrNoLoopbackToken is returned by ReadLoopbackToken when the token
// file does not exist: the daemon is not running, or it predates R158.
// DialLocal treats this as "dial without a token"; any other read
// error is explicit.
var ErrNoLoopbackToken = errors.New("control: no loopback token file (is the daemon running?)")

// LoopbackTokenPath returns the token file path in dir.
func LoopbackTokenPath(dir string) string {
	return filepath.Join(dir, LoopbackTokenFilename)
}

// GenerateLoopbackToken returns a fresh token: 32 crypto-random bytes,
// hex-encoded (64 chars).
func GenerateLoopbackToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("control: generate loopback token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// WriteLoopbackToken writes token to dir/control-token with mode 0600,
// atomically (temp file + rename) so a concurrent reader never sees a
// half-written token. It overwrites any token left by a previous
// daemon run: a fresh daemon start always rotates the token.
func WriteLoopbackToken(dir, token string) error {
	tmp, err := os.CreateTemp(dir, ".control-token-*")
	if err != nil {
		return fmt.Errorf("control: write loopback token: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if _, err := tmp.WriteString(token + "\n"); err != nil {
		tmp.Close()
		return fmt.Errorf("control: write loopback token: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("control: write loopback token: %w", err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return fmt.Errorf("control: write loopback token: %w", err)
	}
	if err := os.Rename(tmpName, LoopbackTokenPath(dir)); err != nil {
		return fmt.Errorf("control: write loopback token: %w", err)
	}
	return nil
}

// ReadLoopbackToken reads the token from dir/control-token. It returns
// an error naming the cause (not the token) when the file is missing,
// unreadable, or malformed. Callers must not log the returned value.
func ReadLoopbackToken(dir string) (string, error) {
	raw, err := os.ReadFile(LoopbackTokenPath(dir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%w in %s", ErrNoLoopbackToken, dir)
		}
		return "", fmt.Errorf("control: cannot read loopback token: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", errors.New("control: loopback token file is empty")
	}
	if len(token) != 64 {
		return "", errors.New("control: loopback token file is malformed (want 64 hex chars)")
	}
	if _, err := hex.DecodeString(token); err != nil {
		return "", errors.New("control: loopback token file is malformed (want 64 hex chars)")
	}
	return token, nil
}

// ReadLocalLoopbackToken reads the token from the default state
// directory (NEXUS_HOME or ~/.nexus). It is the read path the local
// CLI and `nexus ui` share — see DialLocal.
func ReadLocalLoopbackToken() (string, error) {
	dir, err := identity.DefaultDir()
	if err != nil {
		return "", fmt.Errorf("control: cannot locate state directory: %w", err)
	}
	return ReadLoopbackToken(dir)
}

// RemoveLoopbackToken deletes the token file. A missing file is not an
// error: the daemon calls this on graceful shutdown, and a daemon that
// crashed already left a token that the next start overwrites.
func RemoveLoopbackToken(dir string) error {
	if err := os.Remove(LoopbackTokenPath(dir)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("control: remove loopback token: %w", err)
	}
	return nil
}

// ValidLoopbackToken reports whether presented matches expected using
// a constant-time comparison. Either side empty never matches.
func ValidLoopbackToken(expected, presented string) bool {
	if expected == "" || presented == "" {
		return false
	}
	// Compare the hex strings in constant time over their bytes.
	if len(expected) != len(presented) {
		return false
	}
	var diff byte
	for i := 0; i < len(expected); i++ {
		diff |= expected[i] ^ presented[i]
	}
	return diff == 0
}
