// Loopback token (R158, DESIGN M3/M11): the credential that lets a
// browser on this machine — and only this machine — reach the daemon's
// loopback control plane.
//
// Contract (frozen, I3-TASK.md §1; the server side is M3's I3 work,
// this file is the shared client/daemon wiring):
//
//   - The daemon generates a fresh token on every start and writes it
//     to <state-dir>/control-token (0600, one line, 64 hex chars).
//     Restarting the daemon rotates the token; the old one stops
//     working as soon as the server enforces it.
//   - Local callers read the file and send the token on loopback
//     Connect calls as the HTTP header X-Nexus-Loopback-Token
//     (control.DialLocal attaches it automatically).
//   - `nexus ui` puts the same token in the console URL as the
//     ?token= query parameter, so the browser logs in without the
//     user copying anything.
//
// The token is a loopback-only credential, not a role or an approval:
// inside the network there are still no roles (SCOPE §2). It must
// never be written to a log, an error message, or a test fixture —
// tests generate their own throwaway tokens through
// GenerateLoopbackToken.
package control

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// LoopbackTokenHeader is the HTTP header carrying the loopback token
// on loopback Connect calls.
const LoopbackTokenHeader = "X-Nexus-Loopback-Token"

// LoopbackTokenFile is the token file name inside the state directory
// (~/.nexus, or $NEXUS_HOME).
const LoopbackTokenFile = "control-token"

// LoopbackTokenQueryParam is the URL query parameter carrying the
// token when a browser is opened on the console (see cmd/nexus/ui.go).
// The server side (M3) reads this parameter on the console entry
// point; the value is the same token as the file and the header.
const LoopbackTokenQueryParam = "token"

// GenerateLoopbackToken creates a fresh random token, writes it to
// <dir>/control-token with mode 0600 (atomic rename, so a concurrent
// reader never sees a half-written file), and returns the token. The
// daemon calls this on every start, so the token rotates on restart.
// The token value is returned only to the caller — never log it.
func GenerateLoopbackToken(dir string) (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("control: generate loopback token: %w", err)
	}
	token := hex.EncodeToString(raw[:])
	tmp := filepath.Join(dir, LoopbackTokenFile+".tmp")
	if err := os.WriteFile(tmp, []byte(token+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("control: write loopback token: %w", err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, LoopbackTokenFile)); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("control: write loopback token: %w", err)
	}
	return token, nil
}

// ReadLoopbackToken reads the token the running daemon wrote to
// <dir>/control-token. It validates the shape (one line, 64 hex
// characters) so a truncated or hand-edited file fails loudly instead
// of sending a bad credential.
//
// Missing file means the daemon is not running, or it predates the
// token (restart it with `nexus daemon`); the error says so.
func ReadLoopbackToken(dir string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, LoopbackTokenFile))
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("control: no loopback token file in %s (restart the daemon with `nexus daemon` to write one)", dir)
		}
		return "", fmt.Errorf("control: cannot read loopback token: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", fmt.Errorf("control: loopback token file in %s is empty (restart the daemon with `nexus daemon` to write a fresh token)", dir)
	}
	if len(token) != 64 {
		return "", fmt.Errorf("control: loopback token file in %s is malformed (want 64 hex characters; restart the daemon with `nexus daemon` to write a fresh token)", dir)
	}
	if _, err := hex.DecodeString(token); err != nil {
		return "", fmt.Errorf("control: loopback token file in %s is malformed (not hex; restart the daemon with `nexus daemon` to write a fresh token)", dir)
	}
	return token, nil
}

// loopbackTokenTransport is an http.RoundTripper that attaches the
// loopback token header to every request. An empty token sends
// nothing, so a client built against a pre-token daemon keeps working
// (the server answers unauthenticated once M3 enforces the token,
// and that error surfaces per call instead of breaking DialLocal).
type loopbackTokenTransport struct {
	base  http.RoundTripper
	token string
}

func (t *loopbackTokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.token != "" {
		req = req.Clone(req.Context())
		req.Header.Set(LoopbackTokenHeader, t.token)
	}
	return t.base.RoundTrip(req)
}
