package observe

import (
	"log"
	"regexp"
)

// Redaction (DESIGN M12, SCOPE R106): secrets, tokens and message
// bodies never enter logs. This file is the single enforcement point:
// every log line the daemon emits passes through Redact (via the
// redacting logger in logger.go), and the Recorder redacts every
// free-text event field at record time. Other modules must not invent
// their own scrubbing — call Redact here.
//
// What is redacted, and why each rule is shaped the way it is:
//
//   - key=value / key: value pairs whose key names a secret
//     (token, secret, password, api key, auth, credential, private
//     key, join code, recovery code, session/access token). The value
//     is dropped whole, quotes included.
//   - Authorization headers (Bearer / Basic) and the R158 loopback
//     token header, by header name — the token value itself is a
//     64-hex string, indistinguishable from a peer ID by shape, so
//     it is only caught by its header name. Never log a bare 64-hex
//     value next to a token-ish label without going through Redact.
//   - Join codes: the 6-6 uppercase-alphanumeric shape
//     (e.g. XXXXXX-XXXXXX). They are single-use network credentials.
//   - Everything else passes through unchanged — in particular peer
//     IDs (64 hex), device/service names, addresses and ports are
//     routing metadata, not secrets, and stay in the record so a
//     connection stays traceable (R120).
//
// Deliberately NOT redacted by shape: long hex strings (peer IDs),
// base64-looking blobs (certificates, signatures), UUIDs. A shape
// rule there would destroy traceability and still miss secrets in
// other shapes; secrets must reach a log line through a named field,
// which the key rules above catch. Call sites must not log raw
// secret values without a key — that is a code-review rule, and the
// tests assert representative log lines stay clean.
var (
	// The value class excludes '[' so an already-redacted value
	// ("[redacted]") is not matched again: Redact must be
	// idempotent, and a redacted line must test clean.
	secretKV       = regexp.MustCompile(`(?i)"?(token|secret|password|passwd|api[-_]?key|auth|bearer|credential|private[-_]?key|join[-_]?code|recovery[-_]?code|session[-_]?token|access[-_]?token)"?\s*([:=])\s*"?([^\s"',}\]\[]+)`)
	authHeader     = regexp.MustCompile(`(?i)(authorization\s*:\s*(?:bearer|basic)\s+)\S+`)
	loopbackHeader = regexp.MustCompile(`(?i)(x-nexus-loopback-token\s*:\s*)\S+`)
	joinCode       = regexp.MustCompile(`\b[A-Z0-9]{6}-[A-Z0-9]{6}\b`)
)

// Redact scrubs secrets and tokens from s, returning the cleaned
// string. It is idempotent and safe to call on already-clean text.
func Redact(s string) string {
	if s == "" {
		return s
	}
	s = secretKV.ReplaceAllString(s, `${1}${2}[redacted]`)
	s = authHeader.ReplaceAllString(s, `${1}[redacted]`)
	s = loopbackHeader.ReplaceAllString(s, `${1}[redacted]`)
	s = joinCode.ReplaceAllString(s, `[join-code]`)
	return s
}

// RedactError redacts err's message; nil stays nil.
func RedactError(err error) string {
	if err == nil {
		return ""
	}
	return Redact(err.Error())
}

// redactingWriter is an io.Writer that redacts each complete line
// before passing it to the wrapped writer. Partial lines are buffered
// until their newline; log.Logger always writes whole records, so in
// practice every Write is one line.
type redactingWriter struct {
	w   interface{ Write([]byte) (int, error) }
	buf []byte
}

func (rw *redactingWriter) Write(p []byte) (int, error) {
	rw.buf = append(rw.buf, p...)
	for {
		i := -1
		for j, b := range rw.buf {
			if b == '\n' {
				i = j
				break
			}
		}
		if i < 0 {
			break
		}
		line := rw.buf[:i+1]
		rw.buf = rw.buf[i+1:]
		clean := Redact(string(line))
		if _, err := rw.w.Write([]byte(clean)); err != nil {
			return 0, err
		}
	}
	// Report the input as fully consumed even though the tail may
	// still be buffered: log.Logger treats a short write as an error.
	return len(p), nil
}

// NewLogger returns a *log.Logger identical to base except every line
// it emits is passed through Redact first. The daemon builds its
// shared logger this way, so every module that logs through it —
// relay, routing, terminal, syncer — is covered by the one rule.
// The token value is never logged (control/token.go), and this is
// the second layer that guarantees it.
func NewLogger(base *log.Logger) *log.Logger {
	return log.New(&redactingWriter{w: base.Writer()}, base.Prefix(), base.Flags())
}

// ContainsSecret reports whether s contains a secret-shaped value
// under exactly the rules Redact enforces — a test helper for
// asserting a log line or record is clean: a clean line satisfies
// !ContainsSecret(line). It is Redact(s) != s: anything Redact would
// change is, by definition, a secret-shaped value.
func ContainsSecret(s string) bool {
	return Redact(s) != s
}
