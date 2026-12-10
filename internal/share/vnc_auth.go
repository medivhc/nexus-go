package share

import (
	"bytes"
	"crypto/des"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// VNC password file + VNC-Auth challenge/response (I5-E route B
// round 3, daemon-side guest auth).
//
// TigerVNC obfuscates ~/.vnc/passwd with DES-ECB under a fixed key
// (common/rfb/obfuscate.cxx: d3desObfuscationKey), and VNC-Auth
// (RFC 6143 §7.2.2) encrypts the server's 16-byte challenge with
// DES-ECB under the password. Both use the D3DES bit convention:
// the key schedule reads bits LSB-first inside each byte, so the
// effective standard-DES key is each key byte bit-reversed.
//
// The TigerVNC fixed key is {23,82,107,6,35,78,88,7} — NOT the
// RealVNC key {23,82,107,6,35,78,8,9} (the last two bytes differ).
// Verified 2026-12-10 against `vncpasswd -f` output for
// "testpw12", "aaaaaaaa", "password" and "x": decrypting with the
// bit-reversed TigerVNC key reproduces the password, and
// encrypting reproduces the vncpasswd output byte-for-byte.

// tigervncKey is the fixed DES key TigerVNC obfuscates password
// files with (common/rfb/obfuscate.cxx).
var tigervncKey = []byte{23, 82, 107, 6, 35, 78, 88, 7}

// reverseBits reverses the bits of one byte (the D3DES key
// convention: bit 0 of the byte is the most significant key bit).
func reverseBits(b byte) byte {
	var r byte
	for i := 0; i < 8; i++ {
		if b&(1<<i) != 0 {
			r |= 1 << (7 - i)
		}
	}
	return r
}

// reverseKey returns a copy of key with every byte bit-reversed.
func reverseKey(key []byte) []byte {
	out := make([]byte, len(key))
	for i, b := range key {
		out[i] = reverseBits(b)
	}
	return out
}

// desECB encrypts or decrypts data with DES-ECB under key, applying
// the D3DES bit-reversal to the key. key must be 8 bytes; data a
// multiple of 8.
func desECB(key, data []byte, encrypt bool) ([]byte, error) {
	if len(key) != 8 {
		return nil, fmt.Errorf("share: DES key is %d bytes, want 8", len(key))
	}
	if len(data)%8 != 0 {
		return nil, fmt.Errorf("share: DES data is %d bytes, want a multiple of 8", len(data))
	}
	c, err := des.NewCipher(reverseKey(key))
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	for i := 0; i < len(data); i += 8 {
		if encrypt {
			c.Encrypt(out[i:i+8], data[i:i+8])
		} else {
			c.Decrypt(out[i:i+8], data[i:i+8])
		}
	}
	return out, nil
}

// DecryptVNCPasswdFile reads a TigerVNC password file and returns
// the primary password (the first 8 bytes, decrypted; the optional
// second 8 bytes are the view-only password and are ignored). The
// result is at most 8 bytes, with no padding.
func DecryptVNCPasswdFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("share: read VNC password file %s: %w", path, err)
	}
	if len(raw) < 8 {
		return nil, fmt.Errorf("share: VNC password file %s is %d bytes, want at least 8", path, len(raw))
	}
	plain, err := desECB(tigervncKey, raw[:8], false)
	if err != nil {
		return nil, err
	}
	if i := bytes.IndexByte(plain, 0); i >= 0 {
		plain = plain[:i]
	}
	return plain, nil
}

// obfuscateVNCPassword is the inverse of DecryptVNCPasswdFile
// (what `vncpasswd -f` writes). Used by the tests to build
// fixtures; production code never writes password files.
func obfuscateVNCPassword(password []byte) ([]byte, error) {
	padded := make([]byte, 8)
	copy(padded, password)
	return desECB(tigervncKey, padded, true)
}

// LoadHostVNCPassword returns this machine's VNC password, from
// the TigerVNC password file in its default locations
// (~/.vnc/passwd, then ~/.config/tigervnc/passwd). It is only
// called when this daemon hosts the VNC service (the file lives on
// the hosting machine); the password never leaves the daemon.
func LoadHostVNCPassword() ([]byte, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("share: cannot locate home directory for VNC password file: %w", err)
	}
	var firstErr error
	for _, p := range []string{
		filepath.Join(home, ".vnc", "passwd"),
		filepath.Join(home, ".config", "tigervnc", "passwd"),
	} {
		pw, err := DecryptVNCPasswdFile(p)
		if err == nil {
			return pw, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			// The file is there but unreadable or malformed:
			// report it rather than silently trying the next
			// location, which might hold a different password.
			return nil, err
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return nil, firstErr
}

// VNCAuthResponse computes the VNC-Auth response (RFC 6143
// §7.2.2) for a 16-byte server challenge: the password, padded
// with NULs (or truncated) to 8 bytes, bit-reversed per byte,
// used as a DES key to encrypt the challenge (DES-ECB, two
// blocks). The result is 16 bytes.
func VNCAuthResponse(password, challenge []byte) ([]byte, error) {
	if len(challenge) != 16 {
		return nil, fmt.Errorf("share: VNC challenge is %d bytes, want 16", len(challenge))
	}
	key := make([]byte, 8)
	copy(key, password)
	return desECB(key, challenge, true)
}
