// Shamir secret sharing over GF(256) (R144/R162).
//
// Hand-written, no new dependency: the scheme is ~120 lines, the
// alternative would be pulling a sharing library in for one small use,
// and every line here is covered by tests (any 2 of 3 shares recover, 1
// share provably cannot). Field: GF(2^8) with polynomial x^8+x^4+x^3+x+1
// (0x11b), generator 3. Shares are evaluated at x = 1..n; the secret is
// the polynomial's value at x = 0, recovered by Lagrange interpolation.
package identity

import (
	"crypto/rand"
	"errors"
	"fmt"
)

var (
	gfExp [256]byte // exp table: gfExp[i] = 3^i
	gfLog [256]byte // log table: gfLog[3^i] = i
)

func init() {
	// Build exp/log tables with generator 3, which is primitive in
	// GF(2^8) mod 0x11b (order 255). NOTE: 2 is NOT primitive here
	// (its order is 51), so doubling would build a broken table.
	x := byte(1)
	for i := 0; i < 255; i++ {
		gfExp[i] = x
		gfLog[x] = byte(i)
		x = gfMulSlow(x, 3)
	}
	gfExp[255] = gfExp[0]
}

// gfMulSlow multiplies in GF(2^8) without tables (Russian peasant);
// used only to build the tables.
func gfMulSlow(a, b byte) byte {
	var p byte
	for b != 0 {
		if b&1 != 0 {
			p ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0x1b // low byte of the field polynomial 0x11b
		}
		b >>= 1
	}
	return p
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[(int(gfLog[a])+int(gfLog[b]))%255]
}

func gfDiv(a, b byte) (byte, error) {
	if b == 0 {
		return 0, errors.New("identity: shamir division by zero")
	}
	if a == 0 {
		return 0, nil
	}
	d := int(gfLog[a]) - int(gfLog[b])
	if d < 0 {
		d += 255
	}
	return gfExp[d], nil
}

// splitSecret splits secret into n shares with the given threshold.
// Each returned share is len(secret)+1 bytes: the first byte is the
// x-coordinate (1..n), the rest are the polynomial evaluations.
func splitSecret(secret []byte, n, threshold int) ([][]byte, error) {
	if threshold < 2 {
		return nil, errors.New("identity: shamir threshold must be at least 2")
	}
	if n < threshold {
		return nil, errors.New("identity: shamir needs at least as many shares as the threshold")
	}
	if n > 255 {
		return nil, errors.New("identity: shamir supports at most 255 shares")
	}
	if len(secret) == 0 {
		return nil, errors.New("identity: cannot split an empty secret")
	}
	// Random coefficients, one polynomial per secret byte.
	coeffs := make([][]byte, len(secret))
	for i := range coeffs {
		coeffs[i] = make([]byte, threshold)
		coeffs[i][0] = secret[i]
		if _, err := rand.Read(coeffs[i][1:]); err != nil {
			return nil, fmt.Errorf("identity: shamir randomness failed: %w", err)
		}
	}
	shares := make([][]byte, n)
	for s := range shares {
		x := byte(s + 1)
		shares[s] = make([]byte, len(secret)+1)
		shares[s][0] = x
		for i, poly := range coeffs {
			// Horner evaluation of poly at x.
			y := byte(0)
			for j := threshold - 1; j >= 0; j-- {
				y = gfMul(y, x) ^ poly[j]
			}
			shares[s][i+1] = y
		}
	}
	return shares, nil
}

// combineSecret recovers the secret from at least threshold shares
// (Lagrange interpolation at x = 0). Fewer shares, duplicate x
// coordinates, or mismatched lengths all fail loudly.
func combineSecret(shares [][]byte, threshold int) ([]byte, error) {
	if len(shares) < threshold {
		return nil, fmt.Errorf("identity: need at least %d shares to recover, got %d", threshold, len(shares))
	}
	if threshold < 2 {
		return nil, errors.New("identity: shamir threshold must be at least 2")
	}
	secretLen := len(shares[0]) - 1
	if secretLen <= 0 {
		return nil, errors.New("identity: malformed share (empty)")
	}
	seen := make(map[byte]bool, len(shares))
	for _, sh := range shares {
		if len(sh) != secretLen+1 {
			return nil, errors.New("identity: shares have mismatched lengths")
		}
		if sh[0] == 0 {
			return nil, errors.New("identity: malformed share (x = 0)")
		}
		if seen[sh[0]] {
			return nil, errors.New("identity: duplicate share")
		}
		seen[sh[0]] = true
	}
	secret := make([]byte, secretLen)
	for i := 0; i < secretLen; i++ {
		var acc byte
		for j, sh := range shares {
			// Lagrange basis polynomial at x = 0 for share j.
			num, den := byte(1), byte(1)
			for k, other := range shares {
				if k == j {
					continue
				}
				num = gfMul(num, other[0]) // (0 - x_k) = x_k in GF(2^8)
				den = gfMul(den, sh[0]^other[0])
			}
			coef, err := gfDiv(num, den)
			if err != nil {
				return nil, err
			}
			acc ^= gfMul(sh[i+1], coef)
		}
		secret[i] = acc
	}
	return secret, nil
}
