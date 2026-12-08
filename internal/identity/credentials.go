// TLS credentials for QUIC (DESIGN §4, D4): the local identity is a
// self-signed ed25519 certificate whose public key IS the PeerID.
//
// SAN format decision: the certificate carries one URI SAN,
// "peer:<hex of the 32-byte ed25519 public key>". M1 verifies a peer by
// comparing the public key in the certificate with the PeerID the peer
// claims — it must not depend on parsing the SAN. The SAN exists so a
// human (or a log line) can read the PeerID off the certificate without
// decoding the key, and so the binding is visible in one place.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"time"

	"github.com/medivhc/nexus-go/internal/core"
)

// fileCredentials implements Credentials from a FileStore.
type fileCredentials struct {
	store *FileStore
}

// Credentials returns the TLS credentials bound to this store's identity.
func (s *FileStore) Credentials() Credentials {
	return &fileCredentials{store: s}
}

// Certificate returns the local self-signed TLS certificate: ed25519,
// 10-year validity (device identity is long-lived; revocation, not
// expiry, ends trust), usable for both client and server auth.
func (c *fileCredentials) Certificate() (tls.Certificate, error) {
	id, priv := c.store.Self()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("identity: cannot generate certificate serial: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "nexus-peer"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		URIs: []*url.URL{{
			Scheme: "peer",
			Opaque: hex.EncodeToString(id[:]),
		}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("identity: cannot create self-signed certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("identity: cannot marshal private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("identity: cannot load self-signed certificate: %w", err)
	}
	return cert, nil
}

// PeerIDFromCertificate extracts the PeerID bound to a peer certificate:
// it is the ed25519 public key in the certificate. A certificate with
// any other key type is rejected — identity here is ed25519 only.
func (c *fileCredentials) PeerIDFromCertificate(cert *x509.Certificate) (core.PeerID, error) {
	if cert == nil {
		return core.PeerID{}, errors.New("identity: nil certificate")
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return core.PeerID{}, errors.New("identity: certificate does not carry an ed25519 key")
	}
	if len(pub) != ed25519.PublicKeySize {
		return core.PeerID{}, errors.New("identity: certificate ed25519 key has the wrong length")
	}
	var id core.PeerID
	copy(id[:], pub)
	return id, nil
}
