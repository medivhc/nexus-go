package identity

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"testing"
	"time"
)

func TestCertificateBindsPeerID(t *testing.T) {
	s := openTestStore(t)
	id, _ := s.Self()
	creds := s.Credentials()
	cert, err := creds.Certificate()
	if err != nil {
		t.Fatalf("Certificate: %v", err)
	}
	if len(cert.Certificate) == 0 {
		t.Fatal("Certificate returned no DER chain")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	peer, err := creds.PeerIDFromCertificate(leaf)
	if err != nil {
		t.Fatalf("PeerIDFromCertificate: %v", err)
	}
	if peer != id {
		t.Fatalf("certificate PeerID %x, want self %x", peer, id)
	}
	// The SAN carries the PeerID as URI peer:<hex> (human-readable form;
	// verification itself uses the public key, not the SAN).
	wantSAN := "peer:" + hex.EncodeToString(id[:])
	found := false
	for _, u := range leaf.URIs {
		if u.String() == wantSAN {
			found = true
		}
	}
	if !found {
		t.Fatalf("certificate has no URI SAN %q (has %v)", wantSAN, leaf.URIs)
	}
	// A second call returns a certificate for the same identity.
	cert2, err := creds.Certificate()
	if err != nil {
		t.Fatalf("second Certificate: %v", err)
	}
	leaf2, err := x509.ParseCertificate(cert2.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	peer2, err := creds.PeerIDFromCertificate(leaf2)
	if err != nil {
		t.Fatalf("PeerIDFromCertificate: %v", err)
	}
	if peer2 != id {
		t.Fatal("second certificate binds a different PeerID")
	}
}

func TestPeerIDFromCertificateRejectsNonEd25519(t *testing.T) {
	s := openTestStore(t)
	creds := s.Credentials()
	// Build an RSA certificate: identity here is ed25519 only.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "not-a-nexus-peer"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsaKey.PublicKey, rsaKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if _, err := creds.PeerIDFromCertificate(leaf); err == nil {
		t.Fatal("PeerIDFromCertificate accepted an RSA certificate, want error")
	}
	if _, err := creds.PeerIDFromCertificate(nil); err == nil {
		t.Fatal("PeerIDFromCertificate accepted a nil certificate, want error")
	}
}
