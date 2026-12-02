package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

func newCA(t *testing.T) *Authority {
	t.Helper()
	certPEM, keyPEM, err := Generate("test ca", now, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	a, err := Load(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func newCSR(t *testing.T, key crypto.Signer, subject pkix.Name) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject, DNSNames: []string{"evil.example"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func p256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func issue(t *testing.T, a *Authority) *x509.Certificate {
	t.Helper()
	req, err := ParseRequest(newCSR(t, p256(t), pkix.Name{CommonName: "chosen-by-caller", Organization: []string{"other-company"}}))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := a.Issue(req, Identity{Installation: "inst-1", Company: "acme"}, now, 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestTheIdentityComesFromTheAuthorityNotTheRequest(t *testing.T) {
	cert := issue(t, newCA(t))
	if cert.Subject.CommonName != "inst-1" || len(cert.Subject.Organization) != 1 || cert.Subject.Organization[0] != "acme" {
		t.Fatalf("subject: %v", cert.Subject)
	}
	if len(cert.DNSNames) != 0 {
		t.Fatalf("names from the request were copied: %v", cert.DNSNames)
	}
	if cert.IsCA || cert.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Fatalf("ca %v, usage %v", cert.IsCA, cert.KeyUsage)
	}
	if !cert.NotAfter.Equal(now.Add(7 * 24 * time.Hour)) {
		t.Fatalf("not after: %v", cert.NotAfter)
	}
}

func TestVerifyAcceptsItsOwnCertificateWhileValid(t *testing.T) {
	a := newCA(t)
	cert := issue(t, a)
	got, id, err := a.Verify(cert.Raw, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if id != (Identity{Installation: "inst-1", Company: "acme"}) || !got.Equal(cert) {
		t.Fatalf("identity: %+v", id)
	}
}

func TestVerifyRejectsWhatItShouldNotTrust(t *testing.T) {
	a := newCA(t)
	cert := issue(t, a)
	foreign := issue(t, newCA(t))
	cases := map[string]struct {
		der []byte
		at  time.Time
	}{
		"another authority":    {foreign.Raw, now},
		"expired":              {cert.Raw, now.Add(8 * 24 * time.Hour)},
		"not yet valid":        {cert.Raw, now.Add(-time.Hour)},
		"garbage":              {[]byte("nope"), now},
		"the authority itself": {a.certificate.Raw, now},
	}
	for name, c := range cases {
		if _, _, err := a.Verify(c.der, c.at); !errors.Is(err, ErrCertificate) {
			t.Fatalf("%s: got %v", name, err)
		}
	}
}

func TestParseRequestRefusesBadRequests(t *testing.T) {
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	good := newCSR(t, p256(t), pkix.Name{})
	block, _ := pem.Decode([]byte(good))
	tampered := append([]byte(nil), block.Bytes...)
	tampered[len(tampered)-1] ^= 1
	cases := map[string]string{
		"not pem":       "nope",
		"wrong block":   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})),
		"bad signature": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: tampered})),
		"rsa key":       newCSR(t, r, pkix.Name{}),
		"trailing data": good + good,
	}
	for name, csr := range cases {
		if _, err := ParseRequest(csr); !errors.Is(err, ErrRequest) {
			t.Fatalf("%s: got %v", name, err)
		}
	}
}

func TestACertificateNeverOutlivesTheAuthority(t *testing.T) {
	certPEM, keyPEM, err := Generate("short", now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	a, err := Load(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if cert := issue(t, a); cert.NotAfter.After(a.certificate.NotAfter) {
		t.Fatalf("%v is after %v", cert.NotAfter, a.certificate.NotAfter)
	}
}

func TestLoadRefusesAKeyOfAnotherCertificate(t *testing.T) {
	certPEM, _, err := Generate("a", now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, keyPEM, err := Generate("b", now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Load(certPEM, keyPEM); err == nil {
		t.Fatal("loaded")
	}
}

func TestChainPEMIsTheAuthorityCertificate(t *testing.T) {
	a := newCA(t)
	block, _ := pem.Decode([]byte(a.ChainPEM()))
	if block == nil || string(block.Bytes) != string(a.certificate.Raw) {
		t.Fatal("chain is not the authority certificate")
	}
}
