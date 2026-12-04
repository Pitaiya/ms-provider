// Package ca is the Pitaiya certificate authority: it issues the certificates
// of the observers and decides which ones it trusts.
package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

var (
	// ErrRequest means a certificate signing request is not acceptable.
	ErrRequest = errors.New("ca: invalid certificate request")
	// ErrCertificate means a certificate is not one this authority trusts now.
	ErrCertificate = errors.New("ca: certificate not trusted")
)

// skew tolerates small clock differences when a certificate starts.
const skew = 5 * time.Minute

// Identity is who a certificate belongs to. The authority sets it; nothing in
// the signing request is copied.
type Identity struct {
	Installation string
	Company      string
}

// Authority issues and verifies certificates with one CA key pair.
type Authority struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
	roots       *x509.CertPool
}

// Load reads the CA certificate and its key from PEM. The key belongs in the
// secret manager, never in the database or the repository.
func Load(certPEM, keyPEM []byte) (*Authority, error) {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, errors.New("ca: the certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	if !cert.IsCA {
		return nil, errors.New("ca: the certificate is not a certificate authority")
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, errors.New("ca: the key is not PEM")
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, errors.New("ca: the key is not an EC private key")
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("ca: the key does not belong to the certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &Authority{certificate: cert, key: key, roots: roots}, nil
}

// Generate creates a new self-signed authority and returns it as PEM.
func Generate(name string, now time.Time, ttl time.Duration) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("ca: %w", err)
	}
	serial, err := newSerial()
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-skew),
		NotAfter:              now.Add(ttl),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("ca: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("ca: %w", err)
	}
	return encode("CERTIFICATE", der), encode("EC PRIVATE KEY", keyDER), nil
}

// ParseRequest reads a PEM signing request, checks that its sender holds the
// private key, and accepts only ECDSA P-256 keys.
func ParseRequest(csrPEM string) (*x509.CertificateRequest, error) {
	block, rest := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || strings.TrimSpace(string(rest)) != "" {
		return nil, fmt.Errorf("%w: expected one PEM certificate request", ErrRequest)
	}
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: it cannot be read", ErrRequest)
	}
	if err := req.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: its signature does not match its key", ErrRequest)
	}
	if key, ok := req.PublicKey.(*ecdsa.PublicKey); !ok || key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: the key must be ECDSA P-256", ErrRequest)
	}
	return req, nil
}

// Issue signs a certificate for the key of a request returned by ParseRequest.
func (a *Authority) Issue(req *x509.CertificateRequest, id Identity, now time.Time, ttl time.Duration) (*x509.Certificate, error) {
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	notAfter := now.Add(ttl)
	if notAfter.After(a.certificate.NotAfter) {
		notAfter = a.certificate.NotAfter
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: id.Installation, Organization: []string{id.Company}},
		NotBefore:             now.Add(-skew),
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.certificate, req.PublicKey, a.key)
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	return x509.ParseCertificate(der)
}

// Verify checks that a DER certificate was issued by this authority and is
// valid at the given time. Revocation is the caller's job.
func (a *Authority) Verify(der []byte, at time.Time) (*x509.Certificate, Identity, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, Identity{}, fmt.Errorf("%w: it cannot be read", ErrCertificate)
	}
	_, err = cert.Verify(x509.VerifyOptions{
		Roots:       a.roots,
		CurrentTime: at,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil || cert.IsCA || len(cert.Subject.Organization) != 1 {
		return nil, Identity{}, ErrCertificate
	}
	return cert, Identity{Installation: cert.Subject.CommonName, Company: cert.Subject.Organization[0]}, nil
}

// ChainPEM is what a client is told the authority is.
func (a *Authority) ChainPEM() string {
	return string(encode("CERTIFICATE", a.certificate.Raw))
}

// CertificatePEM encodes a certificate.
func CertificatePEM(cert *x509.Certificate) string {
	return string(encode("CERTIFICATE", cert.Raw))
}

func encode(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

func newSerial() (*big.Int, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	return serial, nil
}
