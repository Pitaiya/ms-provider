// Package signing implements the request signature of version 1, described in
// the contracts repo (request-signature). A request is signed with the private
// key of the caller's certificate, so it can be checked by the application even
// when TLS ends before it.
package signing

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Header names.
const (
	HeaderTimestamp   = "Pitaiya-Timestamp"
	HeaderCertificate = "Pitaiya-Certificate"
	HeaderSignature   = "Pitaiya-Signature"
	HeaderAPIKey      = "Pitaiya-Api-Key"
)

// Window is how far the timestamp of a request may be from the verifier's clock.
const Window = 5 * time.Minute

const version = "PITAIYA-SIG-V1"

var (
	// ErrMalformed means a header is missing or cannot be read.
	ErrMalformed = errors.New("signing: missing or malformed header")
	// ErrExpired means the timestamp is outside the window.
	ErrExpired = errors.New("signing: timestamp outside the window")
	// ErrSignature means the signature does not match the request and the key.
	ErrSignature = errors.New("signing: signature does not match")
)

// Message is the part of a request that the signature covers.
type Message struct {
	// Audience is the service the request is for, so it cannot be replayed
	// against another one.
	Audience string
	Method   string
	// Target is the path with the query, as sent.
	Target string
	Body   []byte
}

// Canonical returns the bytes that are signed.
func Canonical(m Message, timestamp string) []byte {
	sum := sha256.Sum256(m.Body)
	return []byte(strings.Join([]string{
		version, m.Audience, m.Method, m.Target, timestamp, hex.EncodeToString(sum[:]),
	}, "\n"))
}

// Sign sets the four headers on h.
func Sign(h http.Header, m Message, key *ecdsa.PrivateKey, certificateDER []byte, apiKey string, now time.Time) error {
	timestamp := now.UTC().Format(time.RFC3339)
	digest := sha256.Sum256(Canonical(m, timestamp))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		return fmt.Errorf("signing: %w", err)
	}
	h.Set(HeaderTimestamp, timestamp)
	h.Set(HeaderCertificate, base64.StdEncoding.EncodeToString(certificateDER))
	h.Set(HeaderSignature, base64.StdEncoding.EncodeToString(sig))
	h.Set(HeaderAPIKey, apiKey)
	return nil
}

// Parsed holds the headers of a signed request. Nothing in it is trusted
// until the certificate is validated, Verify passes and the API key is checked.
type Parsed struct {
	CertificateDER []byte
	APIKey         string

	timestamp string
	signedAt  time.Time
	signature []byte
}

// Parse reads the headers.
func Parse(h http.Header) (Parsed, error) {
	p := Parsed{timestamp: h.Get(HeaderTimestamp), APIKey: h.Get(HeaderAPIKey)}
	var err error
	if p.signedAt, err = time.Parse(time.RFC3339, p.timestamp); err != nil {
		return Parsed{}, fmt.Errorf("%w: %s", ErrMalformed, HeaderTimestamp)
	}
	if p.CertificateDER, err = decode(h, HeaderCertificate); err != nil {
		return Parsed{}, err
	}
	if p.signature, err = decode(h, HeaderSignature); err != nil {
		return Parsed{}, err
	}
	if p.APIKey == "" {
		return Parsed{}, fmt.Errorf("%w: %s", ErrMalformed, HeaderAPIKey)
	}
	return p, nil
}

func decode(h http.Header, name string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(h.Get(name))
	if err != nil || len(b) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrMalformed, name)
	}
	return b, nil
}

// Verify checks the timestamp and the signature against the public key of the
// certificate. Only ECDSA P-256 keys are accepted.
func (p Parsed) Verify(m Message, pub crypto.PublicKey, now time.Time) error {
	if age := now.Sub(p.signedAt); age > Window || age < -Window {
		return ErrExpired
	}
	key, ok := pub.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return fmt.Errorf("%w: the key is not ECDSA P-256", ErrSignature)
	}
	digest := sha256.Sum256(Canonical(m, p.timestamp))
	if !ecdsa.VerifyASN1(key, digest[:], p.signature) {
		return ErrSignature
	}
	return nil
}
