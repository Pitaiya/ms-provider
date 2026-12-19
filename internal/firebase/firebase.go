// Package firebase checks the ID tokens of Firebase Auth, as described in
// https://firebase.google.com/docs/auth/admin/verify-id-tokens. It checks the
// token alone: a person disabled afterwards keeps access until it expires, at
// most one hour.
package firebase

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Pitaiya/ms-provider/internal/accounts"
)

// GoogleCertificates is where the keys that sign the tokens are published.
const GoogleCertificates = "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com"

// leeway forgives a small difference between clocks.
const leeway = time.Minute

// ErrToken means a token is not acceptable. Other errors of Verify mean that
// it could not be checked.
var ErrToken = errors.New("firebase: token refused")

// Verifier checks the tokens of one project.
type Verifier struct {
	project string
	url     string
	now     func() time.Time
	client  *http.Client

	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	expires time.Time
}

// NewVerifier builds a verifier that takes the certificates from url.
func NewVerifier(project, url string, now func() time.Time) *Verifier {
	return &Verifier{project: project, url: url, now: now, client: &http.Client{Timeout: 5 * time.Second}}
}

// Verify returns who a token says its bearer is.
func (v *Verifier) Verify(ctx context.Context, token string) (accounts.Person, error) {
	refuse := func(reason string) (accounts.Person, error) {
		return accounts.Person{}, fmt.Errorf("%w: %s", ErrToken, reason)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return refuse("not a token")
	}
	var header struct {
		Algorithm string `json:"alg"`
		KeyID     string `json:"kid"`
	}
	var claims struct {
		Issuer        string `json:"iss"`
		Audience      string `json:"aud"`
		Subject       string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		IssuedAt      int64  `json:"iat"`
		SignedInAt    int64  `json:"auth_time"`
		ExpiresAt     int64  `json:"exp"`
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !decodePart(parts[0], &header) || !decodePart(parts[1], &claims) {
		return refuse("not a token")
	}
	// The algorithm is fixed here, never taken from the token.
	if header.Algorithm != "RS256" {
		return refuse("unexpected algorithm")
	}
	key, err := v.key(ctx, header.KeyID)
	if err != nil {
		return accounts.Person{}, err
	}
	if key == nil {
		return refuse("unknown key")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature) != nil {
		return refuse("wrong signature")
	}
	now := v.now()
	latest := now.Add(leeway).Unix()
	switch {
	case claims.Audience != v.project || claims.Issuer != "https://securetoken.google.com/"+v.project:
		return refuse("another project")
	case claims.ExpiresAt <= now.Add(-leeway).Unix():
		return refuse("expired")
	case claims.IssuedAt > latest || claims.SignedInAt > latest:
		return refuse("from the future")
	case claims.Subject == "" || claims.Email == "":
		return refuse("without a person or an e-mail")
	}
	return accounts.Person{UID: claims.Subject, Email: claims.Email, EmailVerified: claims.EmailVerified}, nil
}

func decodePart(part string, into any) bool {
	raw, err := base64.RawURLEncoding.DecodeString(part)
	return err == nil && json.Unmarshal(raw, into) == nil
}

// key returns the key of an id, or nil if there is none. The certificates are
// fetched again only when the cache expires, so unknown ids cost nothing.
func (v *Verifier) key(ctx context.Context, id string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.keys == nil || !v.now().Before(v.expires) {
		keys, lifetime, err := v.fetch(ctx)
		if err != nil {
			return nil, fmt.Errorf("firebase: cannot get the certificates: %w", err)
		}
		v.keys, v.expires = keys, v.now().Add(lifetime)
	}
	return v.keys[id], nil
}

func (v *Verifier) fetch(ctx context.Context) (map[string]*rsa.PublicKey, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.url, nil)
	if err != nil {
		return nil, 0, err
	}
	res, err := v.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, 0, errors.New(res.Status)
	}
	var published map[string]string
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&published); err != nil {
		return nil, 0, err
	}
	keys := map[string]*rsa.PublicKey{}
	for id, text := range published {
		block, _ := pem.Decode([]byte(text))
		if block == nil {
			return nil, 0, fmt.Errorf("certificate %s is not PEM", id)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, 0, err
		}
		key, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok {
			return nil, 0, fmt.Errorf("certificate %s is not RSA", id)
		}
		keys[id] = key
	}
	return keys, maxAge(res.Header.Get("Cache-Control")), nil
}

func maxAge(cacheControl string) time.Duration {
	for _, directive := range strings.Split(cacheControl, ",") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(directive), "max-age="); ok {
			if seconds, err := strconv.Atoi(value); err == nil && seconds > 0 {
				return time.Duration(seconds) * time.Second
			}
		}
	}
	return time.Minute
}
