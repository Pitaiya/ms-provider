// Package provider holds the rules of the ms-provider: company registration,
// enrollment of observers, certificates, API keys and authentication.
package provider

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Pitaiya/ms-provider/internal/ca"
	"github.com/Pitaiya/ms-provider/internal/signing"
)

// Lifetimes. They are proposals and can become configuration.
const (
	CertificateLifetime = 7 * 24 * time.Hour
	renewAfter          = 5 * 24 * time.Hour
	EnrollmentLifetime  = 24 * time.Hour
)

var (
	// ErrNotFound means the company or installation does not exist.
	ErrNotFound = errors.New("provider: not found")
	// ErrExists means the company already exists.
	ErrExists = errors.New("provider: already exists")
	// ErrInvalid means an input is not acceptable.
	ErrInvalid = errors.New("provider: invalid input")
	// ErrEnrollment means a token cannot be used. It does not say why.
	ErrEnrollment = errors.New("provider: enrollment refused")
	// ErrUnauthorized means a request cannot be authenticated.
	ErrUnauthorized = errors.New("provider: unauthorized")
)

var kebab = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

// Service applies the rules over a Store.
type Service struct {
	authority *ca.Authority
	store     Store
	now       func() time.Time
}

// New builds the service. now is the clock, normally time.Now.
func New(authority *ca.Authority, store Store, now func() time.Time) *Service {
	return &Service{authority: authority, store: store, now: now}
}

// Credentials is what a successful enrollment or renewal returns. APIKey is
// empty on renewal.
type Credentials struct {
	Certificate string
	Chain       string
	ExpiresAt   time.Time
	RenewAfter  time.Time
	APIKey      string
}

// Caller is an authenticated observer.
type Caller struct {
	Company      string
	Project      string
	Installation string

	certificate *x509.Certificate
}

// CreateCompany registers a customer.
func (s *Service) CreateCompany(ctx context.Context, id, name string) error {
	if !kebab.MatchString(id) || strings.TrimSpace(name) == "" {
		return fmt.Errorf("%w: a company needs a kebab-case id and a name", ErrInvalid)
	}
	return s.store.CreateCompany(ctx, Company{ID: id, Name: name, Active: true, CreatedAt: s.now()})
}

// SetCompanyActive turns the access of every observer of a company on or off.
func (s *Service) SetCompanyActive(ctx context.Context, id string, active bool) error {
	return s.store.SetCompanyActive(ctx, id, active)
}

// CreateEnrollmentToken returns a one-time token that installs one observer.
func (s *Service) CreateEnrollmentToken(ctx context.Context, company, project string) (string, time.Time, error) {
	if !kebab.MatchString(project) {
		return "", time.Time{}, fmt.Errorf("%w: the project must be kebab-case", ErrInvalid)
	}
	if _, err := s.store.Company(ctx, company); err != nil {
		return "", time.Time{}, err
	}
	token, err := secret()
	if err != nil {
		return "", time.Time{}, err
	}
	e := Enrollment{TokenHash: hash(token), Company: company, Project: project, ExpiresAt: s.now().Add(EnrollmentLifetime)}
	if err := s.store.SaveEnrollment(ctx, e); err != nil {
		return "", time.Time{}, err
	}
	return token, e.ExpiresAt, nil
}

// Enroll spends a token and creates an installation with its certificate and
// API key. An unacceptable request does not spend the token.
func (s *Service) Enroll(ctx context.Context, token, csrPEM string) (Credentials, error) {
	req, err := ca.ParseRequest(csrPEM)
	if err != nil {
		return Credentials{}, err
	}
	e, err := s.store.TakeEnrollment(ctx, hash(token))
	if errors.Is(err, ErrNotFound) {
		return Credentials{}, ErrEnrollment
	}
	if err != nil {
		return Credentials{}, err
	}
	if s.now().After(e.ExpiresAt) {
		return Credentials{}, ErrEnrollment
	}
	company, err := s.store.Company(ctx, e.Company)
	if err != nil {
		return Credentials{}, err
	}
	if !company.Active {
		return Credentials{}, ErrEnrollment
	}
	id, err := secret()
	if err != nil {
		return Credentials{}, err
	}
	apiKey, err := secret()
	if err != nil {
		return Credentials{}, err
	}
	installation := Installation{ID: id, Company: e.Company, Project: e.Project, APIKeyHash: hash(apiKey), CreatedAt: s.now()}
	creds, err := s.issue(req, installation)
	if err != nil {
		return Credentials{}, err
	}
	if err := s.store.SaveInstallation(ctx, installation); err != nil {
		return Credentials{}, err
	}
	creds.APIKey = apiKey
	return creds, nil
}

// Authenticate checks a signed request: the certificate, the signature, the
// installation, the company and the API key.
func (s *Service) Authenticate(ctx context.Context, p signing.Parsed, m signing.Message) (Caller, error) {
	now := s.now()
	cert, id, err := s.authority.Verify(p.CertificateDER, now)
	if err != nil {
		return Caller{}, fmt.Errorf("%w: %w", ErrUnauthorized, err)
	}
	if err := p.Verify(m, cert.PublicKey, now); err != nil {
		return Caller{}, fmt.Errorf("%w: %w", ErrUnauthorized, err)
	}
	installation, err := s.store.Installation(ctx, id.Installation)
	if errors.Is(err, ErrNotFound) {
		return Caller{}, fmt.Errorf("%w: unknown installation", ErrUnauthorized)
	}
	if err != nil {
		return Caller{}, err
	}
	company, err := s.store.Company(ctx, installation.Company)
	if err != nil {
		return Caller{}, err
	}
	given := hash(p.APIKey)
	switch {
	case installation.Company != id.Company:
		return Caller{}, fmt.Errorf("%w: the certificate is of another company", ErrUnauthorized)
	case installation.Revoked:
		return Caller{}, fmt.Errorf("%w: revoked", ErrUnauthorized)
	case !company.Active:
		return Caller{}, fmt.Errorf("%w: the company is inactive", ErrUnauthorized)
	case subtle.ConstantTimeCompare(given[:], installation.APIKeyHash[:]) != 1:
		return Caller{}, fmt.Errorf("%w: wrong API key", ErrUnauthorized)
	}
	return Caller{Company: installation.Company, Project: installation.Project, Installation: installation.ID, certificate: cert}, nil
}

// Renew issues a new certificate to an authenticated caller, for a new key.
func (s *Service) Renew(ctx context.Context, c Caller, csrPEM string) (Credentials, error) {
	req, err := ca.ParseRequest(csrPEM)
	if err != nil {
		return Credentials{}, err
	}
	if c.certificate == nil {
		return Credentials{}, ErrUnauthorized
	}
	if key, ok := req.PublicKey.(*ecdsa.PublicKey); ok && key.Equal(c.certificate.PublicKey) {
		return Credentials{}, fmt.Errorf("%w: a renewal needs a new key", ca.ErrRequest)
	}
	return s.issue(req, Installation{ID: c.Installation, Company: c.Company})
}

// Installations lists the observers of a company.
func (s *Service) Installations(ctx context.Context, company string) ([]Installation, error) {
	if _, err := s.store.Company(ctx, company); err != nil {
		return nil, err
	}
	return s.store.Installations(ctx, company)
}

// RevokeInstallation stops one observer for good. It has to enroll again.
func (s *Service) RevokeInstallation(ctx context.Context, id string) error {
	return s.store.RevokeInstallation(ctx, id)
}

func (s *Service) issue(req *x509.CertificateRequest, i Installation) (Credentials, error) {
	now := s.now()
	cert, err := s.authority.Issue(req, ca.Identity{Installation: i.ID, Company: i.Company}, now, CertificateLifetime)
	if err != nil {
		return Credentials{}, err
	}
	return Credentials{
		Certificate: ca.CertificatePEM(cert),
		Chain:       s.authority.ChainPEM(),
		ExpiresAt:   cert.NotAfter,
		RenewAfter:  now.Add(renewAfter),
	}, nil
}

// secret returns 256 random bits. Being random, a plain hash is enough to
// store them.
func secret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("provider: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hash(s string) [32]byte {
	return sha256.Sum256([]byte(s))
}
