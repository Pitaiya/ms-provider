package provider_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Pitaiya/ms-provider/internal/ca"
	"github.com/Pitaiya/ms-provider/internal/memstore"
	"github.com/Pitaiya/ms-provider/internal/provider"
	"github.com/Pitaiya/ms-provider/internal/signing"
)

var ctx = context.Background()

type fixture struct {
	t       *testing.T
	service *provider.Service
	clock   time.Time
}

func setup(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, clock: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)}
	certPEM, keyPEM, err := ca.Generate("test", f.clock, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := ca.Load(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	f.service = provider.New(authority, memstore.New(), func() time.Time { return f.clock })
	if err := f.service.CreateCompany(ctx, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) token() string {
	f.t.Helper()
	token, _, err := f.service.CreateEnrollmentToken(ctx, "acme", "shop")
	if err != nil {
		f.t.Fatal(err)
	}
	return token
}

func newCSR(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key, csrFor(t, key)
}

func csrFor(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

type observer struct {
	key    *ecdsa.PrivateKey
	cert   []byte
	apiKey string
}

func (f *fixture) enroll() observer {
	f.t.Helper()
	key, csr := newCSR(f.t)
	creds, err := f.service.Enroll(ctx, f.token(), csr)
	if err != nil {
		f.t.Fatal(err)
	}
	return observer{key: key, cert: der(f.t, creds.Certificate), apiKey: creds.APIKey}
}

func der(t *testing.T, certPEM string) []byte {
	t.Helper()
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		t.Fatal("not PEM")
	}
	return block.Bytes
}

var message = signing.Message{Audience: "ms-provider", Method: "POST", Target: "/v1/renewals", Body: []byte("{}")}

func (f *fixture) authenticate(o observer) (provider.Caller, error) {
	f.t.Helper()
	h := http.Header{}
	if err := signing.Sign(h, message, o.key, o.cert, o.apiKey, f.clock); err != nil {
		f.t.Fatal(err)
	}
	parsed, err := signing.Parse(h)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.service.Authenticate(ctx, parsed, message)
}

func TestEnrollmentGivesCredentialsThatAuthenticate(t *testing.T) {
	f := setup(t)
	key, csr := newCSR(t)
	creds, err := f.service.Enroll(ctx, f.token(), csr)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds.APIKey) < 32 || creds.Chain == "" {
		t.Fatalf("credentials: %+v", creds)
	}
	if !creds.ExpiresAt.Equal(f.clock.Add(provider.CertificateLifetime)) || !creds.RenewAfter.Before(creds.ExpiresAt) {
		t.Fatalf("expires %v, renew after %v", creds.ExpiresAt, creds.RenewAfter)
	}
	caller, err := f.authenticate(observer{key, der(t, creds.Certificate), creds.APIKey})
	if err != nil {
		t.Fatal(err)
	}
	if caller.Company != "acme" || caller.Project != "shop" || caller.Installation == "" {
		t.Fatalf("caller: %+v", caller)
	}
}

func TestAnEnrollmentTokenWorksOnlyOnce(t *testing.T) {
	f := setup(t)
	token := f.token()
	_, csr := newCSR(t)
	var wg sync.WaitGroup
	results := make(chan error, 20)
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := f.service.Enroll(ctx, token, csr)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	ok := 0
	for err := range results {
		if err == nil {
			ok++
		} else if !errors.Is(err, provider.ErrEnrollment) {
			t.Fatalf("got %v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d enrollments with one token", ok)
	}
}

func TestEnrollmentRefusals(t *testing.T) {
	f := setup(t)
	_, csr := newCSR(t)
	if _, err := f.service.Enroll(ctx, "unknown-token-0000", csr); !errors.Is(err, provider.ErrEnrollment) {
		t.Fatalf("unknown token: %v", err)
	}
	expired := f.token()
	f.clock = f.clock.Add(provider.EnrollmentLifetime + time.Second)
	if _, err := f.service.Enroll(ctx, expired, csr); !errors.Is(err, provider.ErrEnrollment) {
		t.Fatalf("expired token: %v", err)
	}
	inactive := f.token()
	if err := f.service.SetCompanyActive(ctx, "acme", false); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Enroll(ctx, inactive, csr); !errors.Is(err, provider.ErrEnrollment) {
		t.Fatalf("inactive company: %v", err)
	}
}

func TestABadRequestDoesNotSpendTheToken(t *testing.T) {
	f := setup(t)
	token := f.token()
	if _, err := f.service.Enroll(ctx, token, "nope"); !errors.Is(err, ca.ErrRequest) {
		t.Fatalf("got %v", err)
	}
	_, csr := newCSR(t)
	if _, err := f.service.Enroll(ctx, token, csr); err != nil {
		t.Fatal(err)
	}
}

func TestAuthenticationRefusals(t *testing.T) {
	f := setup(t)
	first, second := f.enroll(), f.enroll()
	cases := map[string]observer{
		"api key of another installation": {first.key, first.cert, second.apiKey},
		"certificate without its key":     {second.key, first.cert, first.apiKey},
	}
	for name, o := range cases {
		if _, err := f.authenticate(o); !errors.Is(err, provider.ErrUnauthorized) {
			t.Fatalf("%s: got %v", name, err)
		}
	}
}

func TestRevocationAndDeactivationStopAnObserver(t *testing.T) {
	f := setup(t)
	revoked, other := f.enroll(), f.enroll()
	caller, err := f.authenticate(revoked)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.service.RevokeInstallation(ctx, caller.Installation); err != nil {
		t.Fatal(err)
	}
	if _, err := f.authenticate(revoked); !errors.Is(err, provider.ErrUnauthorized) {
		t.Fatalf("revoked: %v", err)
	}
	if _, err := f.authenticate(other); err != nil {
		t.Fatalf("the other installation: %v", err)
	}
	if err := f.service.SetCompanyActive(ctx, "acme", false); err != nil {
		t.Fatal(err)
	}
	if _, err := f.authenticate(other); !errors.Is(err, provider.ErrUnauthorized) {
		t.Fatalf("inactive company: %v", err)
	}
}

func TestAnExpiredCertificateNoLongerAuthenticates(t *testing.T) {
	f := setup(t)
	o := f.enroll()
	f.clock = f.clock.Add(provider.CertificateLifetime + time.Second)
	if _, err := f.authenticate(o); !errors.Is(err, provider.ErrUnauthorized) {
		t.Fatalf("got %v", err)
	}
}

func TestRenewalGivesANewCertificateForANewKey(t *testing.T) {
	f := setup(t)
	o := f.enroll()
	caller, err := f.authenticate(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Renew(ctx, caller, csrFor(t, o.key)); !errors.Is(err, ca.ErrRequest) {
		t.Fatalf("same key: %v", err)
	}
	f.clock = f.clock.Add(5 * 24 * time.Hour)
	key, csr := newCSR(t)
	creds, err := f.service.Renew(ctx, caller, csr)
	if err != nil {
		t.Fatal(err)
	}
	if creds.APIKey != "" {
		t.Fatal("renewal returned an API key")
	}
	f.clock = f.clock.Add(3 * 24 * time.Hour) // the first certificate has expired
	renewed, err := f.authenticate(observer{key, der(t, creds.Certificate), o.apiKey})
	if err != nil {
		t.Fatal(err)
	}
	if renewed.Installation != caller.Installation {
		t.Fatalf("installation changed: %s", renewed.Installation)
	}
}

func TestCompaniesAndTokensAreValidated(t *testing.T) {
	f := setup(t)
	if err := f.service.CreateCompany(ctx, "acme", "Again"); !errors.Is(err, provider.ErrExists) {
		t.Fatalf("duplicate: %v", err)
	}
	for _, id := range []string{"", "Acme", "a_b", "-a", "a/b"} {
		if err := f.service.CreateCompany(ctx, id, "x"); !errors.Is(err, provider.ErrInvalid) {
			t.Fatalf("%q: %v", id, err)
		}
	}
	if err := f.service.CreateCompany(ctx, "other", " "); !errors.Is(err, provider.ErrInvalid) {
		t.Fatalf("blank name: %v", err)
	}
	if _, _, err := f.service.CreateEnrollmentToken(ctx, "ghost", "shop"); !errors.Is(err, provider.ErrNotFound) {
		t.Fatalf("unknown company: %v", err)
	}
	if _, _, err := f.service.CreateEnrollmentToken(ctx, "acme", "Not Kebab"); !errors.Is(err, provider.ErrInvalid) {
		t.Fatalf("bad project: %v", err)
	}
	if err := f.service.RevokeInstallation(ctx, "ghost"); !errors.Is(err, provider.ErrNotFound) {
		t.Fatalf("unknown installation: %v", err)
	}
}

func TestInstallationsAreListedPerCompany(t *testing.T) {
	f := setup(t)
	f.enroll()
	f.enroll()
	list, err := f.service.Installations(ctx, "acme")
	if err != nil || len(list) != 2 {
		t.Fatalf("%v, %v", list, err)
	}
	if _, err := f.service.Installations(ctx, "ghost"); !errors.Is(err, provider.ErrNotFound) {
		t.Fatalf("unknown company: %v", err)
	}
}
