package api_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Pitaiya/ms-provider/internal/api"
	"github.com/Pitaiya/ms-provider/internal/ca"
	"github.com/Pitaiya/ms-provider/internal/memstore"
	"github.com/Pitaiya/ms-provider/internal/provider"
	"github.com/Pitaiya/ms-provider/internal/signing"
)

const adminToken = "admin-token-for-tests-0123456789"

func server(t *testing.T) *httptest.Server {
	t.Helper()
	certPEM, keyPEM, err := ca.Generate("test", time.Now(), 24*365*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := ca.Load(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(api.New(provider.New(authority, memstore.New(), time.Now), adminToken))
	t.Cleanup(s.Close)
	return s
}

func do(t *testing.T, s *httptest.Server, method, path string, header http.Header, body string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, s.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	res, err := s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("%s %s: %d %q", method, path, res.StatusCode, raw)
		}
	}
	return res.StatusCode, out
}

func admin() http.Header {
	return http.Header{"Authorization": {"Bearer " + adminToken}}
}

func expect(t *testing.T, got, want int, body map[string]any) {
	t.Helper()
	if got != want {
		t.Fatalf("status %d, want %d: %v", got, want, body)
	}
}

func token(t *testing.T, s *httptest.Server) string {
	t.Helper()
	status, body := do(t, s, "POST", "/admin/v1/companies", admin(), `{"id":"acme","name":"Acme"}`)
	if status != http.StatusCreated && status != http.StatusConflict {
		t.Fatalf("create company: %d %v", status, body)
	}
	status, body = do(t, s, "POST", "/admin/v1/companies/acme/enrollment-tokens", admin(), `{"project":"shop"}`)
	expect(t, status, http.StatusCreated, body)
	return body["enrollment_token"].(string)
}

func newCSR(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func jsonOf(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func enrollment(t *testing.T, tok, csr string) string {
	return jsonOf(t, map[string]any{"schema_version": 1, "enrollment_token": tok, "csr": csr, "observer_version": "0.1.0"})
}

func sign(t *testing.T, path, body string, key *ecdsa.PrivateKey, certPEM, apiKey string) http.Header {
	t.Helper()
	block, _ := pem.Decode([]byte(certPEM))
	h := http.Header{}
	m := signing.Message{Audience: api.Audience, Method: "POST", Target: path, Body: []byte(body)}
	if err := signing.Sign(h, m, key, block.Bytes, apiKey, time.Now()); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestEnrollRenewAndRevoke(t *testing.T) {
	s := server(t)
	key, csr := newCSR(t)
	status, creds := do(t, s, "POST", "/v1/enrollments", nil, enrollment(t, token(t, s), csr))
	expect(t, status, http.StatusCreated, creds)
	for _, field := range []string{"schema_version", "certificate", "chain", "expires_at", "renew_after", "api_key"} {
		if creds[field] == nil {
			t.Fatalf("missing %s: %v", field, creds)
		}
	}
	certificate, apiKey := creds["certificate"].(string), creds["api_key"].(string)

	next, nextCSR := newCSR(t)
	body := jsonOf(t, map[string]any{"schema_version": 1, "csr": nextCSR})
	status, renewed := do(t, s, "POST", "/v1/renewals", sign(t, "/v1/renewals", body, key, certificate, apiKey), body)
	expect(t, status, http.StatusOK, renewed)
	if _, ok := renewed["api_key"]; ok {
		t.Fatal("renewal returned an API key")
	}

	status, list := do(t, s, "GET", "/admin/v1/companies/acme/installations", admin(), "")
	expect(t, status, http.StatusOK, list)
	installations := list["installations"].([]any)
	if len(installations) != 1 {
		t.Fatalf("installations: %v", list)
	}
	first := installations[0].(map[string]any)
	if _, leaked := first["api_key_hash"]; leaked {
		t.Fatal("the listing exposes the key hash")
	}
	status, out := do(t, s, "POST", "/admin/v1/installations/"+first["id"].(string)+"/revoke", admin(), "")
	expect(t, status, http.StatusNoContent, out)

	_, thirdCSR := newCSR(t)
	body = jsonOf(t, map[string]any{"schema_version": 1, "csr": thirdCSR})
	status, out = do(t, s, "POST", "/v1/renewals", sign(t, "/v1/renewals", body, next, renewed["certificate"].(string), apiKey), body)
	expect(t, status, http.StatusUnauthorized, out)
}

func TestEnrollmentErrors(t *testing.T) {
	s := server(t)
	_, csr := newCSR(t)
	tok := token(t, s)
	cases := map[string]struct {
		body string
		want int
	}{
		"not json":       {"nope", http.StatusBadRequest},
		"unknown field":  {`{"schema_version":1,"company_id":"x"}`, http.StatusBadRequest},
		"two documents":  {enrollment(t, tok, csr) + "{}", http.StatusBadRequest},
		"wrong version":  {strings.Replace(enrollment(t, tok, csr), `"schema_version":1`, `"schema_version":2`, 1), http.StatusBadRequest},
		"no version":     {jsonOf(t, map[string]any{"schema_version": 1, "enrollment_token": tok, "csr": csr}), http.StatusBadRequest},
		"bad csr":        {enrollment(t, tok, "nope"), http.StatusBadRequest},
		"short token":    {enrollment(t, "abc", csr), http.StatusBadRequest},
		"unknown token":  {enrollment(t, "unknown-token-0000", csr), http.StatusForbidden},
		"too large body": {enrollment(t, tok, strings.Repeat("a", 70_000)), http.StatusRequestEntityTooLarge},
	}
	for name, c := range cases {
		status, body := do(t, s, "POST", "/v1/enrollments", nil, c.body)
		if status != c.want {
			t.Fatalf("%s: %d, want %d: %v", name, status, c.want, body)
		}
	}
	status, body := do(t, s, "POST", "/v1/enrollments", nil, enrollment(t, tok, csr))
	expect(t, status, http.StatusCreated, body)
}

func TestRenewalNeedsASignature(t *testing.T) {
	s := server(t)
	status, body := do(t, s, "POST", "/v1/renewals", nil, `{"schema_version":1,"csr":"x"}`)
	expect(t, status, http.StatusUnauthorized, body)
	if body["error"] != "unauthorized" {
		t.Fatalf("the reason leaked: %v", body)
	}
}

func TestAdminRoutesNeedTheAdminToken(t *testing.T) {
	s := server(t)
	for _, h := range []http.Header{nil, {"Authorization": {"Bearer wrong"}}, {"Authorization": {adminToken}}} {
		for _, route := range [][2]string{
			{"POST", "/admin/v1/companies"},
			{"POST", "/admin/v1/companies/acme/activate"},
			{"POST", "/admin/v1/companies/acme/deactivate"},
			{"POST", "/admin/v1/companies/acme/enrollment-tokens"},
			{"GET", "/admin/v1/companies/acme/installations"},
			{"POST", "/admin/v1/installations/x/revoke"},
		} {
			status, body := do(t, s, route[0], route[1], h, "{}")
			expect(t, status, http.StatusUnauthorized, body)
		}
	}
}

func TestAnEmptyAdminTokenDisablesTheAdminRoutes(t *testing.T) {
	s := httptest.NewServer(api.New(nil, ""))
	t.Cleanup(s.Close)
	status, body := do(t, s, "POST", "/admin/v1/companies", http.Header{"Authorization": {"Bearer "}}, "{}")
	expect(t, status, http.StatusUnauthorized, body)
}

func TestAdminErrors(t *testing.T) {
	s := server(t)
	token(t, s)
	cases := []struct {
		method, path, body string
		want               int
	}{
		{"POST", "/admin/v1/companies", `{"id":"acme","name":"Acme"}`, http.StatusConflict},
		{"POST", "/admin/v1/companies", `{"id":"Bad Id","name":"x"}`, http.StatusBadRequest},
		{"POST", "/admin/v1/companies/ghost/enrollment-tokens", `{"project":"shop"}`, http.StatusNotFound},
		{"POST", "/admin/v1/companies/ghost/deactivate", "", http.StatusNotFound},
		{"POST", "/admin/v1/companies/acme/deactivate", "", http.StatusNoContent},
		{"POST", "/admin/v1/companies/acme/activate", "", http.StatusNoContent},
		{"POST", "/admin/v1/installations/ghost/revoke", "", http.StatusNotFound},
	}
	for _, c := range cases {
		status, body := do(t, s, c.method, c.path, admin(), c.body)
		if status != c.want {
			t.Fatalf("%s %s: %d, want %d: %v", c.method, c.path, status, c.want, body)
		}
	}
}

func TestHealth(t *testing.T) {
	status, body := do(t, server(t), "GET", "/healthz", nil, "")
	expect(t, status, http.StatusOK, body)
}
