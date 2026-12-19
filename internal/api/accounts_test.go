package api_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Pitaiya/ms-provider/internal/accounts"
	"github.com/Pitaiya/ms-provider/internal/api"
	"github.com/Pitaiya/ms-provider/internal/ca"
	"github.com/Pitaiya/ms-provider/internal/firebase"
	"github.com/Pitaiya/ms-provider/internal/memstore"
	"github.com/Pitaiya/ms-provider/internal/provider"
)

const webOrigin = "http://localhost:5173"

// fakeVerifier accepts the name of a person as their token.
type fakeVerifier struct{}

func (fakeVerifier) Verify(_ context.Context, token string) (accounts.Person, error) {
	switch token {
	case "ana", "bia":
		return accounts.Person{UID: "uid-" + token, Email: token + "@x.dev"}, nil
	case "outage":
		return accounts.Person{}, errors.New("no keys")
	}
	return accounts.Person{}, firebase.ErrToken
}

func accountsServer(t *testing.T) *httptest.Server {
	t.Helper()
	certPEM, keyPEM, err := ca.Generate("test", time.Now(), 24*365*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := ca.Load(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	store := memstore.New()
	s := httptest.NewServer(api.New(provider.New(authority, store, time.Now), adminToken,
		api.WithAccounts(accounts.New(store, time.Now), fakeVerifier{}, []string{webOrigin})))
	t.Cleanup(s.Close)
	return s
}

func as(person string) http.Header {
	return http.Header{"Authorization": {"Bearer " + person}}
}

func TestAPersonCreatesAnOrganizationAndInvitesAnother(t *testing.T) {
	s := accountsServer(t)
	status, body := do(t, s, "POST", "/v1/organizations", as("ana"), `{"id":"acme","name":"Acme"}`)
	expect(t, status, 201, body)
	status, body = do(t, s, "POST", "/v1/organizations/acme/invitations", as("ana"), `{"email":"bia@x.dev","role":"member"}`)
	expect(t, status, 201, body)
	invitation := body["invitation_token"].(string)
	if body["expires_at"] == "" {
		t.Fatal(body)
	}
	status, body = do(t, s, "GET", "/v1/invitations/"+invitation, as("bia"), "")
	expect(t, status, 200, body)
	if body["organization"].(map[string]any)["name"] != "Acme" || body["role"] != "member" || body["invited_by"] != "ana@x.dev" || body["members"] != 1.0 {
		t.Fatal(body)
	}
	status, body = do(t, s, "GET", "/v1/invitations/"+invitation, as("ana"), "")
	expect(t, status, 404, body)
	status, body = do(t, s, "POST", "/v1/invitations/accept", as("bia"), `{"invitation_token":"`+invitation+`"}`)
	expect(t, status, 200, body)
	if body["organization_id"] != "acme" {
		t.Fatal(body)
	}
	status, body = do(t, s, "GET", "/v1/organizations", as("bia"), "")
	expect(t, status, 200, body)
	org := body["organizations"].([]any)[0].(map[string]any)
	if org["id"] != "acme" || org["role"] != "member" || org["active"] != false {
		t.Fatal(body)
	}
	status, body = do(t, s, "GET", "/v1/organizations/acme/members", as("bia"), "")
	expect(t, status, 200, body)
	if len(body["members"].([]any)) != 2 {
		t.Fatal(body)
	}
	status, body = do(t, s, "POST", "/v1/organizations/acme/invitations", as("bia"), `{"email":"eva@x.dev","role":"member"}`)
	expect(t, status, 403, body)
	status, body = do(t, s, "DELETE", "/v1/organizations/acme/members/uid-ana", as("ana"), "")
	expect(t, status, 409, body)
	status, body = do(t, s, "DELETE", "/v1/organizations/acme/members/uid-bia", as("ana"), "")
	expect(t, status, 204, body)
	status, body = do(t, s, "GET", "/v1/organizations/acme/members", as("bia"), "")
	expect(t, status, 404, body)
	status, body = do(t, s, "POST", "/v1/invitations/accept", as("bia"), `{"invitation_token":"`+invitation+`"}`)
	expect(t, status, 403, body)
}

func TestAccountRoutesNeedAPerson(t *testing.T) {
	s := accountsServer(t)
	for header, want := range map[string]int{"": 401, "Bearer nobody": 401, "ana": 401, "Bearer " + adminToken: 401, "Bearer outage": 500} {
		status, body := do(t, s, "GET", "/v1/organizations", http.Header{"Authorization": {header}}, "")
		expect(t, status, want, body)
	}
}

func TestOnlyTheWebAppMayCallFromABrowser(t *testing.T) {
	s := accountsServer(t)
	ask := func(method, path, origin string) *http.Response {
		req, _ := http.NewRequest(method, s.URL+path, nil)
		req.Header.Set("Origin", origin)
		req.Header.Set("Access-Control-Request-Method", "DELETE")
		res, err := s.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res
	}
	for _, path := range []string{"/v1/organizations", "/v1/organizations/acme/members/x", "/v1/invitations/accept"} {
		res := ask("OPTIONS", path, webOrigin)
		if res.StatusCode != 204 || res.Header.Get("Access-Control-Allow-Origin") != webOrigin || res.Header.Get("Access-Control-Allow-Headers") == "" {
			t.Fatal(path, res.Status, res.Header)
		}
	}
	if got := ask("GET", "/v1/organizations", webOrigin).Header.Get("Access-Control-Allow-Origin"); got != webOrigin {
		t.Fatal("a refusal must be readable by the web app too:", got)
	}
	for _, c := range [][2]string{{"/v1/organizations", "https://evil.example"}, {"/admin/v1/companies", webOrigin}} {
		if got := ask("OPTIONS", c[0], c[1]).Header.Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatal(c, got)
		}
	}
}

func TestWithoutAccountsTheRoutesDoNotExist(t *testing.T) {
	s := server(t)
	res, err := s.Client().Get(s.URL + "/v1/organizations")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Fatal(res.Status)
	}
}
