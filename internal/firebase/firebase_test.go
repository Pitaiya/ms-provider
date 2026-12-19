package firebase_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Pitaiya/ms-provider/internal/firebase"
)

var (
	ctx = context.Background()
	now = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
)

func newKey(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func sign(t *testing.T, key *rsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	part := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	signed := part(header) + "." + part(claims)
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func header() map[string]any { return map[string]any{"alg": "RS256", "kid": "k1"} }

func claims() map[string]any {
	return map[string]any{
		"iss": "https://securetoken.google.com/demo", "aud": "demo", "sub": "uid-ana",
		"email": "ana@pitaiya.dev", "email_verified": true,
		"iat": now.Unix() - 60, "auth_time": now.Unix() - 60, "exp": now.Unix() + 3000,
	}
}

type google struct {
	certificates map[string]string
	down         bool
	calls        int
}

func serve(t *testing.T, g *google) string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		g.calls++
		if g.down {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=3600, must-revalidate")
		_ = json.NewEncoder(w).Encode(g.certificates)
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func TestVerify(t *testing.T) {
	key, cert := newKey(t)
	other, _ := newKey(t)
	v := firebase.NewVerifier("demo", serve(t, &google{certificates: map[string]string{"k1": cert}}), func() time.Time { return now })

	person, err := v.Verify(ctx, sign(t, key, header(), claims()))
	if err != nil || person.UID != "uid-ana" || person.Email != "ana@pitaiya.dev" || !person.EmailVerified {
		t.Fatalf("%+v, %v", person, err)
	}

	with := func(k string, value any) string {
		c := claims()
		c[k] = value
		return sign(t, key, header(), c)
	}
	valid := sign(t, key, header(), claims())
	parts := strings.Split(valid, ".")
	for name, token := range map[string]string{
		"empty":            "",
		"not a token":      "a.b",
		"another key":      sign(t, other, header(), claims()),
		"unknown key id":   sign(t, key, map[string]any{"alg": "RS256", "kid": "k2"}, claims()),
		"unsigned":         sign(t, key, map[string]any{"alg": "none", "kid": "k1"}, claims()),
		"no signature":     parts[0] + "." + parts[1] + ".",
		"another project":  with("aud", "other"),
		"another issuer":   with("iss", "https://securetoken.google.com/other"),
		"expired":          with("exp", now.Unix()-120),
		"from the future":  with("iat", now.Unix()+600),
		"signed in later":  with("auth_time", now.Unix()+600),
		"nobody":           with("sub", ""),
		"without an email": with("email", ""),
	} {
		if _, err := v.Verify(ctx, token); !errors.Is(err, firebase.ErrToken) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestKeysAreCachedAndAnOutageIsNotABadToken(t *testing.T) {
	key, cert := newKey(t)
	g := &google{certificates: map[string]string{"k1": cert}, down: true}
	clock := now
	v := firebase.NewVerifier("demo", serve(t, g), func() time.Time { return clock })
	token := sign(t, key, header(), claims())

	if _, err := v.Verify(ctx, token); err == nil || errors.Is(err, firebase.ErrToken) {
		t.Fatalf("outage: %v", err)
	}
	g.down = false
	for range 3 {
		if _, err := v.Verify(ctx, token); err != nil {
			t.Fatal(err)
		}
	}
	if g.calls != 2 {
		t.Fatalf("fetched %d times", g.calls)
	}
	clock = now.Add(2 * time.Hour)
	c := claims()
	c["exp"] = clock.Unix() + 100
	if _, err := v.Verify(ctx, sign(t, key, header(), c)); err != nil || g.calls != 3 {
		t.Fatalf("after the cache expired: %d, %v", g.calls, err)
	}
}
