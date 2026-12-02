package signing

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func message() Message {
	return Message{Audience: "ms-vigilant", Method: "POST", Target: "/v1/batches", Body: []byte(`{"a":1}`)}
}

func signed(t *testing.T, k *ecdsa.PrivateKey, m Message) http.Header {
	t.Helper()
	h := http.Header{}
	if err := Sign(h, m, k, []byte("der-bytes"), "the-api-key", now); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestCanonicalStringIsStable(t *testing.T) {
	got := string(Canonical(message(), "2026-12-02T10:00:00Z"))
	want := "PITAIYA-SIG-V1\nms-vigilant\nPOST\n/v1/batches\n2026-12-02T10:00:00Z\n" +
		"015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862"
	if got != want {
		t.Fatalf("canonical:\n%q\nwant\n%q", got, want)
	}
}

func TestASignedRequestVerifies(t *testing.T) {
	k := newKey(t)
	p, err := Parse(signed(t, k, message()))
	if err != nil {
		t.Fatal(err)
	}
	if string(p.CertificateDER) != "der-bytes" || p.APIKey != "the-api-key" {
		t.Fatalf("parsed: %+v", p)
	}
	if err := p.Verify(message(), &k.PublicKey, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
}

func TestAnythingThatChangesBreaksTheSignature(t *testing.T) {
	k := newKey(t)
	cases := map[string]func(*Message){
		"audience": func(m *Message) { m.Audience = "ms-provider" },
		"method":   func(m *Message) { m.Method = "PUT" },
		"target":   func(m *Message) { m.Target = "/v1/batches?x=1" },
		"body":     func(m *Message) { m.Body = []byte(`{"a":2}`) },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			p, err := Parse(signed(t, k, message()))
			if err != nil {
				t.Fatal(err)
			}
			m := message()
			change(&m)
			if err := p.Verify(m, &k.PublicKey, now); !errors.Is(err, ErrSignature) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestAnotherKeyDoesNotVerify(t *testing.T) {
	p, err := Parse(signed(t, newKey(t), message()))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(message(), &newKey(t).PublicKey, now); !errors.Is(err, ErrSignature) {
		t.Fatalf("got %v", err)
	}
}

func TestOnlyECDSAP256KeysAreAccepted(t *testing.T) {
	p, err := Parse(signed(t, newKey(t), message()))
	if err != nil {
		t.Fatal(err)
	}
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, pub := range []any{&r.PublicKey, &p384.PublicKey} {
		if err := p.Verify(message(), pub, now); !errors.Is(err, ErrSignature) {
			t.Fatalf("%T: got %v", pub, err)
		}
	}
}

func TestTheTimestampMustBeWithinTheWindow(t *testing.T) {
	k := newKey(t)
	p, err := Parse(signed(t, k, message()))
	if err != nil {
		t.Fatal(err)
	}
	for _, offset := range []time.Duration{Window, -Window} {
		if err := p.Verify(message(), &k.PublicKey, now.Add(offset)); err != nil {
			t.Fatalf("%v: %v", offset, err)
		}
	}
	for _, offset := range []time.Duration{Window + time.Second, -Window - time.Second} {
		if err := p.Verify(message(), &k.PublicKey, now.Add(offset)); !errors.Is(err, ErrExpired) {
			t.Fatalf("%v: got %v", offset, err)
		}
	}
}

func TestAChangedTimestampBreaksTheSignature(t *testing.T) {
	k := newKey(t)
	h := signed(t, k, message())
	h.Set(HeaderTimestamp, "2026-12-02T10:00:01Z")
	p, err := Parse(h)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify(message(), &k.PublicKey, now); !errors.Is(err, ErrSignature) {
		t.Fatalf("got %v", err)
	}
}

func TestMissingOrBrokenHeadersAreRejected(t *testing.T) {
	k := newKey(t)
	for _, name := range []string{HeaderTimestamp, HeaderCertificate, HeaderSignature, HeaderAPIKey} {
		h := signed(t, k, message())
		h.Del(name)
		if _, err := Parse(h); !errors.Is(err, ErrMalformed) {
			t.Fatalf("without %s: got %v", name, err)
		}
	}
	for name, value := range map[string]string{HeaderTimestamp: "yesterday", HeaderCertificate: "!!", HeaderSignature: "!!"} {
		h := signed(t, k, message())
		h.Set(name, value)
		if _, err := Parse(h); !errors.Is(err, ErrMalformed) {
			t.Fatalf("bad %s: got %v", name, err)
		}
	}
}
