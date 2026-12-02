package signing

import (
	"crypto/x509"
	"encoding/json"
	"net/http"
	"os"
	"testing"
)

// The vector is published for other implementations (the observer). It must
// keep verifying: if it stops, the signature format changed.
func TestThePublishedVectorStillVerifies(t *testing.T) {
	raw, err := os.ReadFile("testdata/vector-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	v := map[string]string{}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	for _, n := range []string{HeaderTimestamp, HeaderCertificate, HeaderSignature, HeaderAPIKey} {
		h.Set(n, v[n])
	}
	p, err := Parse(h)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(p.CertificateDER)
	if err != nil {
		t.Fatal(err)
	}
	m := Message{Audience: v["audience"], Method: v["method"], Target: v["target"], Body: []byte(v["body"])}
	if err := p.Verify(m, cert.PublicKey, now); err != nil {
		t.Fatal(err)
	}
}
