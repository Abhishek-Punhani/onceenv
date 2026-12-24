package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func ok(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

var b64 = base64.RawURLEncoding.EncodeToString

type m = map[string]any

func sign(t testing.TB, k any, head, claims m) string {
	enc := func(v any) string { b, _ := json.Marshal(v); return b64(b) }
	s := enc(head) + "." + enc(claims)
	h := sha256.Sum256([]byte(s))
	var sig []byte
	switch k := k.(type) {
	case *rsa.PrivateKey:
		var err error
		sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, h[:])
		ok(t, err)
	case *ecdsa.PrivateKey:
		r, q, err := ecdsa.Sign(rand.Reader, k, h[:])
		ok(t, err)
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		q.FillBytes(sig[32:])
	case []byte:
		w := hmac.New(sha256.New, k)
		w.Write([]byte(s))
		sig = w.Sum(nil)
	}
	return s + "." + b64(sig)
}

func TestVerify(t *testing.T) {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	ok(t, err)
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ok(t, err)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	ok(t, err)
	pt, err := ek.PublicKey.Bytes()
	ok(t, err)
	loads, down := 0, false
	var iss string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down {
			w.WriteHeader(500)
			return
		}
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q}`, iss, iss+"/keys")
		case "/keys":
			loads++
			fmt.Fprintf(w, `{"keys":[{"kty":"RSA","kid":"r","use":"sig","n":%q,"e":"AQAB"},{"kty":"EC","crv":"P-256","kid":"e","x":%q,"y":%q},
				{"kty":"RSA","kid":"enc","use":"enc","n":%q,"e":"AQAB"},{"kty":"oct","kid":"sym","k":"AAAA"}]}`,
				b64(rk.N.Bytes()), b64(pt[1:33]), b64(pt[33:]), b64(other.N.Bytes()))
		}
	}))
	defer ts.Close()
	iss = ts.URL
	v, err := New([]Issuer{{URL: iss, AllowPrivate: true}})
	ok(t, err)
	src := v.issuers[iss]
	src.client.Transport.(*http.Transport).TLSClientConfig = ts.Client().Transport.(*http.Transport).TLSClientConfig
	now := time.Now()
	v.now = func() time.Time { return now }
	w := Want{iss, "https://s.example", "repo:shop/api"}
	claims := func(change m) m {
		c := m{"iss": iss, "aud": []string{"x", w.Audience}, "sub": w.Subject, "exp": now.Add(time.Minute).Unix(), "nbf": now.Unix(), "iat": now.Unix()}
		for k, x := range change {
			if c[k] = x; x == nil {
				delete(c, k)
			}
		}
		return c
	}
	rs, es := m{"alg": "RS256", "kid": "r"}, m{"alg": "ES256", "kid": "e"}
	ok(t, v.Verify(t.Context(), sign(t, rk, rs, claims(nil)), w))
	ok(t, v.Verify(t.Context(), sign(t, ek, es, claims(m{"aud": w.Audience, "nbf": nil})), w))
	good := sign(t, rk, rs, claims(nil))
	for name, raw := range map[string]string{
		"empty":               "",
		"none":                b64([]byte(`{"alg":"none","kid":"r"}`)) + "." + strings.Split(good, ".")[1] + ".",
		"HMAC with the key":   sign(t, rk.N.Bytes(), m{"alg": "HS256", "kid": "r"}, claims(nil)),
		"algorithm of other":  sign(t, rk, m{"alg": "ES256", "kid": "r"}, claims(nil)),
		"RSA under EC key ID": sign(t, rk, m{"alg": "RS256", "kid": "e"}, claims(nil)),
		"other key":           sign(t, other, rs, claims(nil)),
		"encryption key":      sign(t, other, m{"alg": "RS256", "kid": "enc"}, claims(nil)),
		"unknown key ID":      sign(t, rk, m{"alg": "RS256", "kid": "zz"}, claims(nil)),
		"no key ID":           sign(t, rk, m{"alg": "RS256"}, claims(nil)),
		"crit":                sign(t, rk, m{"alg": "RS256", "kid": "r", "crit": []string{"x"}}, claims(nil)),
		"expired":             sign(t, rk, rs, claims(m{"exp": now.Add(-time.Minute).Unix()})),
		"no expiry":           sign(t, rk, rs, claims(m{"exp": nil})),
		"lives a year":        sign(t, rk, rs, claims(m{"exp": now.Add(8760 * time.Hour).Unix()})),
		"not yet valid":       sign(t, rk, rs, claims(m{"nbf": now.Add(time.Hour).Unix()})),
		"from the future":     sign(t, rk, rs, claims(m{"iat": now.Add(time.Hour).Unix()})),
		"wrong audience":      sign(t, rk, rs, claims(m{"aud": "https://other.example"})),
		"no audience":         sign(t, rk, rs, claims(m{"aud": nil})),
		"wrong subject":       sign(t, rk, rs, claims(m{"sub": "repo:shop/api2"})),
		"SUB is not sub":      sign(t, rk, rs, claims(m{"sub": nil, "SUB": w.Subject})),
		"wrong issuer":        sign(t, rk, rs, claims(m{"iss": "https://evil.example"})),
		"changed claims":      strings.Split(good, ".")[0] + "." + strings.Split(sign(t, other, rs, claims(m{"x": 1})), ".")[1] + "." + strings.Split(good, ".")[2],
		"four parts":          good + ".x",
	} {
		if v.Verify(t.Context(), raw, w) == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	if loads != 1 {
		t.Errorf("the keys were loaded %d times", loads)
	}
	if v.Verify(t.Context(), good, Want{"https://evil.example", w.Audience, w.Subject}) == nil {
		t.Error("used an issuer that the operator did not list")
	}
	// Keys outlive a short outage of the issuer, but not a day.
	down = true
	now = now.Add(2 * time.Hour)
	ok(t, v.Verify(t.Context(), sign(t, rk, rs, claims(nil)), w))
	now = now.Add(23 * time.Hour)
	if v.Verify(t.Context(), sign(t, rk, rs, claims(nil)), w) == nil {
		t.Error("used day-old keys")
	}
}

func TestKeyFetchIsGuarded(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("connected to a private address") }))
	defer ts.Close()
	v, err := New([]Issuer{{URL: ts.URL}, {URL: "https://169.254.169.254", AllowPrivate: true}})
	ok(t, err)
	for u, s := range v.issuers {
		if _, err := s.load(t.Context()); err == nil || !strings.Contains(err.Error(), "refusing to connect") {
			t.Errorf("%s: %v", u, err)
		}
	}
	redirect := httptest.NewTLSServer(http.RedirectHandler("https://127.0.0.1:1/", 302))
	defer redirect.Close()
	v, err = New([]Issuer{{URL: redirect.URL, AllowPrivate: true}})
	ok(t, err)
	s := v.issuers[redirect.URL]
	s.client.Transport.(*http.Transport).TLSClientConfig = redirect.Client().Transport.(*http.Transport).TLSClientConfig
	if _, err := s.load(t.Context()); err == nil || !strings.Contains(err.Error(), "302") {
		t.Errorf("redirect: %v", err)
	}
	for _, u := range []string{"http://s.example", "https://", "https://a@b", "file:///etc/passwd"} {
		if _, err := New([]Issuer{{URL: u}}); err == nil {
			t.Errorf("accepted issuer %s", u)
		}
	}
	small := new(big.Int).Lsh(big.NewInt(1), 1023)
	if _, err := parseKeys(fmt.Appendf(nil, `{"keys":[{"kty":"RSA","kid":"a","n":%q,"e":"AQAB"}]}`, b64(small.Bytes()))); err == nil {
		t.Error("accepted a 1024-bit key")
	}
}
