// Package oidc checks workload identity tokens: short-lived JWTs that a platform
// such as GitHub Actions or Kubernetes gives to the program it runs.
//
// It accepts little on purpose: issuers that the server's operator listed, RS256
// and ES256, and exact matches.
package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/netguard"
)

const (
	leeway   = 30 * time.Second
	maxLife  = 24 * time.Hour // a token that lives longer is a password
	maxToken = 8 << 10
	maxDoc   = 256 << 10
	fresh    = time.Hour      // reload keys after this
	stale    = 24 * time.Hour // keep using keys this long when reloading fails
	retry    = 30 * time.Second
)

// Issuer is one platform the operator trusts to name workloads.
type Issuer struct {
	URL          string `toml:"issuer"`
	JWKSFile     string `toml:"jwks_file"`     // read keys from here and make no request
	AllowPrivate bool   `toml:"allow_private"` // its address may be on a private network
}

// Want is what a token must say.
type Want struct{ Issuer, Audience, Subject string }

// Verifier checks tokens.
type Verifier struct {
	issuers map[string]*source
	now     func() time.Time
}

type source struct {
	Issuer
	mu      sync.Mutex
	client  *http.Client
	keys    map[string]key
	loaded  time.Time
	attempt time.Time
}

type key struct {
	alg string
	pub crypto.PublicKey
}

// New makes a verifier for these issuers only.
func New(list []Issuer) (*Verifier, error) {
	v := &Verifier{issuers: map[string]*source{}, now: time.Now}
	for _, i := range list {
		if u, err := url.Parse(i.URL); err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return nil, fmt.Errorf("oidc issuer %q must be an https address", i.URL)
		}
		v.issuers[i.URL] = &source{Issuer: i, client: &http.Client{
			Timeout: 5 * time.Second,
			// No proxy: it would do the DNS lookup, and the address check would see only the proxy.
			Transport: &http.Transport{DialContext: netguard.Dial(i.AllowPrivate), TLSHandshakeTimeout: 5 * time.Second,
				DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}}
	}
	return v, nil
}

func part(s string, into any) error {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, into)
}

func str(m map[string]json.RawMessage, k string) string {
	var s string
	json.Unmarshal(m[k], &s)
	return s
}

func num(m map[string]json.RawMessage, k string) (time.Time, bool) {
	var f float64
	if m[k] == nil || json.Unmarshal(m[k], &f) != nil || f < 0 || f > 1e11 {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0), true
}

// Verify checks one token.
func (v *Verifier) Verify(ctx context.Context, raw string, w Want) error {
	src := v.issuers[w.Issuer]
	if src == nil {
		return errors.New("this server does not accept that issuer")
	}
	if raw == "" || len(raw) > maxToken {
		return errors.New("no token, or one that is too long")
	}
	ps := strings.Split(raw, ".")
	if len(ps) != 3 {
		return errors.New("not a signed JWT")
	}
	// Maps and not structs, because struct decoding also accepts "SUB" for "sub".
	var h, c map[string]json.RawMessage
	if part(ps[0], &h) != nil || part(ps[1], &c) != nil {
		return errors.New("damaged token")
	}
	alg, kid := str(h, "alg"), str(h, "kid")
	if alg != "RS256" && alg != "ES256" {
		return errors.New("signature algorithm not allowed")
	}
	if _, ok := h["crit"]; ok || kid == "" {
		return errors.New("unsupported token header")
	}
	if str(c, "iss") != w.Issuer { // before looking for a key
		return errors.New("wrong issuer")
	}
	k, err := src.key(ctx, kid, v.now())
	if err != nil {
		return err
	}
	if k.alg != alg {
		return errors.New("the key is for another algorithm")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(ps[2])
	if err != nil {
		return errors.New("damaged signature")
	}
	sum := sha256.Sum256([]byte(ps[0] + "." + ps[1]))
	switch p := k.pub.(type) {
	case *rsa.PublicKey:
		if rsa.VerifyPKCS1v15(p, crypto.SHA256, sum[:], sig) != nil {
			return errors.New("bad signature")
		}
	case *ecdsa.PublicKey:
		if len(sig) != 64 || !ecdsa.Verify(p, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return errors.New("bad signature")
		}
	default:
		return errors.New("bad key")
	}
	now := v.now()
	exp, ok := num(c, "exp")
	if !ok || !now.Before(exp.Add(leeway)) {
		return errors.New("expired, or no expiry")
	}
	if exp.After(now.Add(maxLife)) {
		return errors.New("the token lives too long")
	}
	for _, n := range []string{"nbf", "iat"} {
		if _, there := c[n]; there {
			if t, ok := num(c, n); !ok || t.After(now.Add(leeway)) {
				return errors.New("not valid yet")
			}
		}
	}
	var aud []string
	if json.Unmarshal(c["aud"], &aud) != nil {
		aud = []string{str(c, "aud")}
	}
	if w.Audience == "" || !slices.Contains(aud, w.Audience) {
		return errors.New("wrong audience")
	}
	if w.Subject == "" || str(c, "sub") != w.Subject {
		return errors.New("wrong subject")
	}
	return nil
}

func (s *source) key(ctx context.Context, kid string, now time.Time) (key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.keys[kid]
	if ok && now.Sub(s.loaded) < fresh {
		return k, nil
	}
	if now.Sub(s.attempt) >= retry { // unknown key IDs must not cause a request each
		s.attempt = now
		// A caller that hangs up must not make the load fail for everyone else.
		if ks, err := s.load(context.WithoutCancel(ctx)); err == nil {
			s.keys, s.loaded = ks, now
			k, ok = s.keys[kid]
		}
	}
	if !ok || now.Sub(s.loaded) >= stale {
		return key{}, errors.New("the issuer's key is not known")
	}
	return k, nil
}

func (s *source) load(ctx context.Context) (map[string]key, error) {
	if s.JWKSFile != "" {
		b, err := os.ReadFile(s.JWKSFile)
		if err != nil {
			return nil, err
		}
		return parseKeys(b)
	}
	b, err := s.get(ctx, strings.TrimSuffix(s.URL, "/")+"/.well-known/openid-configuration")
	if err != nil {
		return nil, err
	}
	var d map[string]json.RawMessage
	if json.Unmarshal(b, &d) != nil || str(d, "issuer") != s.URL {
		return nil, errors.New("the discovery document names another issuer")
	}
	if b, err = s.get(ctx, str(d, "jwks_uri")); err != nil {
		return nil, err
	}
	return parseKeys(b)
}

func (s *source) get(ctx context.Context, u string) ([]byte, error) {
	if !strings.HasPrefix(u, "https://") {
		return nil, errors.New("not an https address")
	}
	r, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	res, err := s.client.Do(r)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxDoc+1))
	if err != nil || res.StatusCode != 200 || len(b) > maxDoc {
		return nil, fmt.Errorf("status %d, or the answer is too large", res.StatusCode)
	}
	return b, nil
}

func parseKeys(b []byte) (map[string]key, error) {
	var set struct {
		Keys []struct{ Kty, Kid, Use, Alg, Crv, N, E, X, Y string }
	}
	if err := json.Unmarshal(b, &set); err != nil {
		return nil, errors.New("damaged key set")
	}
	out := map[string]key{}
	dec := func(s string) []byte { b, _ := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "=")); return b }
	for _, j := range set.Keys {
		if j.Kid == "" || (j.Use != "" && j.Use != "sig") {
			continue
		}
		var k key
		switch {
		case j.Kty == "RSA" && (j.Alg == "" || j.Alg == "RS256"):
			n, e := new(big.Int).SetBytes(dec(j.N)), new(big.Int).SetBytes(dec(j.E))
			if n.BitLen() < 2048 || n.BitLen() > 8192 || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 || e.Bit(0) == 0 {
				continue
			}
			k = key{"RS256", &rsa.PublicKey{N: n, E: int(e.Int64())}}
		case j.Kty == "EC" && j.Crv == "P-256" && (j.Alg == "" || j.Alg == "ES256"):
			x, y := dec(j.X), dec(j.Y)
			if len(x) != 32 || len(y) != 32 {
				continue
			}
			p, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, x, y)) // checks that it is on the curve
			if err != nil {
				continue
			}
			k = key{"ES256", p}
		default:
			continue
		}
		if _, twice := out[j.Kid]; twice {
			return nil, errors.New("two keys share an ID")
		}
		out[j.Kid] = k
	}
	if len(out) == 0 {
		return nil, errors.New("no usable key")
	}
	return out, nil
}
