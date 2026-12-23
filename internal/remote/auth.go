// Package remote is the client side of onceenv-server: signed requests, machine
// tokens, and the checks that let a program take its secrets from a server that
// it does not trust.
package remote

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
)

const (
	hdrID    = "Onceenv-Id"
	hdrTime  = "Onceenv-Time"
	hdrNonce = "Onceenv-Nonce"
	hdrBody  = "Onceenv-Body"
	hdrSig   = "Onceenv-Signature"
	hdrOIDC  = "Onceenv-Oidc"
	hdrKey   = "Onceenv-Key" // only to create a project

	sigContext = "server-request"
)

// Window is how far a request's time may be from the server's clock.
const Window = 2 * time.Minute

// Signed is the part of a request that its signature covers. Naming the server
// stops one server from passing a request on to another.
type Signed struct {
	Server, Method, Path string
	ID                   string // member ID
	Time                 time.Time
	Nonce                string
	Body                 string // hex SHA-256 of the body
	OIDC                 string // workload identity token, if any
	Sig                  identity.Sig
}

func (s *Signed) message() []byte {
	o := sha256.Sum256([]byte(s.OIDC))
	return []byte(strings.Join([]string{"1", s.Server, s.Method, s.Path, s.ID,
		strconv.FormatInt(s.Time.Unix(), 10), s.Nonce, s.Body, hex.EncodeToString(o[:])}, "\n"))
}

// BodyHash is the value Signed.Body must have.
func BodyHash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// Sign adds the headers that authenticate one request.
func Sign(r *http.Request, server string, by *identity.Private, id string, body []byte, oidc string) error {
	n := make([]byte, 16)
	rand.Read(n)
	s := Signed{Server: server, Method: r.Method, Path: r.URL.EscapedPath(), ID: id, Time: time.Now(),
		Nonce: hex.EncodeToString(n), Body: BodyHash(body), OIDC: oidc}
	sig, err := by.Sign(sigContext, s.message())
	if err != nil {
		return err
	}
	r.Header.Set(hdrID, s.ID)
	r.Header.Set(hdrTime, strconv.FormatInt(s.Time.Unix(), 10))
	r.Header.Set(hdrNonce, s.Nonce)
	r.Header.Set(hdrBody, s.Body)
	r.Header.Set(hdrSig, base64.RawURLEncoding.EncodeToString(append(sig.Ed, sig.PQ...)))
	if oidc != "" {
		r.Header.Set(hdrOIDC, oidc)
	}
	if r.Method == "POST" {
		pub, err := by.Public()
		if err != nil {
			return err
		}
		r.Header.Set(hdrKey, pub.String())
	}
	return nil
}

// CreatorKey reads the public key that comes with a request to create a project.
// It proves nothing until its ID is compared with the signed one.
func CreatorKey(r *http.Request) (*identity.Public, error) {
	if len(r.Header.Values(hdrKey)) != 1 {
		return nil, errors.New("bad request headers")
	}
	return identity.Parse(r.Header.Get(hdrKey))
}

// IsHash reports whether s is a lower-case hex SHA-256.
func IsHash(s string) bool { return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == "" }

// ReadSigned parses the headers. It checks their form, not the signature.
func ReadSigned(r *http.Request, server string) (*Signed, error) {
	bad := errors.New("bad request headers")
	for _, h := range []string{hdrID, hdrTime, hdrNonce, hdrBody, hdrSig} {
		if len(r.Header.Values(h)) != 1 {
			return nil, bad
		}
	}
	if len(r.Header.Values(hdrOIDC)) > 1 || r.URL.RawQuery != "" || r.URL.ForceQuery {
		return nil, bad
	}
	s := &Signed{Server: server, Method: r.Method, Path: r.URL.EscapedPath(), ID: r.Header.Get(hdrID),
		Nonce: r.Header.Get(hdrNonce), Body: r.Header.Get(hdrBody), OIDC: r.Header.Get(hdrOIDC)}
	t, err := strconv.ParseInt(r.Header.Get(hdrTime), 10, 64)
	if err != nil || !IsHash(s.ID) || !IsHash(s.Body) || len(s.Nonce) != 32 || strings.Trim(s.Nonce, "0123456789abcdef") != "" {
		return nil, bad
	}
	s.Time = time.Unix(t, 0)
	sig, err := base64.RawURLEncoding.DecodeString(r.Header.Get(hdrSig))
	if err != nil || len(sig) <= ed25519.SignatureSize {
		return nil, bad
	}
	s.Sig = identity.Sig{Ed: sig[:ed25519.SignatureSize], PQ: sig[ed25519.SignatureSize:]}
	return s, nil
}

// Verify checks the signature.
func (s *Signed) Verify(p *identity.Public) error { return p.Verify(sigContext, s.message(), s.Sig) }
