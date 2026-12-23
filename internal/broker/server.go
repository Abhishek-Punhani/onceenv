// Package broker lets a teammate use a key without receiving it. The server runs
// on a machine that already holds the key (the owner's, or a gateway). It
// authenticates the member with mutual TLS, applies the signed policy, adds the
// credential, sends the request to the provider, and removes the key from the
// response if the provider echoes it.
package broker

import (
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/netguard"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
)

const (
	hdrTeam = "Onceenv-Team"
	hdrKey  = "Onceenv-Key"
	hdrHost = "Onceenv-Host"
	// hdrDenied marks a refusal by the broker, so it is not mistaken for the provider's.
	hdrDenied = "Onceenv-Denied"

	protoPG  = "onceenv-pg/1"
	maxBody  = 32 << 20
	recheck  = 2 * time.Second
	maxConns = 32 // concurrent requests per member
)

// Source gives the server the current verified team. It is called on every
// request, so a removal takes effect on the next one.
type Source func() (*team.Team, error)

// Server is the owner's side.
type Server struct {
	Me     *identity.Private
	Source Source
	Audit  *Audit
	// UpstreamTLS overrides the roots used to verify providers. Tests only.
	UpstreamTLS *tls.Config

	mu     sync.Mutex
	hits   map[string][]time.Time
	active map[string]int
	trans  map[bool]*http.Transport
	scrubs map[string]*scrubber
}

// scrubberFor caches by the values themselves; building one takes a few milliseconds.
func (s *Server) scrubberFor(secret string, derived []string) *scrubber {
	k := secret + "\x00" + strings.Join(derived, "\x00")
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.scrubs[k]; c != nil {
		return c
	}
	if s.scrubs == nil || len(s.scrubs) > 100 {
		s.scrubs = map[string]*scrubber{}
	}
	s.scrubs[k] = newScrubber(append(derived, secret)...)
	return s.scrubs[k]
}

// selfCert wraps an Ed25519 key in a certificate. Peers compare the key itself
// with the signed team file, so nothing else in the certificate matters.
func selfCert(k ed25519.PrivateKey) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return tls.Certificate{}, err
	}
	t := &x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, t, t, k.Public(), k)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, err
}

func peerKey(cs *tls.ConnectionState) string {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return ""
	}
	k, _ := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	return string(k)
}

func findPeer(t *team.Team, key string) (string, *team.Member) {
	for id, m := range t.State.Members {
		if key != "" && string(m.Public.TLS) == key {
			return id, m
		}
	}
	return "", nil
}

func baseTLS(k ed25519.PrivateKey) (*tls.Config, error) {
	c, err := selfCert(k)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{c},
		MinVersion:   tls.VersionTLS13,
		// Hybrid only: a recording of this connection stays safe unless both
		// X25519 and ML-KEM-768 are broken.
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		SessionTicketsDisabled: true,
	}, nil
}

// Serve accepts connections until ctx ends.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	cfg, err := baseTLS(s.Me.TLSKey())
	if err != nil {
		return err
	}
	cfg.ClientAuth = tls.RequireAnyClientCert // the check is VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		t, err := s.Source()
		if err != nil {
			return err
		}
		if _, m := findPeer(t, peerKey(&cs)); m == nil {
			return errors.New("not a member")
		}
		return nil
	}
	cfg.NextProtos = []string{"h2", "http/1.1", protoPG}
	srv := &http.Server{
		Handler:           http.HandlerFunc(s.handle),
		TLSConfig:         cfg,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(io.Discard, "", 0), // it would log remote input
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){
			protoPG: func(_ *http.Server, c *tls.Conn, _ http.Handler) { s.servePG(ctx, c) },
		},
	}
	// Setting TLSNextProto turns off automatic HTTP/2, which must be asked for.
	srv.Protocols = new(http.Protocols)
	srv.Protocols.SetHTTP1(true)
	srv.Protocols.SetHTTP2(true)
	stop := context.AfterFunc(ctx, func() { srv.Close() })
	defer stop()
	err = srv.ServeTLS(ln, "", "")
	if ctx.Err() != nil {
		return nil
	}
	return err
}

type denial struct {
	code int
	msg  string
}

func (d *denial) Error() string { return d.msg }

func deny(code int, format string, a ...any) error { return &denial{code, fmt.Sprintf(format, a...)} }

// request is what a member asks for.
type request struct{ team, key, host, method, path string }

type allowed struct {
	t      *team.Team
	id     string
	member *team.Member
	policy *team.Policy
	secret string
	rpm    int
}

// authorize applies the signed state. It does not count against the rate limit.
func (s *Server) authorize(peer string, q request, kind string) (*allowed, error) {
	t, err := s.Source()
	if err != nil {
		return nil, deny(503, "the broker cannot verify its team file")
	}
	if q.team != t.ID() {
		return nil, deny(404, "this broker does not serve that team")
	}
	id, m := findPeer(t, peer)
	if m == nil {
		return nil, deny(403, "you are not a member of this team")
	}
	a := &allowed{t: t, id: id, member: m, policy: t.State.Policies[q.key]}
	grants := t.State.UseGrants(id, q.key)
	// The same answer whether or not the key exists.
	if t.State.Secrets[q.key] == nil || len(grants) == 0 {
		return a, deny(403, "you have no access to %s", q.key)
	}
	if a.policy == nil || a.policy.Kind != kind {
		return a, deny(403, "%s has no %s broker policy", q.key, kind)
	}
	expired, matched := false, false
	for _, g := range grants {
		if g.Expires != nil && !time.Now().Before(*g.Expires) {
			expired = true
			continue
		}
		if kind == "http" && !team.AllowRequest(g.Methods, g.Paths, q.method, q.path) {
			continue
		}
		if !matched || g.RPM == 0 || (a.rpm != 0 && g.RPM > a.rpm) {
			a.rpm = g.RPM
		}
		matched = true
	}
	if !matched {
		if expired {
			return a, deny(403, "your access to %s has expired", q.key)
		}
		return a, deny(403, "your access to %s does not include %s %s", q.key, q.method, q.path)
	}
	if kind == "http" {
		if !a.policy.AllowsHost(q.host, "443") {
			return a, deny(403, "%s may not be sent to %s", q.key, q.host)
		}
		if err := team.SafePath(q.path); err != nil {
			return a, deny(400, "%v", err)
		}
		if !team.AllowRequest(a.policy.Methods, a.policy.Paths, q.method, q.path) {
			return a, deny(403, "the policy for %s does not include %s %s", q.key, q.method, q.path)
		}
	}
	v, err := t.Read(s.Me, q.key)
	if err != nil {
		return a, deny(503, "this broker cannot read %s", q.key)
	}
	if len(v) < minSecret {
		return a, deny(403, "%s is shorter than %d characters, too short to protect in responses", q.key, minSecret)
	}
	a.secret = v
	return a, nil
}

func (s *Server) admit(a *allowed, key string) (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hits == nil {
		s.hits, s.active = map[string][]time.Time{}, map[string]int{}
	}
	if s.active[a.id] >= maxConns {
		return nil, deny(429, "too many requests at once")
	}
	if a.rpm > 0 {
		k, cut := a.id+"\x00"+key, time.Now().Add(-time.Minute)
		h := s.hits[k]
		for len(h) > 0 && h[0].Before(cut) {
			h = h[1:]
		}
		if len(h) >= a.rpm {
			s.hits[k] = h
			return nil, deny(429, "rate limit reached: %d requests a minute", a.rpm)
		}
		s.hits[k] = append(h, time.Now())
	}
	s.active[a.id]++
	return func() { s.mu.Lock(); s.active[a.id]--; s.mu.Unlock() }, nil
}

// watch cancels the returned context when the member loses access, so a long
// stream or database session ends soon after a removal or expiry.
func (s *Server) watch(ctx context.Context, peer string, q request, kind string) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		tick := time.NewTicker(recheck)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if _, err := s.authorize(peer, q, kind); err != nil {
					cancel()
					return
				}
			}
		}
	}()
	return ctx, cancel
}

func (s *Server) transport(private bool) *http.Transport {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.trans == nil {
		s.trans = map[bool]*http.Transport{}
	}
	if s.trans[private] == nil {
		s.trans[private] = &http.Transport{
			Proxy:                 nil, // a proxy from the environment would see the credential's destination
			DialContext:           netguard.Dial(private),
			TLSClientConfig:       s.UpstreamTLS.Clone(),
			ForceAttemptHTTP2:     true,
			DisableCompression:    true, // compressed bytes cannot be scrubbed
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 10 * time.Minute, // slow model responses
			IdleConnTimeout:       time.Minute,
		}
	}
	return s.trans[private]
}

// Request headers that never reach the provider. Range could fetch an echoed key
// a few bytes at a time; the method overrides would get past the method rules;
// forwarding headers could change where the provider thinks the call came from.
var dropRequest = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade", "Range", "If-Range", "Accept-Encoding", "Expect",
	"X-Http-Method", "X-Http-Method-Override", "X-Method-Override", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host",
	"X-Forwarded-Proto", "X-Real-Ip", "X-Original-Url", "X-Rewrite-Url", "Cookie", hdrTeam, hdrKey, hdrHost}

// Set-Cookie would hand over a session that works without the key.
var dropResponse = []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	"Set-Cookie", "Content-Length", "Content-Encoding", "Alt-Svc", hdrDenied}

var basicForm = regexp.MustCompile(`\{basic:([^{}:]*)\}`)

// format builds the header value. derived is what to scrub besides the secret.
func format(f, secret string) (value string, derived []string) {
	if m := basicForm.FindStringSubmatch(f); m != nil {
		b := base64.StdEncoding.EncodeToString([]byte(m[1] + ":" + secret))
		return strings.Replace(f, m[0], b, 1), []string{b}
	}
	return strings.Replace(f, "{}", secret, 1), nil
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	q := request{team: r.Header.Get(hdrTeam), key: r.Header.Get(hdrKey), host: strings.ToLower(r.Header.Get(hdrHost)),
		method: r.Method, path: r.URL.EscapedPath()}
	ev := Event{Key: q.key, Method: q.method, Host: q.host, Path: q.path}
	peer := peerKey(r.TLS)
	refuse := func(err error) {
		var d *denial
		if !errors.As(err, &d) {
			d = &denial{502, err.Error()}
		}
		ev.Denied = d.msg
		s.Audit.add(ev)
		w.Header().Set(hdrDenied, "1")
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "onceenv broker: "+d.msg, d.code)
	}
	a, err := s.authorize(peer, q, "http")
	if a != nil {
		ev.Project, ev.Member, ev.MemberID = a.t.State.Project, a.member.Public.Name, a.id
	}
	if err != nil {
		refuse(err)
		return
	}
	if r.Method == http.MethodConnect || r.Method == http.MethodTrace || r.Header.Get("Upgrade") != "" {
		refuse(deny(405, "CONNECT, TRACE and protocol upgrades are not supported"))
		return
	}
	done, err := s.admit(a, q.key)
	if err != nil {
		refuse(err)
		return
	}
	defer done()
	ctx, cancel := s.watch(r.Context(), peer, q, "http")
	defer cancel()

	value, derived := format(a.policy.Format, a.secret)
	scrub := s.scrubberFor(a.secret, derived)

	up := (&http.Request{Method: r.Method, ProtoMajor: 1, ProtoMinor: 1, Header: r.Header.Clone(), ContentLength: r.ContentLength,
		URL: &url.URL{Scheme: "https", Host: q.host, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}, Host: q.host}).WithContext(ctx)
	if r.ContentLength != 0 {
		up.Body = http.MaxBytesReader(w, r.Body, maxBody)
	}
	// Drop what Connection names before adding the credential, so a request
	// cannot ask for the credential to be stripped or doubled.
	for _, v := range r.Header.Values("Connection") {
		for _, n := range strings.Split(v, ",") {
			up.Header.Del(strings.TrimSpace(n))
		}
	}
	for _, h := range dropRequest {
		up.Header.Del(h)
	}
	up.Header.Set("Accept-Encoding", "identity")
	if _, ok := up.Header["User-Agent"]; !ok {
		up.Header.Set("User-Agent", "onceenv-broker")
	}
	up.Header.Del("Authorization") // whatever scheme the policy uses, never pass on another login
	up.Header.Set(a.policy.Header, value)

	// RoundTrip never follows redirects. The client gets the Location, and a new
	// request to it is checked like any other.
	resp, err := s.transport(a.policy.AllowPrivate).RoundTrip(up)
	if err != nil {
		msg := "the provider did not answer"
		if strings.Contains(err.Error(), "refusing to connect") {
			msg = "the provider's address is not public, and the policy does not allow private addresses"
		}
		refuse(deny(502, "%s", msg)) // the raw error could quote the request
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusSwitchingProtocols || resp.StatusCode == http.StatusPartialContent {
		refuse(deny(502, "the provider sent a response type that cannot be checked"))
		return
	}
	body := io.Reader(resp.Body)
	switch enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))); enc {
	case "", "identity":
	case "gzip": // some servers ignore Accept-Encoding
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			refuse(deny(502, "the provider sent a damaged response"))
			return
		}
		body = gz
	default:
		refuse(deny(502, "the provider sent an encoding that cannot be checked"))
		return
	}
	h := w.Header()
	for k, vs := range resp.Header {
		k2, n := scrub.text(k)
		ev.Redacted += n
		if n > 0 {
			continue // a header name with a key in it is not useful either
		}
		for _, v := range vs {
			v, n := scrub.text(v)
			ev.Redacted += n
			h.Add(k2, v)
		}
	}
	for _, n := range dropResponse {
		h.Del(n)
	}
	w.WriteHeader(resp.StatusCode)
	cw := &countWriter{w: w, f: http.NewResponseController(w)}
	sw := scrub.writer(cw)
	_, cerr := io.Copy(onlyWriter{sw}, body)
	if cerr == nil {
		cerr = sw.Close()
	}
	ev.Status, ev.Bytes = resp.StatusCode, cw.n
	ev.Redacted += sw.hits
	if ctx.Err() != nil && r.Context().Err() == nil {
		ev.Denied = "cut off: access ended during the response"
	}
	ev.Path, _ = scrub.text(ev.Path)
	s.Audit.add(ev)
	if cerr != nil {
		panic(http.ErrAbortHandler) // tell the client the body is incomplete
	}
}

type onlyWriter struct{ io.Writer }

type countWriter struct {
	w io.Writer
	f *http.ResponseController
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	if err == nil {
		c.f.Flush() // keep server-sent events moving
	}
	return n, err
}

// SplitAddr validates a host:port the broker is reachable at.
func SplitAddr(a string) error {
	h, p, err := net.SplitHostPort(a)
	if err != nil || h == "" {
		return errors.New("the broker address must look like host:port")
	}
	if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
		return errors.New("bad port in the broker address")
	}
	return nil
}
