package broker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
)

// Agent is the member's side. It runs for the length of one `onceenv run` and
// gives the child process placeholders, a local HTTPS proxy and, if a policy
// asks for it, a base URL. It never holds a real key: only requests that carry a
// placeholder go to the broker, and the key is added there.
type Agent struct {
	Me     *identity.Private
	TeamID string
	Broker team.Broker
	Peer   *identity.Public // the broker's identity, from the signed team file
	Keys   map[string]*team.Policy

	token   string // guards the local listeners against other users of this machine
	marks   map[string]string
	tls     *tls.Config
	toOwner *http.Transport
	direct  *http.Transport
	ca      *x509.Certificate
	caKey   *ecdsa.PrivateKey
	leafMu  sync.Mutex
	leaves  map[string]*tls.Certificate
	dir     string
	lns     []net.Listener
	srv     *http.Server
}

func randHex(n int) string { b := make([]byte, n); rand.Read(b); return hex.EncodeToString(b) }

// Start opens the local listeners and returns the environment for the child.
func (ag *Agent) Start(tmpRoot string) (env map[string]string, err error) {
	defer func() {
		if err != nil {
			ag.Stop()
		}
	}()
	ag.token, ag.marks, ag.leaves = randHex(24), map[string]string{}, map[string]*tls.Certificate{}
	if ag.tls, err = baseTLS(ag.Me.TLSKey()); err != nil {
		return nil, err
	}
	// The peer proves it holds the key named in the signed team file. That
	// replaces a certificate authority, so normal verification is off.
	ag.tls.InsecureSkipVerify = true
	ag.tls.VerifyConnection = func(cs tls.ConnectionState) error {
		if subtle.ConstantTimeCompare([]byte(peerKey(&cs)), ag.Peer.TLS) != 1 {
			return errors.New("the broker is not who the team file says it is")
		}
		return nil
	}
	ag.toOwner = &http.Transport{TLSClientConfig: ag.tls, ForceAttemptHTTP2: true, DisableCompression: true,
		DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext, IdleConnTimeout: time.Minute}
	ag.direct = &http.Transport{Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: true, DisableCompression: true}

	env = map[string]string{}
	web := false
	for k, p := range ag.Keys {
		ag.marks[k] = p.Placeholder + "onceenvUseOnly" + randHex(16)
		if p.Kind == "postgres" {
			ln, err := ag.listen()
			if err != nil {
				return nil, err
			}
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go ag.servePGLocal(c, k)
				}
			}()
			env[k] = fmt.Sprintf("postgres://onceenv:%s@%s/onceenv?sslmode=disable", ag.token, ln.Addr())
			continue
		}
		env[k], web = ag.marks[k], true
	}
	if !web {
		return env, nil
	}
	if ag.dir, err = os.MkdirTemp(tmpRoot, "run-"); err != nil {
		return nil, err
	}
	bundle, err := ag.makeCA()
	if err != nil {
		return nil, err
	}
	ln, err := ag.listen()
	if err != nil {
		return nil, err
	}
	ag.srv = &http.Server{Handler: http.HandlerFunc(ag.local), ReadHeaderTimeout: 30 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go ag.srv.Serve(ln)
	proxy := "http://onceenv:" + ag.token + "@" + ln.Addr().String()
	for _, n := range []string{"HTTPS_PROXY", "https_proxy"} {
		env[n] = proxy
	}
	env["NODE_USE_ENV_PROXY"] = "1"
	env["NODE_EXTRA_CA_CERTS"] = filepath.Join(ag.dir, "ca.pem") // added to Node's own list
	for _, n := range []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO"} {
		env[n] = bundle // these replace the list, so the file has the system roots too
	}
	for k, p := range ag.Keys {
		if p.BaseURLEnv != "" && p.Kind == "http" {
			env[p.BaseURLEnv] = "http://" + ln.Addr().String() + "/onceenv/" + ag.token + "/" + k + p.BasePath
		}
	}
	return env, nil
}

func (ag *Agent) listen() (net.Listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		ag.lns = append(ag.lns, ln)
	}
	return ln, err
}

// Stop closes everything and deletes the temporary CA.
func (ag *Agent) Stop() {
	for _, l := range ag.lns {
		l.Close()
	}
	if ag.srv != nil {
		ag.srv.Close()
	}
	if ag.dir != "" {
		os.RemoveAll(ag.dir)
	}
}

var systemBundles = []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem", "/etc/ssl/ca-bundle.pem"}

// makeCA creates a CA for this run. Its private key stays in memory.
func (ag *Agent) makeCA() (string, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	t := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "onceenv local CA (this run only)"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(7 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, MaxPathLenZero: true}
	der, err := x509.CreateCertificate(rand.Reader, t, t, k.Public(), k)
	if err != nil {
		return "", err
	}
	if ag.ca, err = x509.ParseCertificate(der); err != nil {
		return "", err
	}
	ag.caKey = k
	own := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(ag.dir, "ca.pem"), own, 0o600); err != nil {
		return "", err
	}
	var all []byte
	paths := systemBundles
	if p := os.Getenv("SSL_CERT_FILE"); p != "" {
		paths = append([]string{p}, paths...)
	}
	for _, p := range paths {
		if b, err := os.ReadFile(p); err == nil {
			all = append(b, '\n')
			break
		}
	}
	bundle := filepath.Join(ag.dir, "bundle.pem")
	return bundle, os.WriteFile(bundle, append(all, own...), 0o600)
}

func (ag *Agent) leaf(host string) (*tls.Certificate, error) {
	ag.leafMu.Lock()
	defer ag.leafMu.Unlock()
	if c := ag.leaves[host]; c != nil {
		return c, nil
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(7 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if ip := net.ParseIP(host); ip != nil {
		t.IPAddresses = []net.IP{ip}
	} else {
		t.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, t, ag.ca, k.Public(), ag.caKey)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	ag.leaves[host] = c
	return c, nil
}

func (ag *Agent) same(got string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(ag.token)) == 1
}

// local serves the proxy (CONNECT) and the base-URL gateway (/onceenv/...).
func (ag *Agent) local(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		// Path: /onceenv/<token>/<KEY>/rest
		parts := strings.SplitN(strings.TrimPrefix(r.URL.EscapedPath(), "/onceenv/"), "/", 3)
		if r.URL.IsAbs() || len(parts) != 3 || !ag.same(parts[0]) {
			http.Error(w, "onceenv: only HTTPS through CONNECT, or the base URL from the environment", http.StatusForbidden)
			return
		}
		p := ag.Keys[parts[1]]
		if p == nil || p.Kind != "http" {
			http.Error(w, "onceenv: unknown key", http.StatusNotFound)
			return
		}
		ag.forward(w, r, parts[1], p.Hosts[0], "/"+parts[2])
		return
	}
	user, pass, _ := parseProxyAuth(r.Header.Get("Proxy-Authorization"))
	if user != "onceenv" || !ag.same(pass) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="onceenv"`)
		http.Error(w, "onceenv: proxy login required", http.StatusProxyAuthRequired)
		return
	}
	brokered := false
	for _, p := range ag.Keys {
		brokered = brokered || (p.Kind == "http" && p.AllowsHost(r.Host, "443"))
	}
	c, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer c.Close()
	if !brokered {
		up, err := (&net.Dialer{Timeout: 15 * time.Second}).Dial("tcp", r.Host)
		if err != nil {
			io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		splice(c, rw, up, up)
		return
	}
	io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
	host, port, _ := net.SplitHostPort(r.Host)
	cert, err := ag.leaf(host)
	if err != nil {
		return
	}
	tc := tls.Server(&bufConn{c, rw.Reader}, &tls.Config{Certificates: []tls.Certificate{*cert}, NextProtos: []string{"http/1.1"}})
	target := host
	if port != "443" {
		target = r.Host
	}
	one := &oneListener{c: tc, done: make(chan struct{})}
	srv := &http.Server{ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 2 * time.Minute,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { ag.intercepted(w, r, target) }),
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateClosed || st == http.StateHijacked {
				one.close()
			}
		}}
	srv.Serve(one)
}

// intercepted sends a request to the broker if it carries a placeholder for this
// host, and straight to the real host if it does not.
func (ag *Agent) intercepted(w http.ResponseWriter, r *http.Request, target string) {
	for k, p := range ag.Keys {
		if p.Kind != "http" || !p.AllowsHost(target, "443") {
			continue
		}
		for _, vs := range r.Header {
			for _, v := range vs {
				if strings.Contains(v, ag.marks[k]) || basicContains(v, ag.marks[k]) {
					ag.forward(w, r, k, target, r.URL.EscapedPath())
					return
				}
			}
		}
	}
	out := r.Clone(r.Context())
	out.URL.Scheme, out.URL.Host, out.RequestURI = "https", target, ""
	relay(w, out, ag.direct)
}

func basicContains(v, mark string) bool {
	_, rest, ok := strings.Cut(v, "Basic ")
	b, err := base64.StdEncoding.DecodeString(rest)
	return ok && err == nil && bytes.Contains(b, []byte(mark))
}

func (ag *Agent) forward(w http.ResponseWriter, r *http.Request, key, host, escaped string) {
	p, err := url.PathUnescape(escaped)
	if err != nil {
		http.Error(w, "onceenv: bad path", http.StatusBadRequest)
		return
	}
	out := r.Clone(r.Context())
	out.URL = &url.URL{Scheme: "https", Host: ag.Broker.Addr, Path: p, RawPath: escaped, RawQuery: r.URL.RawQuery}
	out.Host, out.RequestURI = "", ""
	for h, vs := range out.Header { // the placeholder is useless there, so do not send it
		for _, v := range vs {
			if strings.Contains(v, ag.marks[key]) || basicContains(v, ag.marks[key]) {
				delete(out.Header, h)
			}
		}
	}
	out.Header.Set(hdrTeam, ag.TeamID)
	out.Header.Set(hdrKey, key)
	out.Header.Set(hdrHost, host)
	relay(w, out, ag.toOwner)
}

func relay(w http.ResponseWriter, out *http.Request, t *http.Transport) {
	for _, h := range []string{"Connection", "Proxy-Connection", "Proxy-Authorization", "Keep-Alive", "Te", "Transfer-Encoding", "Upgrade"} {
		out.Header.Del(h)
	}
	resp, err := t.RoundTrip(out)
	if err != nil {
		msg := "onceenv: cannot reach " + out.URL.Host
		if out.Header.Get(hdrKey) != "" {
			msg = "onceenv: cannot use the broker at " + out.URL.Host + ". It may be offline, or you may not be a member any more"
		}
		http.Error(w, msg, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		w.Header()[k] = vs
	}
	w.Header().Del("Connection")
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(&countWriter{w: w, f: http.NewResponseController(w)}, resp.Body); err != nil {
		panic(http.ErrAbortHandler)
	}
}

func parseProxyAuth(v string) (user, pass string, ok bool) {
	b64, found := strings.CutPrefix(v, "Basic ")
	b, err := base64.StdEncoding.DecodeString(b64)
	if !found || err != nil {
		return "", "", false
	}
	return strings.Cut(string(b), ":")
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// oneListener lets http.Server serve a single existing connection.
type oneListener struct {
	c    net.Conn
	once sync.Once
	mu   sync.Mutex
	done chan struct{}
}

func (l *oneListener) close() { l.once.Do(func() { close(l.done) }) }

func (l *oneListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	c := l.c
	l.c = nil
	l.mu.Unlock()
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}
func (l *oneListener) Close() error   { return nil }
func (l *oneListener) Addr() net.Addr { return &net.TCPAddr{} }

// Ping checks that the broker answers and is the expected one.
func (ag *Agent) Ping(ctx context.Context) error {
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: ag.tls}
	c, err := d.DialContext(ctx, "tcp", ag.Broker.Addr)
	if err != nil {
		return err
	}
	return c.Close()
}
