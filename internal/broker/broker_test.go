package broker

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/netguard"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
	"github.com/jackc/pgx/v5/pgconn"
)

const realKey = "sk_live_51Hq/REAL+KEY_abcdefXYZ0987"

type rig struct {
	t               *testing.T
	owner, sam      *identity.Private
	samPub          *identity.Public
	mu              sync.Mutex
	team            *team.Team
	addr            string
	up              *httptest.Server
	upHost          string
	log             *safeBuf
	lastUp          atomic.Pointer[http.Request]
	upstreamHits    atomic.Int64
	policy          *team.Policy
	brokerPublicKey *identity.Public
}

type safeBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *safeBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func person(t *testing.T, name string) (*identity.Private, *identity.Public) {
	t.Helper()
	p, err := identity.Generate(name)
	ok(t, err)
	pub, err := p.Public()
	ok(t, err)
	return p, pub
}

func newRig(t *testing.T, g team.Grant) *rig {
	r := &rig{t: t, log: &safeBuf{}}
	r.owner, r.brokerPublicKey = person(t, "Owner")
	r.sam, r.samPub = person(t, "Sam")
	r.up = httptest.NewTLSServer(http.HandlerFunc(r.upstream))
	t.Cleanup(r.up.Close)
	r.upHost = strings.TrimPrefix(r.up.URL, "https://")
	var err error
	r.team, err = team.Create("shop", r.owner)
	ok(t, err)
	r.policy = &team.Policy{Kind: "http", Hosts: []string{r.upHost}, Header: "Authorization", Format: "Bearer {}", AllowPrivate: true,
		Placeholder: "sk_test_", BaseURLEnv: "STRIPE_BASE", BasePath: "/v1"}
	ok(t, r.team.Put(r.owner, "STRIPE", realKey, false))
	ok(t, r.team.Put(r.owner, "OTHER", "other-secret-value-123", false))
	ok(t, r.team.SetPolicy(r.owner, "STRIPE", r.policy))
	g.Role = team.RoleUse
	if g.Keys == nil {
		g.Keys = []string{"STRIPE"}
	}
	r.grant(g)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	ok(t, err)
	r.addr = ln.Addr().String()
	ok(t, r.team.SetBroker(r.owner, r.addr, r.brokerPublicKey.ID()))
	s := &Server{Me: r.owner, Source: r.source, Audit: NewAudit(r.log), UpstreamTLS: r.up.Client().Transport.(*http.Transport).TLSClientConfig}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go s.Serve(ctx, ln)
	return r
}

func (r *rig) source() (*team.Team, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return team.Load(r.team.Bytes())
}

func (r *rig) grant(gs ...team.Grant) {
	r.t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err := r.team.SetMember(r.owner, r.samPub, gs)
	ok(r.t, err)
}

// upstream is a provider that echoes the credential in every way we could think of.
func (r *rig) upstream(w http.ResponseWriter, q *http.Request) {
	r.upstreamHits.Add(1)
	r.lastUp.Store(q)
	auth := q.Header.Get("Authorization")
	key := strings.TrimPrefix(auth, "Bearer ")
	switch q.URL.Path {
	case "/v1/ok":
		b, _ := io.ReadAll(q.Body)
		fmt.Fprintf(w, "fine %s %s", q.Method, b)
	case "/v1/echo":
		w.Header().Set("X-Echo", auth)
		w.Header().Set("Set-Cookie", "session=works-without-the-key")
		w.Header().Set("Www-Authenticate", `Bearer error="`+key+`"`)
		q.Header.Write(w)
		fmt.Fprintf(w, "\nurl=%s\npath=%s\nhex=%s\nHEX=%s\njson=%q\n", url.QueryEscape(key), url.PathEscape(key), hex.EncodeToString([]byte(key)),
			strings.ToUpper(hex.EncodeToString([]byte(key))), key)
		fmt.Fprintf(w, "slashed=%s\nupper=%s\npart=%s\n", strings.ReplaceAll(key, "/", `\/`), strings.ToUpper(key), key[5:25])
		for _, pre := range []string{"", "a", "ab", "user:"} {
			fmt.Fprintf(w, "b64=%s\n", base64.StdEncoding.EncodeToString([]byte(pre+key+"tail")))
		}
	case "/v1/drip": // one byte per packet
		for i := range len(auth) {
			io.WriteString(w, auth[i:i+1])
			w.(http.Flusher).Flush()
		}
	case "/v1/gzip":
		w.Header().Set("Content-Encoding", "gzip")
		g := gzip.NewWriter(w)
		io.WriteString(g, "zipped "+auth)
		g.Close()
	case "/v1/br":
		w.Header().Set("Content-Encoding", "br")
		io.WriteString(w, auth)
	case "/v1/partial":
		w.Header().Set("Content-Range", "bytes 0-4/99")
		w.WriteHeader(206)
		io.WriteString(w, key[:5])
	case "/v1/range":
		fmt.Fprintf(w, "range=%q", q.Header.Get("Range")+q.Header.Get("If-Range"))
	case "/v1/redirect":
		w.Header().Set("Location", "https://evil.test/steal?k="+url.QueryEscape(key))
		w.WriteHeader(302)
	case "/v1/trailer":
		w.Header().Set("Trailer", "X-Late")
		io.WriteString(w, "body")
		w.Header().Set("X-Late", key)
	case "/v1/stream":
		for i := 0; ; i++ {
			if _, err := fmt.Fprintf(w, "data: %d\n\n", i); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-q.Context().Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	default:
		w.WriteHeader(404)
	}
}

// raw is a modified client: it holds Sam's real identity and talks to the broker
// directly, so it can send anything.
func (r *rig) raw(who *identity.Private, method, path string, hdr map[string]string) (int, string, http.Header) {
	r.t.Helper()
	cfg, err := baseTLS(who.TLSKey())
	ok(r.t, err)
	cfg.InsecureSkipVerify = true
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, DisableCompression: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 10 * time.Second}
	defer c.CloseIdleConnections()
	q, err := http.NewRequest(method, "https://"+r.addr+path, nil)
	ok(r.t, err)
	q.Header.Set(hdrTeam, r.team.ID())
	q.Header.Set(hdrKey, "STRIPE")
	q.Header.Set(hdrHost, r.upHost)
	for k, v := range hdr {
		q.Header.Set(k, v)
	}
	resp, err := c.Do(q)
	if err != nil {
		return 0, err.Error(), nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

// noKey fails if any run of 12 characters of the key shows, in any encoding.
func noKey(t *testing.T, what, s string) {
	t.Helper()
	if _, n := newScrubber(realKey).text(s); n > 0 || strings.Contains(s, "REAL+KEY") {
		t.Errorf("%s contains the key: %q", what, s)
	}
}

func TestUseOnlyNeverSeesTheKey(t *testing.T) {
	r := newRig(t, team.Grant{})
	code, body, _ := r.raw(r.sam, "GET", "/v1/ok", nil)
	if code != 200 || body != "fine GET " {
		t.Fatalf("%d %q", code, body)
	}
	if got := r.lastUp.Load().Header.Get("Authorization"); got != "Bearer "+realKey {
		t.Fatalf("the provider got %q", got)
	}
	for _, p := range []string{"echo", "drip", "gzip", "br", "partial", "redirect", "trailer"} {
		code, body, h := r.raw(r.sam, "GET", "/v1/"+p, nil)
		var hs strings.Builder
		h.Write(&hs)
		noKey(t, p+" body", body)
		noKey(t, p+" headers", hs.String())
		if h.Get("Set-Cookie") != "" {
			t.Errorf("%s: passed on a session cookie", p)
		}
		if (p == "br" || p == "partial") && code != 502 {
			t.Errorf("%s: status %d, want a refusal", p, code)
		}
		if p == "redirect" && code != 302 {
			t.Errorf("redirect was followed: %d", code)
		}
		if p == "gzip" && !strings.Contains(body, "zipped") {
			t.Errorf("gzip body lost: %q", body)
		}
	}
	noKey(t, "audit log", r.log.String())
	noKey(t, "team file", string(r.team.Bytes()))
	if !strings.Contains(r.log.String(), `"redacted":`) {
		t.Error("echo was not logged")
	}
	if _, body, _ := r.raw(r.sam, "GET", "/v1/range", map[string]string{"Range": "bytes=0-4", "If-Range": "x"}); body != `range=""` {
		t.Errorf("Range reached the provider: %s", body)
	}
}

func TestRefusals(t *testing.T) {
	r := newRig(t, team.Grant{Methods: []string{"GET", "POST"}, Paths: []string{"/v1/**"}})
	stranger, _ := person(t, "Stranger")
	// A live host with a certificate the broker trusts. If the host rule were
	// missing, the key would arrive here.
	var stolen atomic.Int64
	evil := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { stolen.Add(1) }))
	defer evil.Close()
	evilHost := strings.TrimPrefix(evil.URL, "https://")
	hits := r.upstreamHits.Load()
	for _, c := range []struct {
		name   string
		who    *identity.Private
		method string
		path   string
		hdr    map[string]string
	}{
		{"stranger", stranger, "GET", "/v1/ok", nil},
		{"other host", r.sam, "GET", "/v1/ok", map[string]string{hdrHost: evilHost}},
		{"unresolvable host", r.sam, "GET", "/v1/ok", map[string]string{hdrHost: "evil.test"}},
		{"host with userinfo", r.sam, "GET", "/v1/ok", map[string]string{hdrHost: r.upHost + "@evil.test"}},
		{"host with another port", r.sam, "GET", "/v1/ok", map[string]string{hdrHost: "127.0.0.1:1"}},
		{"metadata host", r.sam, "GET", "/v1/ok", map[string]string{hdrHost: "169.254.169.254"}},
		{"key without a grant", r.sam, "GET", "/v1/ok", map[string]string{hdrKey: "OTHER"}},
		{"unknown key", r.sam, "GET", "/v1/ok", map[string]string{hdrKey: "NOPE"}},
		{"other team", r.sam, "GET", "/v1/ok", map[string]string{hdrTeam: "x"}},
		{"method", r.sam, "DELETE", "/v1/ok", nil},
		{"trace", r.sam, "TRACE", "/v1/ok", nil},
		{"path", r.sam, "GET", "/admin", nil},
		{"dot segments", r.sam, "GET", "/v1/%2e%2e/admin", nil},
		{"encoded slash", r.sam, "GET", "/v1/x%2f..%2fadmin", nil},
	} {
		code, body, _ := r.raw(c.who, c.method, c.path, c.hdr)
		if code == 200 {
			t.Errorf("%s: allowed", c.name)
		}
		noKey(t, c.name, body)
	}
	if stolen.Load() != 0 {
		t.Error("the key went to a host the policy does not name")
	}
	if r.upstreamHits.Load() != hits {
		t.Error("a refused request reached the provider")
	}
	// Tricks inside an allowed request.
	r.raw(r.sam, "GET", "/v1/ok", map[string]string{"X-HTTP-Method-Override": "DELETE", "Authorization": "Bearer mine", "Cookie": "a=b", "X-Forwarded-Host": "evil.test"})
	got := r.lastUp.Load()
	if len(got.Header.Values("Authorization")) != 1 || got.Header.Get("Authorization") != "Bearer "+realKey ||
		got.Header.Get("X-Http-Method-Override")+got.Header.Get("Cookie")+got.Header.Get("X-Forwarded-Host")+got.Header.Get(hdrKey) != "" {
		t.Errorf("request headers got through: %v", got.Header)
	}
}

func TestExpiryAndRate(t *testing.T) {
	past, soon := time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	r := newRig(t, team.Grant{Expires: &past})
	if code, body, _ := r.raw(r.sam, "GET", "/v1/ok", nil); code != 403 || !strings.Contains(body, "expired") {
		t.Errorf("%d %s", code, body)
	}
	r.grant(team.Grant{Role: team.RoleUse, Keys: []string{"STRIPE"}, Expires: &soon, RPM: 3})
	codes := ""
	for range 5 {
		code, _, _ := r.raw(r.sam, "GET", "/v1/ok", nil)
		codes += fmt.Sprint(code, " ")
	}
	if codes != "200 200 200 429 429 " {
		t.Error(codes)
	}
}

func TestRevocationCutsStreams(t *testing.T) {
	r := newRig(t, team.Grant{})
	done := make(chan string, 1)
	go func() { _, b, _ := r.raw(r.sam, "GET", "/v1/stream", nil); done <- b }()
	time.Sleep(400 * time.Millisecond)
	r.mu.Lock()
	_, err := r.team.RemoveMember(r.owner, r.samPub.ID())
	r.mu.Unlock()
	ok(t, err)
	select {
	case b := <-done:
		if !strings.Contains(b, "data: 0") {
			t.Errorf("no data before the removal: %q", b)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("the stream outlived the removal")
	}
	if code, _, _ := r.raw(r.sam, "GET", "/v1/ok", nil); code == 200 {
		t.Error("a removed member got through")
	}
}

func (r *rig) agent(t *testing.T) (*Agent, map[string]string) {
	ag := &Agent{Me: r.sam, TeamID: r.team.ID(), Broker: team.Broker{Addr: r.addr}, Peer: r.brokerPublicKey, Keys: map[string]*team.Policy{"STRIPE": r.policy}}
	env, err := ag.Start(t.TempDir())
	ok(t, err)
	t.Cleanup(ag.Stop)
	return ag, env
}

// This is what the teammate's app sees: ordinary HTTPS through the environment's proxy.
func TestAgentEndToEnd(t *testing.T) {
	r := newRig(t, team.Grant{})
	ag, env := r.agent(t)
	for k, v := range env {
		noKey(t, k, v)
	}
	if !strings.HasPrefix(env["STRIPE"], "sk_test_") {
		t.Error("the placeholder has the wrong prefix")
	}
	pem, err := os.ReadFile(env["SSL_CERT_FILE"])
	ok(t, err)
	noKey(t, "CA bundle", string(pem))
	pool := ag.pool(pem)
	pu, _ := url.Parse(env["HTTPS_PROXY"])
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: pool}}, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	do := func(url, auth, body string) (int, string) {
		q, _ := http.NewRequest("POST", url, strings.NewReader(body))
		if auth != "" {
			q.Header.Set("Authorization", auth)
		}
		resp, err := c.Do(q)
		ok(t, err)
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, b := do(r.up.URL+"/v1/ok", "Bearer "+env["STRIPE"], "hello"); code != 200 || b != "fine POST hello" {
		t.Fatalf("%d %q", code, b)
	}
	if r.lastUp.Load().Header.Get("Authorization") != "Bearer "+realKey {
		t.Error("the key was not added")
	}
	_, b := do(r.up.URL+"/v1/echo", "Bearer "+env["STRIPE"], "")
	noKey(t, "echo through the agent", b)

	// The base URL route, for SDKs that ignore proxy variables.
	resp, err := http.Get(env["STRIPE_BASE"] + "/ok")
	ok(t, err)
	if resp.Body.Close(); resp.StatusCode != 200 {
		t.Errorf("base URL: %d", resp.StatusCode)
	}
	// Other local users do not know the token.
	bad := strings.Replace(env["STRIPE_BASE"], ag.token, strings.Repeat("0", len(ag.token)), 1)
	resp, err = http.Get(bad + "/ok")
	ok(t, err)
	if resp.Body.Close(); resp.StatusCode != 403 {
		t.Errorf("wrong token: %d", resp.StatusCode)
	}
	pu.User = nil
	c.CloseIdleConnections()
	if _, err := c.Get(r.up.URL + "/v1/ok"); err == nil || !strings.Contains(err.Error(), "Proxy Authentication Required") {
		t.Errorf("proxy without a password: %v", err)
	}
	ag.Stop()
	if _, err := os.Stat(env["SSL_CERT_FILE"]); err == nil {
		t.Error("the temporary CA is still on disk")
	}
}

func TestImpostorBroker(t *testing.T) {
	r := newRig(t, team.Grant{})
	_, other := person(t, "Impostor")
	ag, _ := r.agent(t)
	ag.Peer = other // the team file names a different key than the one that answers
	if err := ag.Ping(context.Background()); err == nil {
		t.Error("accepted a broker with the wrong key")
	}
	ag.Peer = r.brokerPublicKey
	ok(t, ag.Ping(context.Background()))
}

func TestHybridHandshakeOnly(t *testing.T) {
	r := newRig(t, team.Grant{})
	cfg, _ := baseTLS(r.sam.TLSKey())
	cfg.InsecureSkipVerify = true
	c, err := tls.Dial("tcp", r.addr, cfg)
	ok(t, err)
	if id := c.ConnectionState().CurveID; id != tls.X25519MLKEM768 {
		t.Errorf("key exchange is %v", id)
	}
	c.Close()
	cfg.CurvePreferences = []tls.CurveID{tls.X25519}
	if c, err := tls.Dial("tcp", r.addr, cfg); err == nil {
		c.Close()
		t.Error("accepted a classical key exchange")
	}
}

func TestGuard(t *testing.T) {
	for _, a := range []string{"127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.1", "100.64.0.1", "169.254.169.254", "0.0.0.0", "::1", "fe80::1", "fd00::1",
		"::ffff:127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::7f00:1", "2002:7f00:1::", "224.0.0.1", "255.255.255.255"} {
		if netguard.CheckAddr(netip.MustParseAddr(a), false) == nil {
			t.Errorf("%s allowed", a)
		}
	}
	for _, a := range []string{"169.254.169.254", "::ffff:169.254.169.254", "fd00:ec2::254", "100.100.100.200", "fe80::1"} {
		if netguard.CheckAddr(netip.MustParseAddr(a), true) == nil {
			t.Errorf("metadata address %s allowed with allow_private", a)
		}
	}
	for _, a := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		ok(t, netguard.CheckAddr(netip.MustParseAddr(a), false))
	}
	// A public name that resolves to loopback, as in DNS rebinding.
	if _, err := netguard.Dial(false)(context.Background(), "tcp", "localhost:80"); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Errorf("localhost: %v", err)
	}
}

func TestScrubber(t *testing.T) {
	s := newScrubber(realKey)
	for _, plain := range []string{"", "nothing here", "sk_live_ is only a prefix", strings.Repeat("x", 5000), "data: 1\n\n"} {
		if got, n := s.text(plain); got != plain || n != 0 {
			t.Errorf("changed %q to %q", plain, got)
		}
	}
	// Every way to split the value over two writes.
	msg := "before " + realKey + " after"
	for i := range msg {
		var b strings.Builder
		w := s.writer(&b)
		io.WriteString(w, msg[:i])
		io.WriteString(w, msg[i:])
		w.Close()
		if b.String() != "before "+Redacted+" after" {
			t.Errorf("split at %d: %q", i, b.String())
		}
	}
	// Text that cannot be the start of the key goes out at once.
	var b strings.Builder
	w := s.writer(&b)
	io.WriteString(w, "data: tick\n\n")
	if b.String() != "data: tick\n\n" {
		t.Errorf("an event was held back: %q", b.String())
	}
	// Known limit, written down in THREAT_MODEL.md: a transform we do not know.
	rev := []byte(realKey)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	if _, n := s.text(string(rev)); n != 0 {
		t.Error("reversed text is now caught: update THREAT_MODEL.md")
	}
}

func FuzzScrubber(f *testing.F) {
	f.Add("abc", "def", 3)
	s := newScrubber(realKey)
	f.Fuzz(func(t *testing.T, a, b string, cut int) {
		msg := a + realKey + b
		cut = max(0, min(len(msg), cut))
		var sb strings.Builder
		w := s.writer(&sb)
		io.WriteString(w, msg[:cut])
		io.WriteString(w, msg[cut:])
		w.Close()
		if strings.Contains(sb.String(), realKey) {
			t.Error("leak")
		}
		one, _ := s.text(msg)
		if one != sb.String() {
			t.Errorf("the split changed the result: %q %q", one, sb.String())
		}
	})
}

// TestPostgres needs a database: ONCEENV_TEST_PG=postgres://superuser:pw@127.0.0.1:port/postgres
func TestPostgres(t *testing.T) {
	dsn := os.Getenv("ONCEENV_TEST_PG")
	if dsn == "" {
		t.Skip("set ONCEENV_TEST_PG to run")
	}
	ctx := context.Background()
	admin, err := pgconn.Connect(ctx, dsn)
	ok(t, err)
	defer admin.Close(ctx)
	_, err = admin.Exec(ctx, `DO $$ BEGIN CREATE ROLE onceenv_app LOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$; ALTER ROLE onceenv_app PASSWORD 'pg-real-password-42'`).ReadAll()
	ok(t, err)
	u, _ := url.Parse(dsn)
	host := u.Host
	u.User = url.UserPassword("onceenv_app", "pg-real-password-42")

	r := newRig(t, team.Grant{Keys: []string{"DATABASE_URL"}})
	pol := &team.Policy{Kind: "postgres", Hosts: []string{host}, AllowPrivate: true}
	r.mu.Lock()
	ok(t, r.team.Put(r.owner, "DATABASE_URL", u.String(), false))
	ok(t, r.team.SetPolicy(r.owner, "DATABASE_URL", pol))
	r.mu.Unlock()
	ag := &Agent{Me: r.sam, TeamID: r.team.ID(), Broker: team.Broker{Addr: r.addr}, Peer: r.brokerPublicKey, Keys: map[string]*team.Policy{"DATABASE_URL": pol}}
	env, err := ag.Start(t.TempDir())
	ok(t, err)
	defer ag.Stop()
	local := env["DATABASE_URL"]
	if strings.Contains(local, "pg-real") || strings.Contains(local, host) {
		t.Error("the environment has the real URL")
	}
	c, err := pgconn.Connect(ctx, local)
	ok(t, err)
	res := c.ExecParams(ctx, "SELECT current_user || ' ' || $1::text", [][]byte{[]byte("hi")}, nil, nil, nil).Read()
	ok(t, res.Err)
	if got := string(res.Rows[0][0]); got != "onceenv_app hi" {
		t.Error(got)
	}
	if err := c.ExecParams(ctx, "SELECT rolpassword FROM pg_authid", nil, nil, nil, nil).Read().Err; err == nil {
		t.Error("a limited role could read password hashes")
	}
	if _, err := pgconn.Connect(ctx, strings.Replace(local, ag.token, "wrong", 1)); err == nil {
		t.Error("the local listener accepted a wrong password")
	}
	// A superuser credential is refused, since its user could make another login.
	r.mu.Lock()
	ok(t, r.team.Put(r.owner, "DATABASE_URL", dsn, false))
	r.mu.Unlock()
	if _, err := pgconn.Connect(ctx, local); err == nil || !strings.Contains(err.Error(), "superuser") {
		t.Errorf("superuser: %v", err)
	}
	// The policy decides the host, even if an editor changes the URL.
	r.mu.Lock()
	ok(t, r.team.Put(r.owner, "DATABASE_URL", "postgres://a:bbbbbbbb@10.0.0.1/x", false)) // onceenv:allow
	r.mu.Unlock()
	if _, err := pgconn.Connect(ctx, local); err == nil || !strings.Contains(err.Error(), "does not allow this database host") {
		t.Errorf("host: %v", err)
	}
	// The open session ends after the member is removed.
	r.mu.Lock()
	_, err = r.team.RemoveMember(r.owner, r.samPub.ID())
	r.mu.Unlock()
	ok(t, err)
	time.Sleep(recheck + time.Second)
	if err := c.ExecParams(ctx, "SELECT 1", nil, nil, nil, nil).Read().Err; err == nil {
		t.Error("the session outlived the removal")
	}
	if strings.Contains(r.log.String(), "pg-real") {
		t.Error("the log has the password")
	}
}
