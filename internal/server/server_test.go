package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/oidc"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
)

const (
	dbValue     = "postgres://app:FAKE-db-password@db/shop" // onceenv:allow
	stripeValue = "FAKE-stripe-value-0123456789"
)

type who struct {
	*identity.Private
	pub *identity.Public
	id  string
}

func mk(t testing.TB, name string) who {
	t.Helper()
	p, err := identity.Generate(name)
	ok(t, err)
	pub, err := p.Public()
	ok(t, err)
	return who{p, pub, pub.ID()}
}

func ok(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func is(t testing.TB, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("want %v, got %v", want, err)
	}
}

type fixture struct {
	t     *testing.T
	s     *Server
	url   string
	dir   string
	owner who
	team  *team.Team
}

// start runs a server that lets the owner create projects.
func start(t *testing.T, change func(*Config)) *fixture {
	f := &fixture{t: t, dir: t.TempDir(), owner: mk(t, "Asha")}
	ts := httptest.NewUnstartedServer(nil)
	f.url = "http://" + ts.Listener.Addr().String()
	c := &Config{PublicURL: f.url, DataDir: f.dir, Owners: []string{identity.Fingerprint(f.owner.id)}}
	if change != nil {
		change(c)
	}
	var err error
	f.s, err = New(c)
	ok(t, err)
	ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.s.Handler().ServeHTTP(w, r) })
	ts.Start()
	t.Cleanup(func() { ts.Close(); f.s.Close() })
	f.team, err = team.Create("shop", f.owner.Private)
	ok(t, err)
	ok(t, f.team.Put(f.owner.Private, "DB_URL", dbValue, false))
	ok(t, f.team.Put(f.owner.Private, "STRIPE", stripeValue, false))
	return f
}

func (f *fixture) client(w who) *remote.Client {
	return &remote.Client{Server: f.url, Key: w.Private, Attempts: 1}
}

func (f *fixture) machine(name string, id *team.OIDC, keys ...string) (who, *remote.Token) {
	f.t.Helper()
	m := mk(f.t, name)
	ok(f.t, f.team.AddMachine(f.owner.Private, m.pub, keys, id))
	seq, h := f.team.Head()
	return m, &remote.Token{Server: f.url, Project: f.team.ID(), Seq: seq, Head: h, Key: m.Private}
}

func (f *fixture) create() {
	f.t.Helper()
	ok(f.t, f.client(f.owner).Create(f.t.Context(), f.team.LiveBytes()))
}

func (f *fixture) push(w who, t *team.Team) error {
	return f.client(w).Put(f.t.Context(), f.team.ID(), t.LiveBytes())
}

func (f *fixture) log() string {
	a, err := os.ReadFile(filepath.Join(f.dir, "access.jsonl"))
	ok(f.t, err)
	b, err := os.ReadFile(filepath.Join(f.dir, "refused.jsonl"))
	ok(f.t, err)
	return string(a) + string(b)
}

func copyOf(t testing.TB, tm *team.Team) *team.Team {
	c, err := team.Load(tm.Bytes())
	ok(t, err)
	return c
}

func TestMachineGetsOnlyItsKeys(t *testing.T) {
	f := start(t, nil)
	api, tk := f.machine("api", nil, "DB_URL")
	f.create()
	r, err := remote.Fetch(t.Context(), tk, remote.Options{})
	ok(t, err)
	v, err := r.Values()
	ok(t, err)
	if len(v) != 1 || v["DB_URL"] != dbValue {
		t.Fatalf("got %v", v)
	}
	// Outside its scope there is no ciphertext, and the one the owner sees does not open.
	if _, err := r.Team.Read(api.Private, "STRIPE"); err == nil {
		t.Fatal("read a key outside the scope")
	}
	raw, err := f.client(api).Get(t.Context(), f.team.ID())
	ok(t, err)
	var got, all struct{ Blobs map[string][]byte }
	ok(t, json.Unmarshal(raw, &got))
	ok(t, json.Unmarshal(f.team.Bytes(), &all))
	if len(got.Blobs) != 1 || len(all.Blobs) != 2 {
		t.Fatalf("the machine received %d of %d ciphertexts", len(got.Blobs), len(all.Blobs))
	}
	if _, err := api.Open(all.Blobs[f.team.State.Secrets["STRIPE"].Sealed]); !errors.Is(err, identity.ErrNotForMe) {
		t.Fatalf("the full file opens: %v", err)
	}
	// A machine cannot give itself more, or write.
	bad := copyOf(t, f.team)
	if err := bad.AddMachine(api.Private, api.pub, []string{"DB_URL", "STRIPE"}, nil); err == nil {
		t.Fatal("a machine changed its own grant")
	}
	is(t, f.push(api, f.team), remote.ErrDenied)
	if l := f.log(); !strings.Contains(l, `"name":"api"`) || !strings.Contains(l, `"keys":["DB_URL"]`) {
		t.Errorf("the log does not say who got what:\n%s", l)
	}
}

func TestServerDiskHasNoSecrets(t *testing.T) {
	f := start(t, nil)
	api, tk := f.machine("api", nil, "DB_URL")
	f.create()
	_, err := remote.Fetch(t.Context(), tk, remote.Options{})
	ok(t, err)
	n := 0
	filepath.WalkDir(f.dir, func(p string, d os.DirEntry, err error) error {
		ok(t, err)
		if d.IsDir() {
			return nil
		}
		n++
		b, err := os.ReadFile(p)
		ok(t, err)
		if i, _ := d.Info(); i.Mode().Perm()&0o077 != 0 && d.Name() != ".lock" {
			t.Errorf("%s has mode %v", d.Name(), i.Mode())
		}
		for _, s := range [][]byte{[]byte(dbValue), []byte("FAKE-db"), []byte(stripeValue), []byte(api.Age), []byte(f.owner.Age),
			api.Ed, api.PQ, []byte(base64.StdEncoding.EncodeToString(api.Ed)), []byte(tk.String()),
			[]byte(base64.StdEncoding.EncodeToString([]byte(dbValue)))} {
			if bytes.Contains(b, s) {
				t.Errorf("%s holds a secret", p)
			}
		}
		return nil
	})
	if n < 4 {
		t.Fatalf("only %d files were checked", n)
	}
}

// send makes a request by hand, so a test can break one part of it.
func (f *fixture) send(w who, method, path string, body []byte, change func(*http.Request)) (int, string) {
	f.t.Helper()
	r, err := http.NewRequest(method, f.url+path, bytes.NewReader(body))
	ok(f.t, err)
	ok(f.t, remote.Sign(r, f.url, w.Private, w.id, body, ""))
	if change != nil {
		change(r)
	}
	res, err := http.DefaultClient.Do(r)
	ok(f.t, err)
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestEveryRefusalLooksTheSame(t *testing.T) {
	f := start(t, nil)
	api, _ := f.machine("api", nil, "DB_URL")
	f.create()
	other, err := team.Create("other", f.owner.Private)
	ok(t, err)
	far := mk(t, "far")
	ok(t, other.Put(f.owner.Private, "X", "FAKE-x-value", false))
	ok(t, other.AddMachine(f.owner.Private, far.pub, []string{"X"}, nil))
	ok(t, f.client(f.owner).Create(t.Context(), other.LiveBytes()))
	path := "/v1/projects/" + f.team.ID() + "/file"
	if st, _ := f.send(api, "GET", path, nil, nil); st != 200 {
		t.Fatalf("the control request got %d", st)
	}
	resign := func(server string, w who) func(*http.Request) {
		return func(r *http.Request) { ok(t, remote.Sign(r, server, w.Private, w.id, nil, "")) }
	}
	seen := map[string]bool{}
	for name, c := range map[string]struct {
		who    who
		method string
		path   string
		change func(*http.Request)
		reason string
	}{
		"unknown project":           {api, "GET", "/v1/projects/" + strings.Repeat("ab", 32) + "/file", nil, "no such project"},
		"bad project ID":            {api, "GET", "/v1/projects/..%2f..%2fetc/file", nil, "no such project"},
		"stranger":                  {mk(t, "x"), "GET", path, nil, "not a member"},
		"machine of another team":   {far, "GET", path, nil, "not a member"},
		"wrong key for this ID":     {api, "GET", path, func(r *http.Request) { r.Header.Set("Onceenv-Id", f.owner.id) }, "bad Ed25519"},
		"signed for another server": {api, "GET", path, resign("https://evil.example", api), "bad Ed25519"},
		"signed for another path":   {api, "GET", path, func(r *http.Request) { r.URL.Path = "/v1/projects/" + other.ID() + "/file" }, "not a member"},
		"other time":                {api, "GET", path, func(r *http.Request) { r.Header.Set("Onceenv-Time", fmt.Sprint(time.Now().Unix()+7)) }, "bad Ed25519"},
		"old":                       {api, "GET", path, func(r *http.Request) { r.Header.Set("Onceenv-Time", fmt.Sprint(time.Now().Unix()-300)) }, "too far off"},
		"future":                    {api, "GET", path, func(r *http.Request) { r.Header.Set("Onceenv-Time", fmt.Sprint(time.Now().Unix()+300)) }, "too far off"},
		"other nonce":               {api, "GET", path, func(r *http.Request) { r.Header.Set("Onceenv-Nonce", strings.Repeat("0", 32)) }, "bad Ed25519"},
		"extra identity token":      {api, "GET", path, func(r *http.Request) { r.Header.Set("Onceenv-Oidc", "a.b.c") }, "bad Ed25519"},
		"query":                     {api, "GET", path, func(r *http.Request) { r.URL.RawQuery = "a=1" }, "headers"},
		"no headers":                {api, "GET", path, func(r *http.Request) { r.Header = http.Header{} }, "headers"},
		"half a signature":          {api, "GET", path, func(r *http.Request) { r.Header.Set("Onceenv-Signature", "AAAA") }, "headers"},
		"no post-quantum signature": {api, "GET", path, func(r *http.Request) {
			r.Header.Set("Onceenv-Signature", r.Header.Get("Onceenv-Signature")[:86]+"AA")
		}, "bad"},
		"wrong address":  {api, "GET", "/v1/admin", nil, "no such address"},
		"wrong method":   {api, "DELETE", path, nil, "no such address"},
		"creating a new": {api, "POST", "/v1/projects", nil, "may not create"},
	} {
		st, body := f.send(c.who, c.method, c.path, nil, c.change)
		if st != 403 {
			t.Errorf("%s: status %d", name, st)
		}
		seen[body] = true
		ls := strings.Split(strings.TrimSpace(f.log()), "\n")
		if last := ls[len(ls)-1]; !strings.Contains(last, c.reason) {
			t.Errorf("%s: want the log to say %q: %s", name, c.reason, last)
		}
		time.Sleep(60 * time.Millisecond) // stay under the log's limit for strangers
	}
	if len(seen) != 1 {
		t.Errorf("refusals differ: %v", seen)
	}
}

func TestReplay(t *testing.T) {
	f := start(t, nil)
	api, _ := f.machine("api", nil, "DB_URL")
	f.create()
	r, err := http.NewRequest("GET", f.url+"/v1/projects/"+f.team.ID()+"/file", nil)
	ok(t, err)
	ok(t, remote.Sign(r, f.url, api.Private, api.id, nil, ""))
	try := func(want int) {
		t.Helper()
		res, err := http.DefaultClient.Do(r.Clone(t.Context()))
		ok(t, err)
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("status %d, want %d", res.StatusCode, want)
		}
	}
	try(200)
	try(403)
	if !strings.Contains(f.log(), "replayed") {
		t.Error("the replay is not in the log")
	}
	ok(t, f.s.Close())
	f.s, err = New(f.s.cfg) // a restart must not forget
	ok(t, err)
	try(403)
}

func TestRemovedMachine(t *testing.T) {
	f := start(t, nil)
	api, tk := f.machine("api", nil, "DB_URL")
	f.create()
	_, err := remote.Fetch(t.Context(), tk, remote.Options{})
	ok(t, err)
	_, err = f.team.RemoveMember(f.owner.Private, api.id)
	ok(t, err)
	ok(t, f.push(f.owner, f.team))
	_, err = remote.Fetch(t.Context(), tk, remote.Options{})
	is(t, err, remote.ErrDenied)
}

func TestPushMustExtend(t *testing.T) {
	f := start(t, nil)
	sam := mk(t, "Sam")
	view := mk(t, "Vic")
	for w, role := range map[*who]string{&sam: team.RoleEdit, &view: team.RoleView} {
		_, err := f.team.SetMember(f.owner.Private, w.pub, []team.Grant{{Role: role}})
		ok(t, err)
	}
	f.create()
	base := copyOf(t, f.team)
	a, b := copyOf(t, base), copyOf(t, base)
	ok(t, a.Put(f.owner.Private, "DB_URL", "FAKE-a", false))
	ok(t, b.Put(sam.Private, "DB_URL", "FAKE-b", false))
	ok(t, f.push(f.owner, a))
	is(t, f.push(sam, b), remote.ErrConflict)    // a fork
	is(t, f.push(sam, base), remote.ErrConflict) // a rollback
	ok(t, f.push(sam, a))                        // sending the same again is fine

	path := "/v1/projects/" + f.team.ID() + "/file"
	next := copyOf(t, a)
	ok(t, next.Put(f.owner.Private, "DB_URL", "FAKE-c", false))
	good := next.LiveBytes()
	for name, c := range map[string]struct {
		body []byte
		want int
	}{
		"changed ciphertext": {bytes.Replace(good, []byte(`"YWdl`), []byte(`"YWdm`), 1), 400},
		"changed entry":      {bytes.Replace(good, []byte(`secret.put`), []byte(`secret.pux`), 1), 400},
		"cut short":          {good[:len(good)/2], 400},
		"empty":              {nil, 400},
	} {
		if st, _ := f.send(sam, "PUT", path, c.body, nil); st != c.want {
			t.Errorf("%s: status %d", name, st)
		}
	}
	if st, _ := f.send(sam, "PUT", path, good, func(r *http.Request) {
		r.Body = io.NopCloser(bytes.NewReader(bytes.Replace(good, []byte("shop"), []byte("shoq"), 1)))
	}); st != 403 {
		t.Errorf("a body other than the signed one got %d", st)
	}
	// A viewer with a modified client cannot make a valid file.
	if err := copyOf(t, a).Put(view.Private, "DB_URL", "FAKE-v", false); err == nil {
		t.Error("a viewer signed a value")
	}
	// Another valid project must not take this one's place.
	other, err := team.Create("shop", sam.Private)
	ok(t, err)
	if st, _ := f.send(sam, "PUT", path, other.LiveBytes(), nil); st != 403 {
		t.Errorf("another project was stored: %d", st)
	}
	raw, err := f.client(f.owner).Get(t.Context(), f.team.ID())
	ok(t, err)
	if !bytes.Equal(raw, a.LiveBytes()) {
		t.Error("the stored file is not the last good one")
	}
}

func TestConcurrentPushes(t *testing.T) {
	f := start(t, nil)
	f.create()
	var wg sync.WaitGroup
	var mu sync.Mutex
	won := 0
	for i := range 12 {
		next := copyOf(t, f.team)
		ok(t, next.Put(f.owner.Private, "DB_URL", fmt.Sprintf("FAKE-%d", i), false))
		wg.Go(func() {
			err := f.push(f.owner, next)
			// ErrUnreachable is "try again": one member may send two files at once.
			if err != nil && !errors.Is(err, remote.ErrConflict) && !errors.Is(err, remote.ErrUnreachable) {
				t.Error(err)
			}
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				won++
			}
		})
	}
	wg.Wait()
	if won != 1 {
		t.Fatalf("%d pushes on the same version succeeded", won)
	}
	b, err := os.ReadFile(f.s.store.path(f.team.ID()))
	ok(t, err)
	_, err = team.Load(b)
	ok(t, err)
}

func TestLimits(t *testing.T) {
	f := start(t, func(c *Config) {
		c.Limits = Limits{FileBytes: 100_000, Secrets: 2, Machines: 1, RequestsPerMin: 12, ProjectsPerOwner: 2}
	})
	f.machine("one", nil, "DB_URL")
	f.create()
	over := copyOf(t, f.team)
	ok(t, over.Put(f.owner.Private, "THIRD", "FAKE-3", false))
	path := "/v1/projects/" + f.team.ID() + "/file"
	if st, _ := f.send(f.owner, "PUT", path, over.LiveBytes(), nil); st != 413 {
		t.Errorf("too many secrets: %d", st)
	}
	if st, _ := f.send(f.owner, "PUT", path, make([]byte, 100_001+f.s.cfg.Limits.reserve()), nil); st != 413 {
		t.Errorf("too large: %d", st)
	}
	for i := range 2 {
		p, err := team.Create(fmt.Sprint("p", i), f.owner.Private)
		ok(t, err)
		if err := f.client(f.owner).Create(t.Context(), p.LiveBytes()); (err == nil) != (i == 0) {
			t.Errorf("project %d: %v", i+2, err)
		}
	}
	st := 0
	for range 20 {
		if st, _ = f.send(f.owner, "GET", path, nil, nil); st != 200 {
			break
		}
	}
	if st != 429 {
		t.Errorf("no rate limit for a member: %d", st)
	}
}

func TestStrangersAreLimited(t *testing.T) {
	f := start(t, func(c *Config) { c.Limits.IPRequestsPerMin = 5 })
	x, last := mk(t, "x"), 0
	for range 8 {
		last, _ = f.send(x, "GET", "/v1/projects/"+strings.Repeat("0", 64)+"/file", nil, nil)
	}
	if last != 429 {
		t.Errorf("status %d", last)
	}
}

func TestWhoMayCreate(t *testing.T) {
	f := start(t, func(c *Config) { c.Owners = nil })
	is(t, f.client(f.owner).Create(t.Context(), f.team.LiveBytes()), remote.ErrDenied)
	f = start(t, nil)
	sam := mk(t, "Sam")
	theirs, err := team.Create("sams", sam.Private)
	ok(t, err)
	is(t, f.client(sam).Create(t.Context(), theirs.LiveBytes()), remote.ErrDenied)
	is(t, f.client(f.owner).Create(t.Context(), theirs.LiveBytes()), remote.ErrDenied) // someone else's project
	f.create()
	f.create() // a retry after a lost answer
	ok(t, f.team.Put(f.owner.Private, "DB_URL", "FAKE-2", false))
	is(t, f.client(f.owner).Create(t.Context(), f.team.LiveBytes()), remote.ErrConflict)
}

func jwt(t *testing.T, k *ecdsa.PrivateKey, claims map[string]any) string {
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	s := enc(map[string]string{"alg": "ES256", "kid": "k1"}) + "." + enc(claims)
	h := sha256.Sum256([]byte(s))
	r, q, err := ecdsa.Sign(rand.Reader, k, h[:])
	ok(t, err)
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	q.FillBytes(sig[32:])
	return s + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestStolenTokenNeedsTheWorkloadToo(t *testing.T) {
	const iss = "https://issuer.example"
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ok(t, err)
	pt, err := k.PublicKey.Bytes()
	ok(t, err)
	b64 := base64.RawURLEncoding.EncodeToString
	jwks := filepath.Join(t.TempDir(), "jwks.json")
	ok(t, os.WriteFile(jwks, fmt.Appendf(nil, `{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","x":%q,"y":%q}]}`, b64(pt[1:33]), b64(pt[33:])), 0o600))
	f := start(t, func(c *Config) { c.OIDC = []oidc.Issuer{{URL: iss, JWKSFile: jwks}} })
	_, tk := f.machine("api", &team.OIDC{Issuer: iss, Audience: f.url, Subject: "repo:shop/api:ref:refs/heads/main"}, "DB_URL")
	tk.OIDC = f.url
	f.create()
	claims := func() map[string]any {
		return map[string]any{"iss": iss, "aud": f.url, "sub": "repo:shop/api:ref:refs/heads/main", "exp": time.Now().Add(5 * time.Minute).Unix()}
	}
	file := filepath.Join(t.TempDir(), "id")
	fetch := func(s string) error {
		ok(t, os.WriteFile(file, []byte(s), 0o600))
		t.Setenv(remote.EnvOIDCFile, file)
		_, err := remote.Fetch(t.Context(), tk, remote.Options{})
		return err
	}
	ok(t, fetch(jwt(t, k, claims())))
	bad := claims()
	bad["sub"] = "repo:shop/api:pull_request"
	is(t, fetch(jwt(t, k, bad)), remote.ErrDenied)
	stolen := *tk
	stolen.OIDC = "" // a modified client that sends no identity
	_, err = remote.Fetch(t.Context(), &stolen, remote.Options{})
	is(t, err, remote.ErrDenied)
}

func TestForwardedFor(t *testing.T) {
	c := &Config{PublicURL: "https://s.example", DataDir: "x", TrustedProxies: []string{"10.0.0.0/8"}}
	ok(t, c.check())
	for _, x := range [][3]string{
		{"203.0.113.9:1", "1.1.1.1", "203.0.113.9"}, // not a proxy: its claim is ignored
		{"10.0.0.1:1", "6.6.6.6, 1.1.1.1", "1.1.1.1"},
		{"10.0.0.1:1", "6.6.6.6, 1.1.1.1, 10.0.0.2", "1.1.1.1"},
		{"10.0.0.1:1", "", "10.0.0.1"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = x[0]
		r.Header.Set("X-Forwarded-For", x[1])
		if got := c.clientIP(r).String(); got != x[2] {
			t.Errorf("%v: got %s", x, got)
		}
	}
}

func TestConfigRefusesPlainHTTP(t *testing.T) {
	for _, c := range []*Config{
		{PublicURL: "https://s.example", DataDir: "x", Listen: "0.0.0.0:80"},
		{PublicURL: "https://s.example", DataDir: "x", Listen: ":80"},
		{PublicURL: "http://s.example", DataDir: "x"},
	} {
		if c.check() == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	ok(t, (&Config{PublicURL: "https://s.example", DataDir: "x", Listen: "0.0.0.0:80", BehindProxy: true, TrustedProxies: []string{"10.0.0.0/8"}}).check())
}

func TestTLSAndOneServerPerDirectory(t *testing.T) {
	dir := t.TempDir()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ok(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	ok(t, err)
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	ok(t, err)
	cert, key := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	ok(t, os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	ok(t, os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	ok(t, err)
	owner := mk(t, "Asha")
	c := &Config{PublicURL: "https://" + ln.Addr().String(), DataDir: filepath.Join(dir, "data"), TLSCert: cert, TLSKey: key, Owners: []string{identity.Fingerprint(owner.id)}}
	s, err := New(c)
	ok(t, err)
	if _, err := New(c); err == nil {
		t.Error("two servers opened one directory")
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { done <- s.Serve(ctx, ln) }()
	tm, err := team.Create("shop", owner.Private)
	ok(t, err)
	cl := func() *remote.Client {
		return &remote.Client{Server: c.PublicURL, Key: owner.Private, Attempts: 1}
	}
	if err := cl().Create(t.Context(), tm.Bytes()); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("an unknown certificate was accepted: %v", err)
	}
	t.Setenv(remote.EnvCAFile, cert)
	ok(t, cl().Create(t.Context(), tm.Bytes()))
	if _, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}); err == nil {
		t.Error("TLS 1.2 was accepted")
	}
	stop()
	ok(t, <-done)
	ok(t, s.Close())
}

func TestJunkIsNotStored(t *testing.T) {
	f := start(t, nil)
	f.create()
	ok(t, f.team.Put(f.owner.Private, "DB_URL", "FAKE-2", false))
	b := bytes.Replace(f.team.Bytes(), []byte(`"blobs": {`), []byte(`"blobs": {"junk": "SlVOSw==",`), 1)
	if !bytes.Contains(b, []byte("junk")) {
		t.Fatal("the test did not add anything")
	}
	ok(t, f.client(f.owner).Put(t.Context(), f.team.ID(), b))
	d, err := os.ReadFile(f.s.store.path(f.team.ID()))
	ok(t, err)
	if bytes.Contains(d, []byte("junk")) || !slices.Equal(d, f.team.LiveBytes()) {
		t.Error("extra content was stored")
	}
}
