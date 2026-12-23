package remote

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
)

func ok(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func rejected(t testing.TB, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("want an error with %q, got %v", want, err)
	}
}

func gen(t testing.TB, name string) (*identity.Private, *identity.Public) {
	k, err := identity.Generate(name)
	ok(t, err)
	p, err := k.Public()
	ok(t, err)
	return k, p
}

// hostile is a server that answers whatever the test wants.
type hostile struct {
	status int
	body   []byte
	calls  int
	owner  *identity.Private
	team   *team.Team
	tk     *Token
	id     string
	before []byte // from before the machine was added
}

func setup(t *testing.T) *hostile {
	h := &hostile{status: 200}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		h.calls++
		if h.status == 302 {
			w.Header().Set("Location", "http://127.0.0.1:1/")
		}
		w.WriteHeader(h.status)
		w.Write(h.body)
	}))
	t.Cleanup(ts.Close)
	h.owner, _ = gen(t, "Asha")
	k, p := gen(t, "api")
	var err error
	h.team, err = team.Create("shop", h.owner)
	ok(t, err)
	ok(t, h.team.Put(h.owner, "DB", "FAKE-one", false))
	ok(t, h.team.Put(h.owner, "OTHER", "FAKE-other", false))
	h.before = h.team.Bytes()
	ok(t, h.team.AddMachine(h.owner, p, []string{"DB"}, nil))
	seq, head := h.team.Head()
	h.id = p.ID()
	h.tk = &Token{Server: ts.URL, Project: h.team.ID(), Seq: seq, Head: head, Key: k}
	h.body = h.team.BytesFor(h.id)
	return h
}

func (h *hostile) fetch(t *testing.T, o Options) (string, error) {
	r, err := Fetch(t.Context(), h.tk, o)
	if err != nil {
		return "", err
	}
	v, err := r.Values()
	return v["DB"], err
}

func TestHostileServer(t *testing.T) {
	h := setup(t)
	v, err := h.fetch(t, Options{})
	ok(t, err)
	if v != "FAKE-one" {
		t.Fatalf("got %q", v)
	}
	good := h.body

	// Another real project, in which the server's operator added this machine.
	evil, _ := gen(t, "Asha")
	swap, err := team.Create("shop", evil)
	ok(t, err)
	ok(t, swap.Put(evil, "DB", "FAKE-evil", false))
	p, err := h.tk.Key.Public()
	ok(t, err)
	ok(t, swap.AddMachine(evil, p, []string{"DB"}, nil))

	fork, err := team.Load(h.before)
	ok(t, err)
	ok(t, fork.AddMachine(h.owner, p, []string{"DB"}, nil))
	ok(t, fork.Put(h.owner, "DB", "FAKE-fork", false))

	blob := h.team.State.Secrets["DB"].Sealed
	for _, c := range []struct {
		name, want string
		body       []byte
	}{
		{"another project", "different project", swap.BytesFor(h.id)},
		{"rollback to before the token", "older than this token", h.before},
		{"another history", "different history", fork.BytesFor(h.id)},
		{"cut off", "damaged", good[:len(good)/2]},
		{"empty", "damaged", nil},
		{"changed ciphertext", "missing or was modified", bytes.Replace(good, []byte(`"YWdl`), []byte(`"YWdm`), 1)},
		{"ciphertext left out", "missing or was modified", bytes.Replace(good, []byte(`"`+blob+`": "`), []byte(`"x": "`), 1)},
		{"changed entry", "signature", bytes.Replace(good, []byte(`\"key\":\"OTHER\"`), []byte(`\"key\":\"OTHEQ\"`), 1)},
	} {
		h.body = c.body
		_, err := h.fetch(t, Options{})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want %q, got %v", c.name, c.want, err)
		}
	}
	h.status, h.body = 302, good
	if _, err := h.fetch(t, Options{}); err == nil {
		t.Error("followed a redirect")
	}
}

// A server can always claim that nothing happened since a version it really had.
// This test records that limit, and what the cache adds.
func TestFrozenServer(t *testing.T) {
	h := setup(t)
	frozen := h.body
	ok(t, h.team.Put(h.owner, "DB", "FAKE-two", true))
	v, err := h.fetch(t, Options{})
	ok(t, err)
	if v != "FAKE-one" {
		t.Fatalf("got %q", v)
	}
	o := Options{CacheDir: t.TempDir(), CacheAge: time.Hour}
	h.body = h.team.BytesFor(h.id)
	v, err = h.fetch(t, o)
	ok(t, err)
	if v != "FAKE-two" {
		t.Fatalf("got %q", v)
	}
	h.body = frozen
	_, err = h.fetch(t, o)
	rejected(t, err, "already seen")
}

func TestUnreachableAndCache(t *testing.T) {
	h := setup(t)
	var warned string
	o := Options{CacheDir: filepath.Join(t.TempDir(), "c"), CacheAge: time.Hour, Timeout: 10 * time.Second, Warn: func(s string) { warned = s }}
	h.status = 500
	_, err := h.fetch(t, o)
	if !errors.Is(err, ErrUnreachable) || h.calls != 4 {
		t.Fatalf("%d calls, %v", h.calls, err)
	}
	h.status = 200
	_, err = h.fetch(t, o)
	ok(t, err)
	p := cachePath(o.CacheDir, h.tk, h.id)
	raw, err := os.ReadFile(p)
	ok(t, err)
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 || bytes.Contains(raw, []byte("FAKE-")) {
		t.Error("the cache is readable")
	}
	h.status = 503
	v, err := h.fetch(t, o)
	ok(t, err)
	if v != "FAKE-one" || !strings.Contains(warned, "ago") {
		t.Errorf("%q, warning %q", v, warned)
	}
	h.status = 403 // removed: the cache must not help
	_, err = h.fetch(t, o)
	if !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	h.status = 503
	old := o
	old.CacheAge = -1
	_, err = h.fetch(t, old)
	rejected(t, err, "older than")
	_, err = h.fetch(t, Options{Timeout: 5 * time.Second}) // no cache unless asked for
	if !errors.Is(err, ErrUnreachable) {
		t.Fatal(err)
	}
	// Making a cached copy look new needs the machine's key.
	var c cached
	ok(t, json.Unmarshal(raw, &c))
	c.Time++
	b, err := json.Marshal(c)
	ok(t, err)
	ok(t, os.WriteFile(p, b, 0o600))
	if _, err = h.fetch(t, o); !errors.Is(err, ErrUnreachable) || !strings.Contains(warned, "damaged or changed") {
		t.Fatalf("%v, warning %q", err, warned)
	}
}

func TestToken(t *testing.T) {
	h := setup(t)
	s := h.tk.String()
	tk, err := ParseToken(s + "\n")
	ok(t, err)
	if tk.String() != s {
		t.Fatal("the token changed on the way")
	}
	for _, bad := range []string{"", "x", s[:len(s)-40], tokenPrefix + "AAAA", tokenPrefix + s[len(tokenPrefix)+4:]} {
		if _, err := ParseToken(bad); err == nil {
			t.Error("accepted a bad token")
		} else if len(bad) > 40 && strings.Contains(err.Error(), bad[20:40]) {
			t.Error("the error repeats the token")
		}
	}
}

func TestServerURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://S.Example/":       "https://s.example",
		"https://s.example:443":    "https://s.example",
		"https://s.example:8443":   "https://s.example:8443",
		"http://127.0.0.1:8787":    "http://127.0.0.1:8787",
		"http://localhost:1":       "http://localhost:1",
		"http://[::1]:9":           "http://[::1]:9",
		"http://s.example":         "",
		"http://10.0.0.1":          "",
		"http://localhost.evil.co": "",
		"http://127.0.0.1.evil.co": "",
		"https://u:p@s.example":    "",
		"https://s.example/path":   "",
		"https://s.example?x":      "",
		"ftp://s.example":          "",
		"s.example":                "",
	} {
		if got, _ := ServerURL(in); got != want {
			t.Errorf("%s: got %q", in, got)
		}
	}
}

func TestGitHubIdentity(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fake-request-token" || r.URL.Query().Get("audience") != "https://s.example" || r.URL.Query().Get("v") != "1" {
			w.WriteHeader(400)
			return
		}
		w.Write([]byte(`{"count":1,"value":"a.b.c"}`))
	}))
	defer ts.Close()
	_, err := workloadToken(t.Context(), "https://s.example")
	rejected(t, err, "workload identity")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", ts.URL+"/?v=1")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "fake-request-token")
	s, err := workloadToken(t.Context(), "https://s.example")
	ok(t, err)
	if s != "a.b.c" {
		t.Errorf("got %q", s)
	}
}
