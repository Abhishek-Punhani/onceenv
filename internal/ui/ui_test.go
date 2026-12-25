package ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/app"
	"github.com/Abhishek-Punhani/onceenv/internal/project"
	"github.com/Abhishek-Punhani/onceenv/internal/vault"
	"github.com/zalando/go-keyring"
)

const host = "127.0.0.1:4321"

func start(t *testing.T) (*Server, string) {
	keyring.MockInit()
	home := filepath.Join(t.TempDir(), "h")
	st, err := vault.Create(home, vault.ModeKeychain, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	a := &app.App{Home: home, Store: st}
	if err := a.SetGlobal("KEY", "the-secret-value", "", false); err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	project.NewConfig(d, "shop")
	c, err := project.Find(d)
	if err != nil {
		t.Fatal(err)
	}
	return New(t.Context(), home, a, c, host)
}

func post(s http.Handler, path, tok, body string, edit func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "http://"+host+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://"+host)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Authorization", "Bearer "+tok)
	if edit != nil {
		edit(r)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func login(t *testing.T, s *Server, code string) string {
	t.Helper()
	w := post(s, "/api/login", "", `{"Code":"`+code+`"}`, nil)
	var r struct{ Token string }
	json.Unmarshal(w.Body.Bytes(), &r)
	if w.Code != 200 || r.Token == "" {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	return r.Token
}

func TestLogin(t *testing.T) {
	s, code := start(t)
	if w := post(s, "/api/state", "", "{}", nil); w.Code != 401 {
		t.Errorf("no session: %d", w.Code)
	}
	if w := post(s, "/api/login", "", `{"Code":""}`, nil); w.Code != 401 {
		t.Errorf("empty code: %d", w.Code)
	}
	tok := login(t, s, code)
	if w := post(s, "/api/login", "", `{"Code":"`+code+`"}`, nil); w.Code != 401 {
		t.Error("the code worked twice")
	}
	w := post(s, "/api/state", tok, "{}", nil)
	if w.Code != 200 || strings.Contains(w.Body.String(), "the-secret-value") || len(w.Result().Cookies()) != 0 {
		t.Errorf("state: %d, or it has a value or a cookie", w.Code)
	}
	if w := post(s, "/api/reveal", tok, `{"Scope":"global","Key":"KEY"}`, nil); !strings.Contains(w.Body.String(), "the-secret-value") {
		t.Error(w.Body)
	}
	s2, code2 := start(t)
	s2.codeEnds = time.Now().Add(-time.Second)
	if w := post(s2, "/api/login", "", `{"Code":"`+code2+`"}`, nil); w.Code != 401 {
		t.Error("an expired code worked")
	}
}

func TestBrowserAttacks(t *testing.T) {
	s, code := start(t)
	tok := login(t, s, code) // assume the attacker's page could even send the token
	set := func(k, v string) func(*http.Request) { return func(r *http.Request) { r.Header.Set(k, v) } }
	for name, edit := range map[string]func(*http.Request){
		"DNS rebinding":             func(r *http.Request) { r.Host = "evil.test:4321" },
		"localhost alias":           func(r *http.Request) { r.Host = "localhost:4321" },
		"cross-site":                set("Origin", "https://evil.test"),
		"another local port":        set("Origin", "http://127.0.0.1:9999"),
		"opaque origin":             set("Origin", "null"),
		"no origin":                 func(r *http.Request) { r.Header.Del("Origin") },
		"form post":                 set("Content-Type", "text/plain"),
		"fetch metadata":            set("Sec-Fetch-Site", "cross-site"),
		"same-site not same-origin": set("Sec-Fetch-Site", "same-site"),
		"GET":                       func(r *http.Request) { r.Method = "GET" },
		"wrong token":               set("Authorization", "Bearer x"),
		"token in the query":        func(r *http.Request) { r.Header.Del("Authorization"); r.URL.RawQuery = "token=" + tok },
	} {
		w := post(s, "/api/reveal", tok, `{"Scope":"global","Key":"KEY"}`, edit)
		if w.Code < 400 || strings.Contains(w.Body.String(), "the-secret-value") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
		if w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: CORS header", name)
		}
	}
	r := httptest.NewRequest("GET", "http://"+host+"/", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if csp := w.Header().Get("Content-Security-Policy"); w.Code != 200 || !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("%d %q", w.Code, csp)
	}
}

func TestOnlyKnownDirectories(t *testing.T) {
	s, code := start(t)
	tok := login(t, s, code)
	other := t.TempDir()
	os.WriteFile(filepath.Join(other, project.ConfigName), []byte("project=\"other\"\n"), 0o644)
	if w := post(s, "/api/declare", tok, `{"Dir":`+strconv.Quote(other)+`,"Names":["A"]}`, nil); w.Code < 400 {
		t.Error("opened a directory the vault does not know")
	}
	if w := post(s, "/api/declare", tok, `{"Dir":`+strconv.Quote(s.Here.Root)+`,"Names":["stripe"]}`, nil); w.Code != 200 {
		t.Error(w.Body)
	}
}

func TestStaticHasNoInlineCode(t *testing.T) {
	b, _ := static.ReadFile("static/index.html")
	js, _ := static.ReadFile("static/app.js")
	if strings.Contains(string(b), "<script>") || strings.Contains(string(b), "style=") || strings.Contains(string(js), "innerHTML") {
		t.Error("inline code or innerHTML in the page")
	}
}
