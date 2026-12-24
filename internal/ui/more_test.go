package ui

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/project"
	"github.com/Abhishek-Punhani/onceenv/internal/vault"
	"github.com/zalando/go-keyring"
)

func ask(t *testing.T, s *Server, tok, name string, body any, out any) string {
	t.Helper()
	b, _ := json.Marshal(body)
	w := post(s, "/api/"+name, tok, string(b), nil)
	if w.Code != 200 {
		var e struct{ Error string }
		json.Unmarshal(w.Body.Bytes(), &e)
		if e.Error == "" {
			e.Error = w.Body.String()
		}
		return e.Error
	}
	if out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			t.Fatal(err)
		}
	}
	return ""
}

type obj = map[string]any

// The first five minutes: no vault, a folder with .env files, and an app that can
// start afterwards.
func TestFirstImport(t *testing.T) {
	keyring.MockInit()
	home := filepath.Join(t.TempDir(), "h")
	s, code := New(t.Context(), home, nil, nil, host)
	tok := login(t, s, code)
	var st struct{ Vault string }
	if e := ask(t, s, tok, "state", obj{}, &st); e != "" || st.Vault != "none" {
		t.Fatalf("%s %+v", e, st)
	}
	if e := ask(t, s, tok, "reveal", obj{"Scope": "global", "Key": "X"}, nil); e == "" {
		t.Error("a call that needs the vault worked without one")
	}
	if e := ask(t, s, tok, "create", obj{}, nil); e != "" {
		t.Fatal(e)
	}
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	write := func(n, v string) { os.WriteFile(filepath.Join(dir, n), []byte(v), 0o600) }
	write(".env", "STRIPE_SECRET_KEY=FAKE-one\nDB=FAKE-two\nPORT=3000\n")
	write(".env.local", "DB=FAKE-local\n")
	write(".env.example", "DB=\n")
	write(".env.broken", "ok=1\nno equals sign\n")
	if e := ask(t, s, tok, "import", obj{"Dir": dir, "Name": "shop"}, nil); !strings.Contains(e, "choose the folder first") {
		t.Errorf("a folder that nobody chose: %q", e)
	}
	s.choose = func(context.Context) (string, error) { return dir, nil }
	var f struct {
		Dir   string
		Files []envFile
	}
	w := post(s, "/api/folder", tok, `{"Dir":"/etc"}`, nil) // the page's own idea of a folder does not count
	json.Unmarshal(w.Body.Bytes(), &f)
	if f.Dir != dir || len(f.Files) != 3 || f.Files[2].Error == "" || strings.Contains(w.Body.String(), "FAKE") {
		t.Fatalf("%s", w.Body)
	}
	if e := ask(t, s, tok, "import", obj{"Dir": dir, "Name": "shop", "Files": []string{".env", ".env.broken"}}, nil); !strings.Contains(e, "Nothing was imported") {
		t.Errorf("a broken file: %q", e)
	}
	if _, err := os.Stat(filepath.Join(dir, project.ConfigName)); err == nil {
		t.Error("it left something behind")
	}
	if e := ask(t, s, tok, "import", obj{"Dir": dir, "Name": "shop", "Files": []string{"../../etc/passwd"}}, nil); e == "" {
		t.Error("a file that was not in the list")
	}
	if e := ask(t, s, tok, "import", obj{"Dir": dir, "Name": "shop", "Files": []string{".env", ".env.local"}, "Delete": true}, nil); e != "" {
		t.Fatal(e)
	}
	c, err := project.Find(dir)
	if err != nil {
		t.Fatal(err)
	}
	e, err := s.App.Resolve(c, nil, "")
	if err != nil || e.Vars["DB"] != "FAKE-local" || e.Vars["STRIPE_SECRET_KEY"] != "FAKE-one" || e.Vars["PORT"] != "3000" {
		t.Errorf("%+v %v", e, err)
	}
	for _, n := range []string{".env", ".env.local"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
			t.Errorf("%s is still there", n)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, ".env.broken")); err != nil {
		t.Error("a file that was not chosen is gone")
	}
}

func TestLockedVault(t *testing.T) {
	home := filepath.Join(t.TempDir(), "h")
	if _, err := vault.Create(home, vault.ModePassphrase, "only-for-tests", nil); err != nil {
		t.Fatal(err)
	}
	s, code := New(t.Context(), home, nil, nil, host)
	tok := login(t, s, code)
	var st struct{ Vault string }
	if ask(t, s, tok, "state", obj{}, &st); st.Vault != "locked" {
		t.Fatalf("%+v", st)
	}
	for _, p := range []string{"", "wrong-wrong"} {
		if e := ask(t, s, tok, "unlock", obj{"Passphrase": p}, nil); e == "" || s.App != nil {
			t.Errorf("%q opened the vault", p)
		}
	}
	if e := ask(t, s, tok, "create", obj{"Passphrase": "another-one"}, nil); !strings.Contains(e, "already exists") {
		t.Errorf("made a new vault over the old one: %q", e)
	}
	if e := ask(t, s, tok, "unlock", obj{"Passphrase": "only-for-tests"}, nil); e != "" {
		t.Error(e)
	}
	if ask(t, s, tok, "state", obj{}, &st); st.Vault != "open" {
		t.Errorf("%+v", st)
	}
}

func rotationsDone(t *testing.T, s *Server, tok string) []struct {
	ID   string
	Busy bool
	Left int
} {
	t.Helper()
	for range 200 {
		var st struct {
			Rotations []struct {
				ID   string
				Busy bool
				Left int
			}
		}
		b := post(s, "/api/state", tok, "{}", nil).Body.String()
		if strings.Contains(b, "FAKE") {
			t.Fatal("a value is in the state")
		}
		json.Unmarshal([]byte(b), &st)
		busy := false
		for _, r := range st.Rotations {
			busy = busy || r.Busy
		}
		if !busy {
			return st.Rotations
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("it never ends")
	return nil
}

func TestReplaceInUI(t *testing.T) {
	s, code := start(t)
	tok := login(t, s, code)
	for _, b := range []obj{{"Scope": "global", "Key": "PW", "Value": "FAKE-old-one"}, {"Scope": "project", "Dir": s.Here.Root, "Key": "PG", "Value": "FAKE-old-one"},
		{"Scope": "project", "Dir": s.Here.Root, "Key": "PW", "Value": "FAKE-differs"}} {
		if e := ask(t, s, tok, "set", b, nil); e != "" {
			t.Fatal(e)
		}
	}
	var p struct {
		Places []struct {
			Step vault.Step
			Same bool
		}
	}
	from := obj{"Scope": "global", "Key": "PW"}
	if e := ask(t, s, tok, "places", from, &p); e != "" || len(p.Places) != 3 {
		t.Fatalf("%s %+v", e, p)
	}
	var good, all []vault.Step
	for _, x := range p.Places {
		all = append(all, x.Step)
		if x.Same {
			good = append(good, x.Step)
		}
	}
	// The page may only name places that have the value.
	if e := ask(t, s, tok, "rotate-start", obj{"Scope": "global", "Key": "PW", "New": "FAKE-new-one", "Steps": all}, nil); !strings.Contains(e, "look again") {
		t.Errorf("a place with another value: %q", e)
	}
	var r struct{ ID string }
	if e := ask(t, s, tok, "rotate-start", obj{"Scope": "global", "Key": "PW", "New": "FAKE-new-one", "Steps": good}, &r); e != "" {
		t.Fatal(e)
	}
	if x := rotationsDone(t, s, tok); len(x) != 1 || x[0].Left != 0 {
		t.Fatalf("%+v", x)
	}
	d := s.App.Store.Data()
	if d.Globals["PW"].Value != "FAKE-new-one" || d.Projects["shop"].Overrides[""]["PG"].Value != "FAKE-new-one" || d.Projects["shop"].Overrides[""]["PW"].Value != "FAKE-differs" {
		t.Error("wrong values")
	}
	if e := ask(t, s, tok, "rotate", obj{"ID": r.ID, "Action": "undo"}, nil); e != "" {
		t.Fatal(e)
	}
	if x := rotationsDone(t, s, tok); len(x) != 0 || s.App.Store.Data().Globals["PW"].Value != "FAKE-old-one" {
		t.Errorf("undo: %+v", x)
	}
}

// Two windows are one too many: the older one must hear of it, and lose its rights.
func TestSecondStart(t *testing.T) {
	s, code := start(t)
	old := login(t, s, code)
	var now string
	s.reopen = func() error { now = s.newCode(); return nil }
	if w := post(s, "/api/again", "", `{"Code":"guess"}`, nil); w.Code != 403 || now != "" {
		t.Errorf("anyone can ask for a window: %d", w.Code)
	}
	if w := post(s, "/api/again", "", `{"Code":""}`, nil); w.Code != 403 {
		t.Errorf("an empty word: %d", w.Code)
	}
	if w := post(s, "/api/again", "", `{"Code":"`+s.again+`"}`, func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") }); w.Code != 403 {
		t.Errorf("from another site: %d", w.Code)
	}
	heard := make(chan int, 1)
	go func() { heard <- post(s, "/api/wait", old, `{"Seq":0}`, nil).Code }()
	time.Sleep(50 * time.Millisecond)
	if w := post(s, "/api/again", "", `{"Code":"`+s.again+`"}`, nil); w.Code != 200 || now == "" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w := post(s, "/api/state", old, "{}", nil); w.Code != 200 {
		t.Error("the old window stopped before there was a new one")
	}
	login(t, s, now)
	select {
	case c := <-heard:
		if c != 401 {
			t.Errorf("the old window heard %d", c)
		}
	case <-time.After(3 * time.Second):
		t.Error("the old window never heard of it")
	}
	if w := post(s, "/api/state", old, "{}", nil); w.Code != 401 {
		t.Error("the old window still works")
	}
}

func TestWaitDoesNotCountAsUse(t *testing.T) {
	s, code := start(t)
	tok := login(t, s, code)
	s.last = time.Time{}
	go s.changed()
	if w := post(s, "/api/wait", tok, `{"Seq":0}`, nil); w.Code != 200 || !s.last.IsZero() {
		t.Error("an open window alone would keep the vault open for ever")
	}
}

func TestTeamValues(t *testing.T) {
	s, code := start(t)
	tok := login(t, s, code)
	if e := ask(t, s, tok, "name", obj{"Name": "Asha"}, nil); e != "" {
		t.Fatal(e)
	}
	if e := ask(t, s, tok, "team-create", obj{"Dir": s.Here.Root}, nil); e != "" {
		t.Fatal(e)
	}
	q := obj{"Scope": "team", "Dir": s.Here.Root, "Key": "PW", "Value": "FAKE-one-value"}
	for range 2 {
		if e := ask(t, s, tok, "set", q, nil); e != "" {
			t.Fatal(e)
		}
		q["Value"] = "FAKE-two-value"
	}
	if e := ask(t, s, tok, "undo", q, nil); e != "" {
		t.Fatal(e)
	}
	var v struct{ Value string }
	if ask(t, s, tok, "reveal", q, &v); v.Value != "FAKE-one-value" {
		t.Errorf("%q", v.Value)
	}
	if e := ask(t, s, tok, "set", obj{"Scope": "team", "Dir": s.Here.Root, "Env": "nope", "Key": "PW", "Value": "x"}, nil); !strings.Contains(e, "no environment") {
		t.Errorf("%q", e)
	}
}
