package ui

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Abhishek-Punhani/onceenv/internal/project"
)

func files(t *testing.T, dir string, m map[string]string) {
	t.Helper()
	for n, v := range m {
		p := filepath.Join(dir, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

type looked struct {
	Dir   string
	Files []envFile
}

// A monorepo: every folder with a .env file becomes a part with its own values,
// and other people's folders stay out.
func TestImportMonorepo(t *testing.T) {
	s, code := start(t)
	tok := login(t, s, code)
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	other := t.TempDir()
	files(t, other, map[string]string{".env": "STOLEN=FAKE-other\n"})
	files(t, dir, map[string]string{".env": "LOG=info\nDB=FAKE-db\n", "apps/web/.env": "PORT=3000\nLOG=debug\n", "packages/web/.env.local": "A=FAKE-a\n", "apps/v1.2/.env": "V=FAKE-v\n",
		"apps/web/.env.production": "PORT=80\n", "node_modules/x/.env": "N=1\n", ".cache/.env": "C=1\n", "vendored/.git/HEAD": "x", "vendored/.env": "G=1\n", "own/onceenv.toml": "project = \"own\"\n", "own/.env": "O=1\n",
		"a/b/c/d/e/f/g/.env": "DEEP=1\n"})
	if err := os.Symlink(other, filepath.Join(dir, "apps", "link")); err != nil {
		t.Skip(err)
	}
	s.choose = func(context.Context) (string, error) { return dir, nil }
	var f looked
	if e := ask(t, s, tok, "folder", obj{}, &f); e != "" {
		t.Fatal(e)
	}
	var got, take []string
	for _, x := range f.Files {
		got = append(got, x.File)
		if x.Env == "" {
			take = append(take, x.File)
		}
		if x.New != (x.Service != "") {
			t.Errorf("%+v", x)
		}
	}
	slices.Sort(got)
	if g := strings.Join(got, " "); g != ".env apps/v1.2/.env apps/web/.env apps/web/.env.production packages/web/.env.local" {
		t.Fatalf("found %s", g)
	}
	if e := ask(t, s, tok, "import", obj{"Dir": dir, "Name": "mono", "Files": []string{"apps/link/.env"}}, nil); e == "" {
		t.Error("a folder behind a link was imported")
	}
	if e := ask(t, s, tok, "import", obj{"Dir": dir, "Name": "mono", "Files": take, "Delete": true}, nil); e != "" {
		t.Fatal(e)
	}
	for at, want := range map[string]string{"": "DB=FAKE-db LOG=info", "apps/web": "DB=FAKE-db LOG=debug PORT=3000", "packages/web": "A=FAKE-a DB=FAKE-db LOG=info", "apps/v1.2": "DB=FAKE-db LOG=info V=FAKE-v"} {
		c, err := project.Find(filepath.Join(dir, at))
		if err != nil {
			t.Fatal(err)
		}
		e, err := s.App.Resolve(c, nil, c.ServiceFor(filepath.Join(dir, at)))
		if err != nil {
			t.Fatal(err)
		}
		var l []string
		for k, v := range e.Vars {
			l = append(l, k+"="+v)
		}
		slices.Sort(l)
		if g := strings.Join(l, " "); g != want {
			t.Errorf("%q gets %s", at, g)
		}
	}
	if len(s.App.Store.Data().Globals) != 1 { // KEY, from start
		t.Error("a value of this project went to every project")
	}
	for f, there := range map[string]bool{".env": false, "apps/web/.env": false, "apps/web/.env.production": true, "node_modules/x/.env": true} {
		if _, err := os.Stat(filepath.Join(dir, f)); (err == nil) != there {
			t.Errorf("%s: %v", f, err)
		}
	}
	// Again: nothing is new, and nothing is added twice.
	files(t, dir, map[string]string{"apps/web/.env": "PORT=3001\n"})
	if e := ask(t, s, tok, "scan", obj{"Dir": dir}, &f); e != "" || slices.ContainsFunc(f.Files, func(x envFile) bool { return x.New }) {
		t.Errorf("%s %+v", e, f.Files)
	}
	var v struct{ Value string }
	if e := ask(t, s, tok, "import", obj{"Dir": dir, "Files": []string{"apps/web/.env"}}, nil); e != "" {
		t.Error(e)
	}
	if ask(t, s, tok, "value", obj{"Dir": dir, "Service": "web", "Key": "PORT"}, &v); v.Value != "3001" {
		t.Errorf("%q", v.Value)
	}
}

func TestAttackFolders(t *testing.T) {
	s, code := start(t)
	tok := login(t, s, code)
	root := s.Here.Root
	out := t.TempDir()
	os.MkdirAll(filepath.Join(root, "apps", "web"), 0o755)
	os.Symlink(out, filepath.Join(root, "leave"))
	for _, q := range []obj{{"Path": "../x"}, {"Path": "/etc"}, {"Path": "."}, {"Path": ""}, {"Path": "leave"}, {"Path": "nope"}, {"Path": "onceenv.toml"}, {"Path": "apps/web", "Name": "a]\n[env"}, {"Path": "apps/web", "Name": "a.env"}, {"Path": "apps/web", "Name": ""}} {
		if q["Name"] == nil {
			q["Name"] = "x"
		}
		q["Dir"] = root
		if e := ask(t, s, tok, "service-add", q, nil); e == "" {
			t.Errorf("accepted %v", q)
		}
	}
	if e := ask(t, s, tok, "service-add", obj{"Dir": root, "Name": "web", "Path": "apps/web"}, nil); e != "" {
		t.Fatal(e)
	}
	if e := ask(t, s, tok, "service-add", obj{"Dir": root, "Name": "web2", "Path": "apps/web/"}, nil); e == "" {
		t.Error("the same folder twice")
	}
	if e := ask(t, s, tok, "scan", obj{"Dir": out}, nil); e == "" {
		t.Error("the page looked into a folder that nobody chose")
	}
	// A cloned project that names a key does not get it, through "value" either.
	c, _ := s.project(&req{Dir: root})
	if _, err := c.Add("web", map[string]project.Need{"KEY": {}, "U": {Template: "x${KEY}"}}); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"KEY", "U", "NOPE"} {
		if e := ask(t, s, tok, "value", obj{"Dir": root, "Service": "web", "Key": k}, nil); e == "" {
			t.Errorf("%s came out without being allowed", k)
		}
	}
	if e := ask(t, s, tok, "allow", obj{"Dir": root, "Keys": []string{"KEY"}}, nil); e != "" {
		t.Fatal(e)
	}
	var v struct{ Value string }
	if ask(t, s, tok, "value", obj{"Dir": root, "Service": "web", "Key": "U"}, &v); v.Value != "xthe-secret-value" {
		t.Errorf("%q", v.Value)
	}
	// What was opened last is remembered, without its name in plain text.
	if ask(t, s, tok, "state", obj{"Dir": root}, nil); s.App.LastUsed([]string{root})[root].IsZero() {
		t.Error("not remembered")
	}
	b, err := os.ReadFile(filepath.Join(s.Home, "recent.json"))
	if err != nil || strings.Contains(string(b), filepath.Base(root)) {
		t.Errorf("%s %v", b, err)
	}
	for _, x := range []string{"null", "{", "[]"} {
		os.WriteFile(filepath.Join(s.Home, "recent.json"), []byte(x), 0o600)
		s.App.Touch(root)
		if s.App.LastUsed([]string{root})[root].IsZero() {
			t.Errorf("a damaged file (%s) stays damaged", x)
		}
	}
}
