package project

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Abhishek-Punhani/onceenv/internal/vault"
)

func TestParseDotenv(t *testing.T) {
	in := "\ufeff# comment\nA=1\nexport B = two words # note\nC='single $HOME \\n'\nD=\"line1\\nline2 \\\"q\\\" \\$x\"\n" +
		"E=\"-----BEGIN-----\nabc\n-----END-----\"\nF=\nG=pa$$word#notcomment\r\nH=a=b=c\nI=`back`  # c\nJ='x'"
	want := map[string]string{"A": "1", "B": "two words", "C": `single $HOME \n`, "D": "line1\nline2 \"q\" $x",
		"E": "-----BEGIN-----\nabc\n-----END-----", "F": "", "G": "pa$$word#notcomment", "H": "a=b=c", "I": "back", "J": "x"}
	ps, err := ParseDotenv(in)
	if err != nil || len(ps) != len(want) {
		t.Fatalf("%d pairs, %v", len(ps), err)
	}
	for _, p := range ps {
		if want[p.Key] != p.Value {
			t.Errorf("%s = %q, want %q", p.Key, p.Value, want[p.Key])
		}
	}
	for _, bad := range []string{"A=1\nsk_live_SECRETVALUE", "A=\"open sk_live_SECRETVALUE", "1A=sk_live_SECRETVALUE", "A='x' sk_live_SECRETVALUE"} {
		if _, err := ParseDotenv(bad); err == nil || strings.Contains(err.Error(), "SECRETVALUE") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func FuzzParseDotenv(f *testing.F) {
	f.Add("A=\"x\\")
	f.Add("A='\n'\nB=\"")
	f.Fuzz(func(t *testing.T, s string) { ParseDotenv(s) })
}

const sample = `# keep this comment
project = "shop"

[env]
API_KEY = {}   # and this one
PORT = { default = "3000" }
DB_USER = { inject = false }
DB_PASSWORD = { inject = false }
DATABASE_URL = { template = "postgres://${DB_USER}:${DB_PASSWORD|url}@localhost/shop" }

[services.api]
path = "services/api"
[services.api.env]
REDIS_URL = {}
`

func load(t *testing.T, s string) *Config {
	t.Helper()
	d, _ := filepath.EvalSymlinks(t.TempDir())
	os.MkdirAll(filepath.Join(d, "services/api/src"), 0o755)
	os.WriteFile(filepath.Join(d, ConfigName), []byte(s), 0o644)
	c, err := Find(filepath.Join(d, "services/api/src"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func data(globals map[string]string) *vault.Data {
	d := &vault.Data{Globals: map[string]*vault.Secret{}, Projects: map[string]*vault.Project{}}
	for k, v := range globals {
		d.Globals[k] = &vault.Secret{Value: v}
	}
	return d
}

func byName(t *testing.T, c *Config, d *vault.Data, svc string) map[string]Resolved {
	t.Helper()
	rs, err := Resolve(c, d, nil, svc)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]Resolved{}
	for _, r := range rs {
		m[r.Name] = r
	}
	return m
}

func TestResolve(t *testing.T) {
	c := load(t, sample)
	if c.ServiceFor(filepath.Join(c.Root, "services/api/src")) != "api" || c.ServiceFor(c.Root) != "" {
		t.Error("wrong service")
	}
	d := data(map[string]string{"API_KEY": "global-key", "DB_USER": "u", "DB_PASSWORD": "p@ss/w:rd", "UNRELATED": "must not appear", "REDIS_URL": "redis"})

	// A checkout that was never approved gets no values, whatever it asks for.
	for n, r := range byName(t, c, d, "api") {
		if n != "PORT" && (r.Value != "" || !r.NeedsApproval) {
			t.Errorf("%s was given out without approval", n)
		}
	}
	p := d.Project("shop")
	p.Approved[c.Root] = []string{"API_KEY", "DB_USER", "DB_PASSWORD", "REDIS_URL", "DATABASE_URL"}
	m := byName(t, c, d, "api")
	for n, want := range map[string]string{"API_KEY": "global-key", "PORT": "3000", "REDIS_URL": "redis", "DATABASE_URL": "postgres://u:p%40ss%2Fw%3Ard@localhost/shop"} { // onceenv:allow
		if m[n].Value != want {
			t.Errorf("%s = %q, want %q (%v)", n, m[n].Value, want, m[n].Err)
		}
	}
	if _, ok := m["UNRELATED"]; ok || m["DB_PASSWORD"].Inject {
		t.Error("gave out a key that was not asked for")
	}
	if _, ok := byName(t, c, d, "")["REDIS_URL"]; ok {
		t.Error("a service key leaked into the shared scope")
	}
	p.Overrides[""] = map[string]*vault.Secret{"API_KEY": {Value: "project-key"}}
	p.Overrides["api"] = map[string]*vault.Secret{"API_KEY": {Value: "service-key"}}
	if byName(t, c, d, "api")["API_KEY"].Value != "service-key" || byName(t, c, d, "")["API_KEY"].Value != "project-key" {
		t.Error("wrong override order")
	}
}

func TestTemplateErrors(t *testing.T) {
	c := load(t, "project=\"x\"\n[env]\nA={template=\"${B}\"}\nB={template=\"${A}\"}\nC={template=\"${NOPE}\"}\nD={template=\"${E}\"}\nE={}\nF={template=\"${\"}\n")
	for n, r := range byName(t, c, data(nil), "") {
		if n != "E" && r.Err == nil {
			t.Errorf("%s: no error", n)
		}
	}
}

func TestEditKeepsComments(t *testing.T) {
	c := load(t, sample)
	added, err := c.Add("", map[string]Need{"NEW": {Description: `say "hi" \ there`}, "API_KEY": {}})
	if err != nil || len(added) != 1 {
		t.Fatal(added, err)
	}
	if _, err := c.Add("api", map[string]Need{"API_ONLY": {}}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(c.Root, ConfigName))
	for _, want := range []string{"# keep this comment", "# and this one"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("lost %q", want)
		}
	}
	c2, err := Load(filepath.Join(c.Root, ConfigName))
	if err != nil || c2.Env["NEW"].Description != `say "hi" \ there` {
		t.Error(err)
	}
	if _, ok := c2.Services["api"].Env["API_ONLY"]; !ok {
		t.Error("wrong table")
	}
	if _, ok := c2.Env["API_ONLY"]; ok {
		t.Error("leaked into the shared table")
	}
}

func TestExampleHasNoValues(t *testing.T) {
	c := load(t, sample)
	w, _, err := c.WriteExamples(false)
	if err != nil || len(w) != 2 {
		t.Fatal(w, err)
	}
	b, _ := os.ReadFile(filepath.Join(c.Root, "services/api", ExampleName))
	for _, l := range strings.Split(string(b), "\n") {
		if l != "" && !strings.HasPrefix(l, "#") && !strings.HasSuffix(l, "=") {
			t.Errorf("a value in .env.example: %q", l)
		}
	}
	if !strings.Contains(string(b), "REDIS_URL=") || strings.Contains(string(b), "DB_PASSWORD=") {
		t.Errorf("wrong names:\n%s", b)
	}
	own := filepath.Join(c.Root, ExampleName)
	os.WriteFile(own, []byte("MINE=1\n"), 0o644)
	if _, skipped, _ := c.WriteExamples(false); len(skipped) != 1 {
		t.Error("overwrote a hand-written file")
	}
}

func TestBadConfigs(t *testing.T) {
	for _, s := range []string{`project="../x"`, "project=\"x\"\n[env]\n\"A B\"={}", "project=\"x\"\ntypo=1", "project=\"x\"\n[services.a]\npath=\"../../etc\"",
		"project=\"x\"\n[env]\nA={template=\"x\",default=\"y\"}", "project=\"x\"\n[env]\nA={form=\"B\"}"} {
		if _, err := parse(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestBuiltInPolicies(t *testing.T) {
	for n, tpl := range Templates {
		for k, p := range tpl.Policy {
			if err := p.Check(); err != nil {
				t.Errorf("%s: %v", n, err)
			}
			if len(p.Paths) == 0 {
				t.Errorf("%s: %s has no path limits", n, k)
			}
		}
	}
}
