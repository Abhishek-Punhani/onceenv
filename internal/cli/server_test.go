package cli

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Abhishek-Punhani/onceenv/internal/server"
)

// serve runs a real onceenv-server for the given owner.
func serve(t *testing.T, owner *user) (url, dir string) {
	_, fp := owner.id()
	dir = t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	url = "http://" + ln.Addr().String()
	s, err := server.New(&server.Config{PublicURL: url, DataDir: dir, Owners: []string{fp}})
	if err != nil {
		t.Fatal(err)
	}
	ts := &httptest.Server{Listener: ln, Config: &http.Server{Handler: s.Handler()}}
	ts.Start()
	t.Cleanup(func() { ts.Close(); s.Close() })
	return url, dir
}

func TestDeployedProgram(t *testing.T) {
	const db, fresh, other = "FAKE-db-value-1234567", "FAKE-db-value-7654321", "FAKE-other-value-999"
	a := newUser(t, "Asha")
	url, dir := serve(t, a)
	a.must("", "init", "--name", "shop")
	a.must("", "team", "create")
	a.must(db+"\n", "set", "DB_PASSWORD", "--team")
	a.must(other+"\n", "set", "OTHER", "--team")
	a.fails("no server yet", "", "server", "push")
	a.fails("must use https", "", "server", "set", "http://secrets.example.com")
	a.must("", "server", "set", url)
	a.fails("refused", "", "server", "push") // not there yet
	a.must("", "server", "push", "--create")

	token := filepath.Join(t.TempDir(), "token")
	a.fails("no value for", "", "machine", "add", "api", "--keys", "TYPO")
	a.fails("no value for", "", "machine", "add", "api", "--keys", "*")
	out := a.must("", "machine", "add", "api", "--keys", "DB_PASSWORD", "--out", token)
	b, err := os.ReadFile(token)
	if err != nil {
		t.Fatal(err)
	}
	secret := strings.TrimSpace(string(b))
	if fi, _ := os.Stat(token); fi.Mode().Perm() != 0o600 {
		t.Errorf("token mode %v", fi.Mode())
	}
	if strings.Contains(out, secret[:40]) || strings.Contains(a.everything(), secret[20:80]) {
		t.Error("the token is somewhere else too")
	}
	a.fails("already a member", "", "machine", "add", "api", "--keys", "OTHER")
	a.fails("exists", "", "machine", "add", "api2", "--keys", "OTHER", "--out", token)

	// The program's computer: no vault, no project.
	m := &user{t, filepath.Join(t.TempDir(), "none"), t.TempDir()}
	show := []string{"run", "--remote", "--", "sh", "-c", `echo "$DB_PASSWORD|$OTHER|"; env`}
	m.fails("no machine token", "", show...)
	for _, how := range [][2]string{{"ONCEENV_TOKEN_FILE", token}, {"ONCEENV_TOKEN", secret}} {
		t.Setenv("ONCEENV_TOKEN", "")
		t.Setenv("ONCEENV_TOKEN_FILE", "")
		t.Setenv(how[0], how[1])
		got := m.must("", show...)
		if !strings.HasPrefix(got, db+"||\n") {
			t.Errorf("%s: got %q", how[0], got[:min(80, len(got))])
		}
		if strings.Contains(got, "ONCEENV_TOKEN") || strings.Contains(got, "onceenv-machine1") {
			t.Errorf("%s: the program can see the token in its environment", how[0])
		}
	}
	t.Setenv("ONCEENV_TOKEN", "")
	t.Setenv("ONCEENV_TOKEN_FILE", token)
	if _, err := os.Stat(m.home); err == nil {
		t.Error("run --remote wrote to the home directory")
	}
	if code, _ := m.run("", "run", "--remote", "--", "sh", "-c", "exit 9"); code != 9 {
		t.Errorf("exit code %d", code)
	}
	if got := m.must("", "fetch"); got != `{"DB_PASSWORD":"`+db+`"}`+"\n" {
		t.Errorf("fetch gave %q", got)
	}

	// With onceenv.toml, its templates, defaults and names apply.
	toml, err := os.ReadFile(filepath.Join(a.dir, "onceenv.toml"))
	if err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(m.dir, "onceenv.toml")
	base := strings.Replace(string(toml), "[env]", "[env]\nDB_PASSWORD = { inject = false }\nPORT = { default = \"3000\" }\n"+
		"DATABASE_URL = { template = \"pg://app:${DB_PASSWORD}@db\" }", 1)
	os.WriteFile(conf, []byte(base), 0o600)
	if got := m.must("", "run", "--remote", "--", "sh", "-c", `echo "$DATABASE_URL|$PORT|$DB_PASSWORD"`); got != "pg://app:"+db+"@db|3000|\n" {
		t.Errorf("got %q", got)
	}
	os.WriteFile(conf, []byte(strings.Replace(base, "[env]", "[env]\nOTHER = {}", 1)), 0o600)
	m.fails("no value for OTHER", "", "run", "--remote", "--", "true")
	os.WriteFile(conf, []byte("project = \"x\"\n[env]\n"), 0o600)
	m.fails("another project", "", "run", "--remote", "--", "true")
	m.must("", "run", "--remote", "--no-config", "--", "true")
	os.Remove(conf)

	// A new value reaches the program after a push. A removed machine gets nothing.
	a.must(fresh+"\n", "set", "DB_PASSWORD", "--team")
	a.must("", "server", "push")
	if got := m.must("", show...); !strings.HasPrefix(got, fresh+"||\n") {
		t.Errorf("after the change: %q", got[:min(80, len(got))])
	}
	a.fails("a machine can only have", "", "member", "set", "api", "--role", "edit", "--keys", "DB_PASSWORD")
	if l := a.must("", "machine", "list"); !strings.Contains(l, "api") {
		t.Error("the machine is not listed")
	}
	if l := a.must("", "machine", "rm", "api"); !strings.Contains(l, "DB_PASSWORD") {
		t.Error("nobody is told to replace the key")
	}
	m.fails("refused", "", show...)

	filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error {
		if !d.IsDir() {
			b, _ := os.ReadFile(p)
			for _, s := range []string{db, fresh, other, secret, secret[30:90]} {
				if strings.Contains(string(b), s) {
					t.Errorf("%s on the server holds a secret", d.Name())
				}
			}
		}
		return nil
	})
}

func TestTwoPeopleOneServer(t *testing.T) {
	a, b := newUser(t, "Asha"), newUser(t, "Sam")
	url, _ := serve(t, a)
	a.must("", "init", "--name", "shop")
	a.must("", "team", "create")
	a.must("FAKE-1\n", "set", "K", "--team")
	a.knows(b, "Sam")
	a.must("", "member", "add", "Sam", "--role", "edit")
	a.must("", "server", "set", url)
	a.must("", "server", "push", "--create")

	c, err := os.ReadFile(filepath.Join(a.dir, "onceenv.toml"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(b.dir, "onceenv.toml"), c, 0o644)
	b.must("", "server", "pull")
	_, fp := a.id()
	b.must("", "team", "trust", "--fingerprint", fp)
	if got := b.must("", "get", "K", "--team"); got != "FAKE-1\n" {
		t.Errorf("got %q", got)
	}
	// Both change something.
	a.must("FAKE-2\n", "set", "K", "--team")
	a.must("", "server", "push")
	b.must("FAKE-3\n", "set", "L", "--team")
	b.fails("server pull", "", "server", "push")
	b.fails("--merge", "", "server", "pull")
	b.must("", "server", "pull", "--merge")
	b.must("", "server", "push")
	a.must("", "server", "pull")
	if got := a.must("", "get", "L", "--team") + a.must("", "get", "K", "--team"); got != "FAKE-3\nFAKE-2\n" {
		t.Errorf("after the merge: %q", got)
	}
}
