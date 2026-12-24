package cli

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/vault"
	"github.com/zalando/go-keyring"
)

func init() {
	keyring.MockInit()
	vault.SetScryptWorkFactorForTesting(10)
}

// user is one person on their own machine: a home and a checkout.
type user struct {
	t         *testing.T
	home, dir string
}

func newUser(t *testing.T, name string) *user {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	u := &user{t, filepath.Join(root, "home"), filepath.Join(root, "work", "shop")}
	os.MkdirAll(u.dir, 0o755)
	u.must("", "init", "--vault-only")
	u.must("", "id", "--name", name)
	return u
}

func (u *user) run(stdin string, args ...string) (int, string) {
	u.t.Helper()
	u.t.Setenv("ONCEENV_HOME", u.home)
	u.t.Chdir(u.dir)
	var b bytes.Buffer
	code := Main(args, strings.NewReader(stdin), &b, &b)
	return code, b.String()
}

func (u *user) must(stdin string, args ...string) string {
	u.t.Helper()
	code, out := u.run(stdin, args...)
	if code != 0 {
		u.t.Fatalf("onceenv %s: exit %d\n%s", strings.Join(args, " "), code, out)
	}
	return out
}

func (u *user) fails(want, stdin string, args ...string) {
	u.t.Helper()
	code, out := u.run(stdin, args...)
	if code == 0 || !strings.Contains(out, want) {
		u.t.Errorf("onceenv %s: exit %d, want a failure with %q\n%s", strings.Join(args, " "), code, want, out)
	}
}

func (u *user) id() (text, fp string) {
	for _, l := range strings.Split(u.must("", "id"), "\n") {
		if strings.HasPrefix(l, "onceenv-id1:") {
			text = l
		}
	}
	p, err := identity.Parse(text)
	if err != nil {
		u.t.Fatal(err)
	}
	return text, identity.Fingerprint(p.ID())
}

func (u *user) knows(o *user, name string) {
	text, fp := o.id()
	u.must(text, "contact", "add", "--name", name, "--fingerprint", fp)
}

// pull copies the project files, as git would.
func (u *user) pull(from *user) {
	for _, f := range []string{"onceenv.toml", "onceenv.team.json"} {
		b, err := os.ReadFile(filepath.Join(from.dir, f))
		if err != nil {
			u.t.Fatal(err)
		}
		os.WriteFile(filepath.Join(u.dir, f), b, 0o644)
	}
}

// everything returns all bytes of a user's home and checkout.
func (u *user) everything() string {
	var sb strings.Builder
	for _, d := range []string{u.home, u.dir} {
		filepath.WalkDir(d, func(p string, e os.DirEntry, _ error) error {
			if !e.IsDir() {
				b, _ := os.ReadFile(p)
				sb.Write(b)
			}
			return nil
		})
	}
	return sb.String()
}

const stripeKey = "sk_" + "live_FAKE0fake1FAKE2fake3FAKE" // in two parts, so that no scanner takes it for a real one

func TestSoloWorkflow(t *testing.T) {
	u := newUser(t, "Asha")
	u.must(stripeKey+"\n", "set", "STRIPE_SECRET_KEY")
	u.fails("shell history", "", "set", "A=secret-on-the-command-line")
	u.must("", "init", "--name", "shop")
	os.WriteFile(filepath.Join(u.dir, ".env"), []byte("STRIPE_SECRET_KEY="+stripeKey+"\nOPENAI_API_KEY=sk-fakefakefake\nPORT=3000\nMY_TOKEN='a $b c'\n"), 0o600)
	out := u.must("", "import", "--delete")
	for _, want := range []string{"already a global default", "global default", "this project"} {
		if !strings.Contains(out, want) {
			t.Errorf("import: missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, stripeKey) || strings.Contains(out, "sk-fake") {
		t.Error("import printed a value")
	}
	if _, err := os.Stat(filepath.Join(u.dir, ".env")); err == nil {
		t.Error(".env is still there")
	}
	got := u.must("", "run", "--", "sh", "-c", `echo "$STRIPE_SECRET_KEY|$PORT|$MY_TOKEN|$ONCEENV_PASSPHRASE"`)
	if got != stripeKey+"|3000|a $b c|\n" {
		t.Errorf("run gave %q", got)
	}
	if code, _ := u.run("", "run", "--", "sh", "-c", "exit 7"); code != 7 {
		t.Errorf("exit code %d", code)
	}
	for _, c := range []string{"list", "status"} {
		if s := u.must("", c); strings.Contains(s, stripeKey) {
			t.Errorf("%s printed a value", c)
		}
	}
	ex, _ := os.ReadFile(filepath.Join(u.dir, ".env.example"))
	if !strings.Contains(string(ex), "STRIPE_SECRET_KEY=\n") {
		t.Errorf(".env.example:\n%s", ex)
	}
	if strings.Contains(u.everything(), stripeKey) {
		t.Error("the value is on disk in plain text")
	}
	// The same project cloned again: values are remembered, but the new directory must be allowed.
	again := filepath.Join(filepath.Dir(u.dir), "shop2")
	os.MkdirAll(again, 0o755)
	b, _ := os.ReadFile(filepath.Join(u.dir, "onceenv.toml"))
	os.WriteFile(filepath.Join(again, "onceenv.toml"), b, 0o644)
	u.dir = again
	u.fails("not allowed for this directory", "", "run", "--", "env")
	u.must("", "allow", "--yes")
	if !strings.Contains(u.must("", "run", "--", "env"), stripeKey) {
		t.Error("the values were not remembered")
	}
}

func TestShareAndContacts(t *testing.T) {
	a, b, eve := newUser(t, "Asha"), newUser(t, "Ben"), newUser(t, "Eve")
	text, _ := b.id()
	_, eveFP := eve.id()
	a.fails("does not match", text, "contact", "add", "--name", "Ben", "--fingerprint", eveFP) // swapped in the chat
	a.fails("no terminal", text, "contact", "add", "--name", "Ben")
	a.knows(b, "Ben")
	a.must(stripeKey, "set", "KEY")
	out := a.must("", "share", "KEY", "--to", "Ben")
	blob := out[strings.Index(out, "onceenv-share1:"):]
	if strings.Contains(out, stripeKey) {
		t.Error("plain text in the share")
	}
	b.fails("not one of your verified contacts", blob, "receive")
	b.knows(a, "Asha")
	eve.fails("not encrypted to your key", blob, "receive")
	b.fails("", blob[:len(blob)-30], "receive")
	b.must(blob, "receive")
	if b.must("", "get", "KEY") != stripeKey+"\n" {
		t.Error("wrong value")
	}
}

func TestTeamWorkflow(t *testing.T) {
	owner, view, use := newUser(t, "Owner"), newUser(t, "Vera"), newUser(t, "Sam")
	owner.must("", "init", "--name", "shop")
	owner.must("", "add", "API_KEY")
	owner.must("", "team", "create")
	owner.must(stripeKey, "set", "API_KEY", "--team")

	var gotAuth string
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { gotAuth = r.Header.Get("Authorization") }))
	defer up.Close()
	owner.must("", "policy", "set", "API_KEY", "--host", strings.TrimPrefix(up.URL, "https://"), "--paths", "/v1/**", "--allow-private")
	owner.fails("--any-path", "", "policy", "set", "API_KEY", "--host", "a.test")
	owner.knows(view, "Vera")
	owner.knows(use, "Sam")
	owner.must("", "member", "add", "Vera", "--role", "view")
	owner.must("", "member", "add", "Sam", "--role", "use", "--keys", "API_KEY", "--expires", "1h")
	owner.fails("only for the use role", "", "member", "set", "Vera", "--role", "view", "--expires", "1h")
	// Leaving out --keys must not turn access to one key into access to all.
	owner.fails("limited to API_KEY", "", "member", "set", "Sam", "--role", "use")
	owner.fails("limited to API_KEY", "", "member", "set", "Sam", "--role", "view")
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	owner.must("", "broker", "set", addr)

	_, ownerFP := owner.id()
	for _, u := range []*user{view, use} {
		u.pull(owner)
		u.fails("team trust", "", "run", "--", "env")
		_, wrong := u.id()
		u.fails("not the fingerprint", "", "team", "trust", "--fingerprint", wrong)
		u.must("", "team", "trust", "--fingerprint", ownerFP)
		u.must("", "allow", "--yes")
	}
	if !strings.Contains(view.must("", "run", "--", "env"), "API_KEY="+stripeKey) {
		t.Error("the viewer did not get the value")
	}
	view.fails("needs edit", "evil", "set", "API_KEY", "--team")
	use.fails("your role does not include this value", "", "get", "API_KEY", "--team")
	use.fails("needs edit", "evil", "set", "API_KEY", "--team")
	env := use.must("", "run", "--", "env")
	if strings.Contains(env, stripeKey) || !strings.Contains(env, "API_KEY=onceenvUseOnly") {
		t.Errorf("use-only environment:\n%s", env)
	}
	if strings.Contains(use.everything(), stripeKey) {
		t.Error("the value is in the use-only member's files")
	}
	_ = gotAuth

	// Removal: the old viewer cannot read the new file, and an old file is refused.
	before, _ := os.ReadFile(filepath.Join(owner.dir, "onceenv.team.json"))
	out := owner.must("", "member", "rm", "Vera")
	if !strings.Contains(out, "revoke the old one") {
		t.Errorf("no rotation advice:\n%s", out)
	}
	if !strings.Contains(owner.must("", "team", "status"), "ROTATE") {
		t.Error("status does not ask for rotation")
	}
	view.pull(owner)
	view.fails("no value for API_KEY", "", "run", "--", "env")
	use.pull(owner)
	use.must("", "team", "status")
	os.WriteFile(filepath.Join(use.dir, "onceenv.team.json"), before, 0o644)
	use.fails("older than", "", "team", "status")
	// Pointing the project at another team is refused too.
	eve := newUser(t, "Owner")
	eve.must("", "init", "--name", "shop")
	eve.must("", "team", "create")
	use.pull(eve)
	use.fails("different team", "", "team", "status")
}

func TestBackupRestore(t *testing.T) {
	u := newUser(t, "Asha")
	u.must(stripeKey, "set", "KEY")
	pf := filepath.Join(t.TempDir(), "pw")
	os.WriteFile(pf, []byte("backup passphrase\n"), 0o600)
	t.Setenv("ONCEENV_BACKUP_PASSPHRASE_FILE", pf)
	f := filepath.Join(t.TempDir(), "b.age")
	u.must("", "backup", f)
	_, fp := u.id()
	b, _ := os.ReadFile(f)
	if strings.Contains(string(b), stripeKey) {
		t.Error("plain text in the backup")
	}
	n := &user{t, filepath.Join(t.TempDir(), "new"), u.dir} // a new machine
	n.must("", "restore", f)
	if _, fp2 := n.id(); fp2 != fp || n.must("", "get", "KEY") != stripeKey+"\n" {
		t.Error("the restored vault differs")
	}
	os.WriteFile(pf, []byte("wrong passphrase"), 0o600)
	n.fails("wrong passphrase", "", "restore", f)
	n.must("", "get", "KEY")
}

func build(t *testing.T) string {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "onceenv")
	if out, err := exec.Command("go", "build", "-o", exe, "github.com/Abhishek-Punhani/onceenv/cmd/onceenv").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return exe
}

// The hook with the real binary, real git and a passphrase vault.
func TestHookWithRealGit(t *testing.T) {
	exe := build(t)
	root, _ := filepath.EvalSymlinks(t.TempDir())
	repo := filepath.Join(root, "my repo") // with a space
	os.MkdirAll(repo, 0o755)
	base := []string{"HOME=" + root, "PATH=" + filepath.Dir(exe) + ":" + os.Getenv("PATH"), "ONCEENV_HOME=" + filepath.Join(root, "h"), "ONCEENV_PASSPHRASE=correct horse",
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t"}
	cmd := func(env []string, stdin, name string, args ...string) (string, error) {
		c := exec.Command(name, args...)
		c.Dir, c.Env, c.Stdin = repo, env, strings.NewReader(stdin)
		b, err := c.CombinedOutput()
		return string(b), err
	}
	must := func(stdin, name string, args ...string) {
		t.Helper()
		if out, err := cmd(base, stdin, name, args...); err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
	}
	write := func(f, s string) { os.WriteFile(filepath.Join(repo, f), []byte(s), 0o644) }
	commit := func(env []string, want string) {
		t.Helper()
		must("", "git", "add", "-A")
		out, err := cmd(env, "", "git", "commit", "-qm", "x")
		if (err == nil) != (want == "") || !strings.Contains(out, want) {
			t.Errorf("commit: err=%v, want %q in\n%s", err, want, out)
		}
		if strings.Contains(out, "zebra-violin") || strings.Contains(out, "ghp_0123") {
			t.Errorf("the hook printed a secret:\n%s", out)
		}
	}
	must("", "git", "init", "-q")
	write(".git/hooks/pre-commit", "#!/bin/sh\necho mine ran\nexit 0\n")
	os.Chmod(filepath.Join(repo, ".git/hooks/pre-commit"), 0o755)
	must("", exe, "init", "--passphrase", "--name", "r")
	must("zebra-violin-9921-harbor", exe, "set", "ODD_KEY") // matches no known token pattern
	must("", exe, "hook", "install")
	must("", exe, "hook", "install") // twice is fine
	h, _ := os.ReadFile(filepath.Join(repo, ".git/hooks/pre-commit"))
	if strings.Count(string(h), hookMark) != 1 || !strings.Contains(string(h), "mine ran") {
		t.Errorf("hook:\n%s", h)
	}
	write("ok.txt", "fine\n")
	commit(base, "")
	write("a.js", "\nconst k = 'zebra-violin-9921-harbor'\n")
	commit(base, "a.js:2: contains the value of ODD_KEY")
	// It checks what is staged, not the file on disk.
	must("", "git", "add", "-A")
	write("a.js", "clean now\n")
	if out, err := cmd(base, "", "git", "commit", "-qm", "x"); err == nil {
		t.Errorf("checked the working tree, not the index:\n%s", out)
	}
	commit(base, "")
	write("b.js", "ghp_"+strings.Repeat("0123456789", 4)+"\n")
	commit(base, "GitHub token")
	write("b.js", "ghp_"+strings.Repeat("0123456789", 4)+" // onceenv:allow\n")
	commit(base, "")
	write("sub dir é.txt", "x zebra-violin-9921-harbor // onceenv:allow\n") // the mark does not cover a real value
	commit(base, "contains the value of ODD_KEY")
	os.Remove(filepath.Join(repo, "sub dir é.txt"))
	write(".env", "A=1\n")
	commit(base, ".env file should not be committed")
	os.Remove(filepath.Join(repo, ".env"))
	write(".env.example", "A=\n")
	commit(base, "")
	// A locked vault stops the commit; it does not skip the check silently.
	write("c.txt", "c\n")
	locked := append([]string{}, base...)
	for i, e := range locked {
		if strings.HasPrefix(e, "ONCEENV_PASSPHRASE=") {
			locked[i] = "ONCEENV_PASSPHRASE=wrong"
		}
	}
	commit(locked, "were not checked")
	must("", exe, "hook", "uninstall")
	h, _ = os.ReadFile(filepath.Join(repo, ".git/hooks/pre-commit"))
	if strings.Contains(string(h), "onceenv") || !strings.Contains(string(h), "mine ran") {
		t.Errorf("after uninstall:\n%s", h)
	}
}

const hookMark = "# >>> onceenv >>>"

// The real binary as broker, and a real curl as the teammate's app.
func TestBrokerWithRealProcesses(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("needs curl")
	}
	exe := build(t)
	mk := func(name string) (func(stdin string, args ...string) (string, error), string, []string) {
		root, _ := filepath.EvalSymlinks(t.TempDir())
		os.MkdirAll(filepath.Join(root, "w"), 0o755)
		env := append(os.Environ(), "ONCEENV_HOME="+filepath.Join(root, "h"), "ONCEENV_PASSPHRASE=correct horse")
		f := func(stdin string, args ...string) (string, error) {
			c := exec.Command(exe, args...)
			c.Dir, c.Env, c.Stdin = filepath.Join(root, "w"), env, strings.NewReader(stdin)
			b, err := c.CombinedOutput()
			return string(b), err
		}
		if out, err := f("", "init", "--passphrase", "--name", "shop"); err != nil {
			t.Fatal(out)
		}
		f("", "id", "--name", name)
		return f, filepath.Join(root, "w"), env
	}
	owner, od, oenv := mk("Owner")
	sam, sd, _ := mk("Sam")
	do := func(f func(string, ...string) (string, error), stdin string, args ...string) string {
		t.Helper()
		out, err := f(stdin, args...)
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return out
	}
	ident := func(f func(string, ...string) (string, error)) (string, string) {
		out := do(f, "", "id")
		s := strings.TrimSpace(out[strings.Index(out, "onceenv-id1:"):])
		p, _ := identity.Parse(s)
		return s, identity.Fingerprint(p.ID())
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	do(owner, "", "add", "GITHUB_TOKEN")
	do(owner, "", "team", "create")
	do(owner, "ghp_THIS_IS_A_FAKE_VALUE_0000", "set", "GITHUB_TOKEN", "--team")
	do(owner, "", "policy", "set", "GITHUB_TOKEN", "--host", "api.github.com", "--paths", "/zen")
	do(owner, "", "broker", "set", addr)
	st, sfp := ident(sam)
	do(owner, st, "contact", "add", "--name", "Sam", "--fingerprint", sfp)
	do(owner, "", "member", "add", "Sam", "--role", "use")
	for _, f := range []string{"onceenv.toml", "onceenv.team.json"} {
		b, _ := os.ReadFile(filepath.Join(od, f))
		os.WriteFile(filepath.Join(sd, f), b, 0o644)
	}
	_, ofp := ident(owner)
	do(sam, "", "team", "trust", "--fingerprint", ofp)
	do(sam, "", "allow", "--yes")
	b := exec.Command(exe, "broker", "serve")
	b.Dir, b.Env = od, oenv
	b.Stderr = io.Discard
	if err := b.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { b.Process.Signal(os.Interrupt); b.Wait() }()
	for range 100 {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	// The refused path never leaves the broker, so this works without internet.
	out := do(sam, "", "run", "--", "sh", "-c", `curl -sS -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user/keys; env`)
	if !strings.Contains(out, "does not include GET /user/keys") {
		t.Errorf("curl did not reach the broker:\n%s", out)
	}
	if strings.Contains(out, "FAKE_VALUE") {
		t.Error("the key reached the teammate")
	}
	lg := do(owner, "", "broker", "log")
	if !strings.Contains(lg, "Sam") || !strings.Contains(lg, "refused") || strings.Contains(lg, "FAKE_VALUE") {
		t.Errorf("log:\n%s", lg)
	}
}

func TestHelpCoversEveryCommand(t *testing.T) {
	seen := map[string]bool{}
	for _, g := range groups {
		for _, n := range g.names {
			seen[n] = true
		}
	}
	for n := range commands {
		if !seen[n] {
			t.Errorf("%s is missing from the help", n)
		}
		var b bytes.Buffer
		if code := Main([]string{"help", n}, strings.NewReader(""), &b, &b); code != 0 || !strings.Contains(b.String(), n) {
			t.Errorf("help %s: %d %s", n, code, b.String())
		}
	}
}
