package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/agent"
	"github.com/Abhishek-Punhani/onceenv/internal/app"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
	"github.com/Abhishek-Punhani/onceenv/internal/testkit"
)

// pretend answers kubectl from fake clusters, chosen by --context, and starts the
// real agent when its Deployment is applied.
func pretend(t *testing.T, clusters map[string]*testkit.Kube) {
	old := runKubectl
	t.Cleanup(func() { runKubectl = old })
	stops := map[string]func(){}
	start := func(name string) {
		if stops[name] != nil {
			stops[name]()
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		a := &agent.Agent{Kube: &agent.Kube{URL: clusters[name].URL, Token: func() (string, error) { return "t", nil }, HTTP: http.DefaultClient},
			Namespace: "onceenv", Resync: 200 * time.Millisecond, Log: log.New(io.Discard, "", 0)}
		go func() { a.Run(ctx); close(done) }()
		stops[name] = func() { cancel(); <-done }
	}
	t.Cleanup(func() {
		for _, s := range stops {
			if s != nil {
				s()
			}
		}
	})
	runKubectl = func(in []byte, args []string) ([]byte, error) {
		if len(args) < 3 || args[0] != "--context" {
			return nil, fmt.Errorf("no context in %v", args)
		}
		name := args[1]
		k := clusters[name]
		switch a := args[2:]; {
		case a[0] == "apply":
			var l struct{ Items []map[string]any }
			if err := json.Unmarshal(in, &l); err != nil {
				return nil, err
			}
			run := false
			for _, o := range l.Items {
				m := o["metadata"].(map[string]any)
				kind := map[string]string{"Secret": "/api/v1/namespaces/%s/secrets/", "ConfigMap": "/api/v1/namespaces/%s/configmaps/", "Deployment": "/apis/apps/v1/namespaces/%s/deployments/"}[o["kind"].(string)]
				if kind == "" {
					continue
				}
				p := fmt.Sprintf(kind, m["namespace"]) + m["name"].(string)
				if o["kind"] == "Secret" && k.Get(p) != nil {
					continue // apply keeps the data that it did not set
				}
				k.Set(p, o)
				run = run || o["kind"] == "Deployment"
			}
			if run && stops[name] == nil {
				start(name)
			}
			return nil, nil
		case a[0] == "-n" && a[2] == "get" && a[3] == "deployment":
			o := k.Get("/apis/apps/v1/namespaces/" + a[1] + "/deployments/" + a[4])
			if o == nil {
				return nil, nil // --ignore-not-found
			}
			return json.Marshal(o)
		case a[0] == "-n" && a[2] == "get":
			o := k.Get("/api/v1/namespaces/" + a[1] + "/secrets/" + a[4])
			if o == nil {
				return nil, fmt.Errorf("kubectl: not found")
			}
			if a[6] == "json" {
				return json.Marshal(o)
			}
			d, _ := o["data"].(map[string]any)
			s, _ := d["public"].(string)
			return []byte(s), nil
		case a[0] == "-n" && a[2] == "delete":
			if a[1] != "onceenv" && a[4] != "onceenv-agent-onceenv" {
				t.Errorf("this may delete the rights of another agent: %v", a)
			}
			return nil, nil
		case a[0] == "-n" && a[2] == "scale": // to nothing
			stops[name]()
			stops[name] = nil
			return nil, nil
		case a[0] == "-n" && a[2] == "rollout":
			start(name)
			return nil, nil
		}
		return nil, fmt.Errorf("unexpected kubectl %v", args)
	}
}

func value(k *testkit.Kube, ns, secret, key string) string {
	d, _ := k.Get("/api/v1/namespaces/" + ns + "/secrets/" + secret)["data"].(map[string]any)
	b, _ := base64.StdEncoding.DecodeString(fmt.Sprint(d[key]))
	return string(b)
}

func TestClusters(t *testing.T) {
	const local, one, two = "FAKE-local-value-1", "FAKE-prod-value-1", "FAKE-prod-value-2"
	a, b := newUser(t, "Asha"), newUser(t, "Ben")
	_, fp := a.id()
	hub := testkit.Start(t, fp)
	t.Setenv(remote.EnvCAFile, hub.CAFile)
	eu, us := testkit.StartKube(t), testkit.StartKube(t)
	pretend(t, map[string]*testkit.Kube{"k-eu": eu, "k-us": us})
	is := func(k *testkit.Kube, key, want string) {
		t.Helper()
		if got := value(k, "shop", "app", key); got != want {
			t.Fatalf("%s is %q, want %q", key, got, want)
		}
	}

	a.must("", "init", "--name", "shop")
	a.must(local+"\n", "set", "DB_URL")
	a.must("", "server", "set", hub.URL)
	a.fails("no environment", "", "team", "status", "--env", "prod")
	a.fails("name", "", "env", "create", "../x")
	a.must("", "env", "create", "prod")
	a.must("", "server", "push", "--create", "--env", "prod")
	if g, _ := os.ReadFile(filepath.Join(a.dir, ".gitignore")); !strings.Contains(string(g), "/onceenv.team.prod.json") {
		t.Error("the file with production names may end up in git")
	}

	// Production never borrows a value from this computer.
	toml := filepath.Join(a.dir, "onceenv.toml")
	c, _ := os.ReadFile(toml)
	os.WriteFile(toml, []byte(strings.Replace(string(c), "[env]", "[env]\nDB_URL = {}", 1)), 0o600)
	a.must("", "allow", "--yes")
	if got := a.must("", "run", "--", "sh", "-c", "echo $DB_URL"); got != local+"\n" {
		t.Errorf("without --env: %q", got)
	}
	a.must("", "allow", "--yes", "--env", "prod")
	a.fails("DB_URL", "", "run", "--env", "prod", "--", "true")
	a.must(one+"\n", "set", "DB_URL", "--env", "prod")
	if got := a.must("", "run", "--env", "prod", "--", "sh", "-c", "echo $DB_URL"); got != one+"\n" {
		t.Errorf("with --env: %q", got)
	}
	if got := a.must("", "get", "DB_URL"); got != local+"\n" {
		t.Errorf("the local value is now %q", got)
	}

	add := func(name, connect string, more ...string) string {
		t.Helper()
		return a.must("", append([]string{"cluster", "add", name, "--context", "k-" + name, "--namespaces", "shop", "--image", "x", "--env", "prod", "--connect", connect}, more...)...)
	}
	a.fails("own key", "", "cluster", "add", "eu", "--context", "k-eu", "--namespaces", "onceenv", "--image", "x", "--env", "prod")
	a.fails("own key", "", "cluster", "manifest", "--namespaces", "shop,onceenv", "--image", "x")
	add("eu", hub.Connect[remote.Wire])
	add("us", hub.Connect[remote.GRPC])
	for _, n := range []string{"eu", "us"} {
		if out := a.must("", "target", "set", n, "--cluster", n, "--namespace", "shop", "--secret", "app", "--keys", "DB_URL", "--env", "prod"); !strings.Contains(out, n+" has this change") {
			t.Errorf("not confirmed: %s", out)
		}
	}
	// When a command returns, the clusters have it.
	is(eu, "DB_URL", one)
	is(us, "DB_URL", one)
	out := a.must(two+"\n", "set", "DB_URL", "--env", "prod", "--first", "eu")
	is(eu, "DB_URL", two)
	is(us, "DB_URL", one)
	if !strings.Contains(out, "Replaces version 1, set by Asha") || !strings.Contains(out, "us waits") && !strings.Contains(out, "waits: DB_URL") {
		t.Errorf("%s", out)
	}
	if s := a.must("", "cluster", "status", "--env", "prod"); !strings.Contains(s, "waiting") || !strings.Contains(s, "up to date") {
		t.Errorf("%s", s)
	}
	a.must("", "release", "DB_URL", "--env", "prod")
	is(us, "DB_URL", two)
	a.must("", "undo", "DB_URL", "--env", "prod")
	is(eu, "DB_URL", one)
	is(us, "DB_URL", one)
	a.fails("no earlier version", "", "undo", "DB_URL", "--env", "prod", "--to", "9")

	// A Secret that is already there can be taken in.
	eu.Set("/api/v1/namespaces/shop/secrets/old", map[string]any{"metadata": map[string]any{"name": "old"}, "type": "Opaque", "data": map[string]any{"api-key": "RkFLRS1vbGQ="}})
	a.must("", "target", "import", "old", "--context", "k-eu", "--cluster", "eu", "--namespace", "shop", "--secret", "old", "--env", "prod")
	if v := a.must("", "get", "API_KEY", "--env", "prod"); v != "FAKE-old\n" || value(eu, "shop", "old", "api-key") != "FAKE-old" {
		t.Errorf("imported %q", v)
	}

	// A target that fails makes its own command fail, and not later ones about other things.
	us.Set("/api/v1/namespaces/shop/secrets/theirs", map[string]any{"metadata": map[string]any{"name": "theirs"}, "type": "Opaque"})
	a.fails("could not use it", "", "target", "set", "theirs", "--cluster", "us", "--namespace", "shop", "--secret", "theirs", "--keys", "API_KEY", "--env", "prod")
	if out := a.must(one+"\n", "set", "DB_URL", "--env", "prod"); !strings.Contains(out, "theirs still fails") {
		t.Errorf("%s", out)
	}
	a.fails("could not use it", "FAKE-y\n", "set", "API_KEY", "--env", "prod")
	a.must("", "target", "rm", "theirs", "--env", "prod")

	// Another person, added and removed: removal is done when the clusters know.
	a.knows(b, "Ben")
	a.must("", "member", "add", "Ben", "--role", "owner", "--env", "prod")
	if s := a.must("", "team", "status", "--env", "prod"); !strings.Contains(s, "Ben") {
		t.Errorf("a second owner is not shown: %s", s)
	}
	a.must("", "member", "rm", "Ben", "--env", "prod")
	a.must("", "member", "add", "Ben", "--role", "edit", "--env", "prod")
	if out := a.must("", "member", "rm", "Ben", "--env", "prod"); !strings.Contains(out, "eu has this change") || !strings.Contains(out, "DB_URL") {
		t.Errorf("%s", out)
	}

	// The cluster is built anew: its key is gone.
	const st = "/api/v1/namespaces/onceenv/secrets/onceenv-agent"
	us.Set(st, map[string]any{"metadata": map[string]any{"name": "onceenv-agent"}})
	runKubectl(nil, []string{"--context", "k-us", "-n", "onceenv", "rollout"})
	a.fails("--replace", "", "cluster", "add", "us", "--context", "k-us", "--namespaces", "shop", "--image", "x", "--env", "prod", "--connect", hub.Connect[remote.HTTPS])
	add("us", hub.Connect[remote.HTTPS], "--replace")
	a.must(two+"\n", "set", "DB_URL", "--env", "prod")
	is(us, "DB_URL", two)

	a.must("", "target", "rm", "eu", "--env", "prod")
	for range 50 { // the report may come before the deletion
		if eu.Get("/api/v1/namespaces/shop/secrets/app") == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if eu.Get("/api/v1/namespaces/shop/secrets/app") != nil {
		t.Error("the Secret of a removed target is still there")
	}
	if out := a.must("", "cluster", "rm", "us", "--uninstall", "--context", "k-us", "--env", "prod"); !strings.Contains(out, "DB_URL") || !strings.Contains(out, "Deleted the agent") {
		t.Error("nobody is told what the cluster had")
	}
	is(us, "DB_URL", two)
	a.fails("no member", "", "cluster", "rm", "us", "--env", "prod")

	// The hub is down: a change fails whole, and says so.
	hub.Down()
	a.fails("cannot be reached", one+"\n", "set", "DB_URL", "--env", "prod")
	if got := a.must("", "get", "DB_URL", "--env", "prod"); got != two+"\n" {
		t.Errorf("a change that was not accepted stays here: %q", got)
	}
}

// An agent that Helm or git installed is only registered. Its rights are read
// from what is there, and it is left to Helm to change or delete it.
func TestInstalledAgent(t *testing.T) {
	a := newUser(t, "Asha")
	_, fp := a.id()
	hub := testkit.Start(t, fp)
	t.Setenv(remote.EnvCAFile, hub.CAFile)
	k := testkit.StartKube(t)
	pretend(t, map[string]*testkit.Kube{"k": k})
	a.must("", "init", "--name", "shop")
	a.must("", "server", "set", hub.URL)
	a.must("", "env", "create", "prod")
	a.must("", "server", "push", "--create", "--env", "prod")
	a.fails("install the chart first", "", "cluster", "add", "eu", "--installed", "--env", "prod", "--context", "k")

	m := a.must("", "cluster", "manifest", "--namespaces", "shop,api", "--image", "x")
	if _, err := runKubectl([]byte(m), []string{"--context", "k", "apply", "-f", "-"}); err != nil {
		t.Fatal(err)
	}
	const path = "/apis/apps/v1/namespaces/onceenv/deployments/onceenv-agent"
	d := k.Get(path)
	d["metadata"].(map[string]any)["labels"] = map[string]any{"app.kubernetes.io/managed-by": "Helm", "app.kubernetes.io/instance": "rel"}
	k.Set(path, d)
	a.fails("come from what is installed", "", "cluster", "add", "eu", "--installed", "--namespaces", "other", "--env", "prod", "--context", "k")
	a.fails("helm upgrade rel", "", "cluster", "add", "eu", "--namespaces", "shop", "--image", "x", "--env", "prod", "--context", "k")
	a.must("", "cluster", "add", "eu", "--installed", "--env", "prod", "--context", "k")
	a.must("FAKE-value\n", "set", "DB_URL", "--env", "prod")
	a.must("", "target", "set", "app", "--env", "prod", "--cluster", "eu", "--namespace", "api", "--secret", "app", "--keys", "DB_URL")
	if got := value(k, "api", "app", "DB_URL"); got != "FAKE-value" {
		t.Errorf("the cluster has %q", got)
	}
	a.fails("may not write", "", "target", "set", "no", "--env", "prod", "--cluster", "eu", "--namespace", "elsewhere", "--secret", "app", "--keys", "DB_URL")
	if out := a.must("", "cluster", "rm", "eu", "--uninstall", "--env", "prod", "--context", "k"); !strings.Contains(out, "helm uninstall rel -n onceenv") {
		t.Errorf("no word about Helm: %s", out)
	}
}

// Replacing a value everywhere, with two clusters: one goes first, and one is
// dead for a while.
func TestRotateClusters(t *testing.T) {
	const old, next, third = "FAKE-old-password", "FAKE-new-password", "FAKE-third-password"
	was := app.ConfirmWithin
	app.ConfirmWithin = 4 * time.Second
	t.Cleanup(func() { app.ConfirmWithin = was })
	a := newUser(t, "Asha")
	_, fp := a.id()
	hub := testkit.Start(t, fp)
	t.Setenv(remote.EnvCAFile, hub.CAFile)
	eu, us := testkit.StartKube(t), testkit.StartKube(t)
	pretend(t, map[string]*testkit.Kube{"k-eu": eu, "k-us": us})
	both := func(wantEU, wantUS string) {
		t.Helper()
		if e, u := value(eu, "shop", "app", "URL"), value(us, "shop", "app", "URL"); e != "pg://"+wantEU || u != "pg://"+wantUS {
			t.Fatalf("eu has %q and us has %q", e, u)
		}
	}
	a.must("", "init", "--name", "shop")
	a.must("", "add", "DB_PASSWORD")
	a.must("", "allow", "--yes")
	a.must("", "server", "set", hub.URL)
	a.must("", "env", "create", "prod")
	a.must("", "server", "push", "--create", "--env", "prod")
	a.must(old+"\n", "set", "DB_PASSWORD")
	a.must(old+"\n", "set", "DB_PASSWORD", "--env", "prod")
	a.must("", "set", "URL", "--env", "prod", "--template", "pg://${DB_PASSWORD}")
	for _, n := range []string{"eu", "us"} {
		a.must("", "cluster", "add", n, "--context", "k-"+n, "--namespaces", "shop", "--image", "x", "--env", "prod")
		a.must("", "target", "set", n, "--env", "prod", "--cluster", n, "--namespace", "shop", "--secret", "app", "--keys", "URL") // only the built one
	}
	both(old, old)

	out := a.must(next+"\n", "rotate", "DB_PASSWORD", "--yes", "--first", "us")
	if !strings.Contains(out, "us has it") || strings.Contains(out, old) || strings.Contains(out, next) {
		t.Fatalf("%s", out)
	}
	both(old, next)
	a.fails("keep the old one on", "", "rotate", "DB_PASSWORD", "--done")
	a.must("", "rotate", "DB_PASSWORD", "--continue")
	both(next, next)
	if got := a.must("", "get", "DB_PASSWORD"); got != next+"\n" {
		t.Errorf("here: %q", got)
	}
	a.must("", "rotate", "DB_PASSWORD", "--done")

	runKubectl(nil, []string{"--context", "k-us", "-n", "onceenv", "scale"})
	a.fails("keep the old key on", third+"\n", "rotate", "DB_PASSWORD", "--yes")
	both(third, next)
	if out := a.must("", "rotate"); !strings.Contains(out, "eu has it") || !strings.Contains(out, "us: URL has version 2, not 3") {
		t.Errorf("which cluster is missing? %s", out)
	}
	a.fails("keep the old one on", "", "rotate", "DB_PASSWORD", "--done")
	a.fails("is being replaced already", "", "rotate", "DB_PASSWORD")
	runKubectl(nil, []string{"--context", "k-us", "-n", "onceenv", "rollout"})
	a.must("", "rotate", "DB_PASSWORD", "--continue")
	both(third, third)
	a.must("", "rotate", "DB_PASSWORD", "--undo")
	both(next, next)
	if out := a.must("", "rotate"); !strings.Contains(out, "Nothing is being replaced") {
		t.Error(out)
	}

	// The hub is down: what is here changes, the rest waits, and nothing is lost.
	hub.Down()
	a.fails("keep the old key on", third+"\n", "rotate", "DB_PASSWORD", "--yes")
	both(next, next)
	a.fails("keep the old one on", "", "rotate", "DB_PASSWORD", "--done")
	hub.Up()
	app.ConfirmWithin = 40 * time.Second // the agents were cut off, and ask again after a pause that grows
	a.must("", "rotate", "DB_PASSWORD", "--continue")
	both(third, third)
}

func TestValuesFromValues(t *testing.T) {
	a := newUser(t, "Asha")
	a.must("", "init", "--name", "shop")
	a.must("FAKE p/w\n", "set", "DB_PASSWORD")
	a.must("", "set", "DATABASE_URL", "--template", "pg://u:${DB_PASSWORD|url}@db")
	a.fails("uses no other value", "", "set", "X", "--template", "plain")
	a.must("", "add", "DATABASE_URL")
	a.must("", "allow", "--yes")
	if got := a.must("", "run", "--", "sh", "-c", "echo $DATABASE_URL"); got != "pg://u:FAKE%20p%2Fw@db\n" { // onceenv:allow
		t.Errorf("got %q", got)
	}
	if got := a.must("", "get", "DATABASE_URL"); got != "pg://u:FAKE%20p%2Fw@db\n" { // onceenv:allow
		t.Errorf("got %q", got)
	}
	os.WriteFile(filepath.Join(a.dir, "app.conf"), []byte("db = \"${DATABASE_URL}\"\n"), 0o600)
	if got := a.must("", "render", "app.conf"); got != "db = \"pg://u:FAKE%20p%2Fw@db\"\n" { // onceenv:allow
		t.Errorf("got %q", got)
	}
	os.WriteFile(filepath.Join(a.dir, "bad.conf"), []byte("${OTHER}"), 0o600)
	a.fails("does not list", "", "render", "bad.conf")

	a.must("", "set", "SESSION_KEY", "--generate", "hex")
	first := a.must("", "get", "SESSION_KEY")
	if len(first) != 65 {
		t.Errorf("%d characters", len(first))
	}
	a.must("", "rotate", "SESSION_KEY", "--generate", "hex", "--yes")
	if a.must("", "get", "SESSION_KEY") == first {
		t.Error("the same value again")
	}
	a.must("", "rotate", "SESSION_KEY", "--done")
	a.must("", "undo", "SESSION_KEY")
	if a.must("", "get", "SESSION_KEY") != first {
		t.Error("undo did not bring it back")
	}
	a.fails("built from others", "", "rotate", "DATABASE_URL")
}
