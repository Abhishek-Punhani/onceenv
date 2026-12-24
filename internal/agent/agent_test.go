package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/pb"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
	"github.com/Abhishek-Punhani/onceenv/internal/testkit"
)

const (
	db     = "FAKE-db-value-1234567"
	stripe = "FAKE-stripe-value-999"
	state  = "/api/v1/namespaces/onceenv/secrets/onceenv-agent"
	config = "/api/v1/namespaces/onceenv/configmaps/onceenv-config"
)

func ok(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type lines struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// world is a hub, a cluster with an agent in it, and the team's owner.
type world struct {
	t     *testing.T
	hub   *testkit.Hub
	kube  *testkit.Kube
	owner *identity.Private
	team  *team.Team
	id    string // the agent's
	pub   *identity.Public
	via   string
	log   *lines
	stop  func()

	kubeHTTP *http.Client // nil for the usual one
}

func newWorld(t *testing.T, via string) *world {
	t.Parallel()
	w := &world{t: t, kube: testkit.StartKube(t), via: via, log: &lines{}, stop: func() {}}
	var err error
	w.owner, err = identity.Generate("Asha")
	ok(t, err)
	p, err := w.owner.Public()
	ok(t, err)
	w.hub = testkit.Start(t, identity.Fingerprint(p.ID()))
	w.team, err = team.Create("shop@prod", w.owner)
	ok(t, err)
	ok(t, w.team.Put(w.owner, "DB_URL", db, false))
	ok(t, w.team.Put(w.owner, "STRIPE", stripe, false))
	w.kube.Set(state, map[string]any{"metadata": map[string]any{"name": StateSecret}, "type": "Opaque"})
	w.start()
	t.Cleanup(func() { w.stop() })
	w.until("the agent's key", func() bool { return w.data(state)["public"] != "" })
	w.pub, err = identity.Parse(w.data(state)["public"])
	ok(t, err)
	w.pub.Name = "eu"
	w.id = w.pub.ID()
	ok(t, w.team.AddCluster(w.owner, w.pub, []string{"shop", "other"}))
	w.hub.Push(t, w.owner, w.team, true)
	w.configure(func(*Config) {})
	return w
}

func (w *world) configure(change func(*Config)) {
	seq, h := w.team.Head()
	c := &Config{Server: w.hub.URL, Connect: w.hub.Connect[w.via], CA: string(w.hub.CA), Project: w.team.ID(), Seq: seq, Head: h, Member: w.id, Namespaces: []string{"shop"}, Restart: true}
	change(c)
	b, _ := json.Marshal(c)
	w.kube.Set(config, map[string]any{"data": map[string]any{"config.json": string(b)}})
}

func (w *world) start() {
	k := &Kube{URL: w.kube.URL, Token: func() (string, error) { return "t", nil }, HTTP: http.DefaultClient}
	if w.kubeHTTP != nil {
		k.HTTP = w.kubeHTTP
	}
	a := &Agent{Kube: k, Namespace: "onceenv", Version: "test", Resync: 150 * time.Millisecond, Log: log.New(w.log, "", 0)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	w.stop = func() { cancel(); <-done }
}

func (w *world) restart() { w.stop(); w.start() }

func (w *world) push() { w.t.Helper(); w.hub.Push(w.t, w.owner, w.team, false) }

func (w *world) target(x *team.Target) {
	w.t.Helper()
	x.Cluster = w.id
	_, err := w.team.SetTarget(w.owner, x)
	ok(w.t, err)
	w.push()
}

func (w *world) data(p string) map[string]string {
	out := map[string]string{}
	d, _ := w.kube.Get(p)["data"].(map[string]any)
	for k, v := range d {
		b, _ := base64.StdEncoding.DecodeString(fmt.Sprint(v))
		out[k] = string(b)
	}
	return out
}

func (w *world) until(what string, fn func() bool) {
	w.t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if fn() {
			return
		}
	}
	w.t.Fatalf("never happened: %s\n%s", what, w.log)
}

func (w *world) has(p, key, value string) {
	w.t.Helper()
	w.until(p+" "+key+"="+value, func() bool { return w.data(p)[key] == value })
}

// report waits for a report of the target's state, read as a person would.
func (w *world) report(name string, want pb.TargetStatus_State, detail string) {
	w.t.Helper()
	seq, h := w.team.Head()
	hub := &remote.Hub{Server: w.hub.URL, Connect: w.hub.Connect[w.via], CA: w.hub.CA, Key: w.owner}
	ctx, cancel := context.WithTimeout(w.t.Context(), 15*time.Second)
	defer cancel()
	c, err := hub.Open(ctx, remote.Have{Project: w.team.ID(), Seq: seq, Hash: h, Reports: true})
	ok(w.t, err)
	defer c.Close()
	last := ""
	for {
		ch, err := c.Recv(ctx)
		if err != nil {
			w.t.Fatalf("no report of %s as %v %q, last was %s\n%s", name, want, detail, last, w.log)
		}
		for _, r := range ch.Reports {
			s, err := remote.ReadReport(r, w.team.ID(), w.pub)
			ok(w.t, err)
			for _, x := range s.Targets {
				last = x.String()
				if x.Name == name && x.State == want && strings.Contains(x.Detail, detail) {
					return
				}
			}
		}
	}
}

const appSecret = "/api/v1/namespaces/shop/secrets/app" // onceenv:allow

func appTarget() *team.Target {
	return &team.Target{Name: "app", Namespace: "shop", Secret: "app", Data: map[string]string{"DATABASE_URL": "DB_URL"}}
}

func TestAgentOverEachConnection(t *testing.T) {
	for _, via := range testkit.Ways {
		t.Run(via, func(t *testing.T) {
			w := newWorld(t, via)
			w.target(appTarget())
			w.has(appSecret, "DATABASE_URL", db)
			if d := w.data(appSecret); len(d) != 1 {
				t.Errorf("more than the target asks for: %d keys", len(d))
			}
			w.report("app", pb.TargetStatus_STATE_APPLIED, "")
			ok(t, w.team.Put(w.owner, "DB_URL", "FAKE-second", false))
			w.push()
			w.has(appSecret, "DATABASE_URL", "FAKE-second")

			// The hub goes away. The Secret stays, edits by hand are still undone,
			// and a change made meanwhile arrives when the hub is back.
			w.hub.Down()
			w.until("notices", func() bool { return strings.Contains(w.log.String(), "cannot be reached") })
			o := w.kube.Get(appSecret)
			o["data"] = map[string]any{"DATABASE_URL": "aGFuZA=="}
			w.kube.Set(appSecret, o)
			w.has(appSecret, "DATABASE_URL", "FAKE-second")
			w.hub.Up()
			ok(t, w.team.Put(w.owner, "DB_URL", "FAKE-third", false))
			w.push()
			w.has(appSecret, "DATABASE_URL", "FAKE-third")
			if strings.Contains(w.log.String(), "FAKE-") {
				t.Error("a value is in the log")
			}
		})
	}
}

func TestAgentKeepsToItsSecrets(t *testing.T) {
	w := newWorld(t, remote.Wire)
	// Someone else's Secret is never touched, unless the target says so.
	w.kube.Set(appSecret, map[string]any{"metadata": map[string]any{"name": "app", "labels": map[string]any{"team": "x"},
		"annotations": map[string]any{"kubectl.kubernetes.io/last-applied-configuration": "old plain text", "keep": "me"}}, "type": "Opaque", "data": map[string]any{"A": "Yg=="}})
	w.target(appTarget())
	w.report("app", pb.TargetStatus_STATE_FAILED, "not from this agent")
	if w.data(appSecret)["A"] != "b" {
		t.Fatal("it was overwritten")
	}
	x := appTarget()
	x.TakeOver = true
	w.target(x)
	w.has(appSecret, "DATABASE_URL", db)
	o, _ := json.Marshal(w.kube.Get(appSecret))
	if strings.Contains(string(o), "old plain text") || !strings.Contains(string(o), `"keep":"me"`) || !strings.Contains(string(o), `"team":"x"`) {
		t.Errorf("labels or annotations: %s", o)
	}

	// Deleted by hand: made again. A new type: replaced.
	w.kube.Delete(appSecret)
	w.has(appSecret, "DATABASE_URL", db)
	x = appTarget()
	x.Type, x.Data = "kubernetes.io/tls", map[string]string{"tls.crt": "DB_URL", "tls.key": "STRIPE"}
	w.target(x)
	w.has(appSecret, "tls.key", stripe)
	if w.kube.Get(appSecret)["type"] != "kubernetes.io/tls" {
		t.Error("type")
	}

	// A namespace that the team allows but the installation does not.
	w.target(&team.Target{Name: "far", Namespace: "other", Secret: "far", Data: map[string]string{"A": "DB_URL"}})
	w.report("far", pb.TargetStatus_STATE_FAILED, "not installed for the namespace")

	// No target any more: the Secret goes. Another owner's stays.
	const foreign = "/api/v1/namespaces/shop/secrets/foreign"
	w.kube.Set(foreign, map[string]any{"metadata": map[string]any{"name": "foreign", "labels": map[string]any{labelManaged: "onceenv", labelOwner: "someone-else"}}})
	_, err := w.team.DeleteTarget(w.owner, "app")
	ok(t, err)
	w.push()
	w.until("the Secret is deleted", func() bool { return w.kube.Get(appSecret) == nil })
	if w.kube.Get(foreign) == nil {
		t.Error("another agent's Secret was deleted")
	}

	// When nothing changes, nothing is written.
	time.Sleep(300 * time.Millisecond)
	n := len(w.kube.Changes())
	time.Sleep(600 * time.Millisecond)
	if m := w.kube.Changes(); len(m) != n {
		t.Errorf("writes without a reason: %v", m[n:])
	}
}

func TestAgentRolloutAndRestart(t *testing.T) {
	w := newWorld(t, remote.GRPC)
	const dep = "/apis/apps/v1/namespaces/shop/deployments/web"
	annotation := func() string {
		b, _ := json.Marshal(w.kube.Get(dep))
		_, s, _ := strings.Cut(string(b), `"restart.onceenv.dev/app":"`)
		s, _, _ = strings.Cut(s, `"`)
		return s
	}
	x := appTarget()
	x.Restart = []string{"web"}
	w.target(x)
	w.report("app", pb.TargetStatus_STATE_APPLIED, "no Deployment web")
	w.kube.Set(dep, map[string]any{"metadata": map[string]any{"name": "web"}, "spec": map[string]any{"template": map[string]any{"metadata": map[string]any{}}}})
	time.Sleep(400 * time.Millisecond)
	if annotation() != "" {
		t.Error("restarted without a change")
	}

	// Another cluster goes first: this one waits, and says so.
	other, err := identity.Generate("us")
	ok(t, err)
	op, err := other.Public()
	ok(t, err)
	ok(t, w.team.AddCluster(w.owner, op, []string{"shop"}))
	_, err = w.team.SetTarget(w.owner, &team.Target{Name: "us", Cluster: op.ID(), Namespace: "shop", Secret: "app", Data: map[string]string{"A": "DB_URL"}})
	ok(t, err)
	ok(t, w.team.PutFirst(w.owner, "DB_URL", "FAKE-careful", false, []string{op.ID()}))
	w.push()
	w.report("app", pb.TargetStatus_STATE_WAITING, "DB_URL")
	if w.data(appSecret)["DATABASE_URL"] != db || annotation() != "" {
		t.Error("it did not wait")
	}
	ok(t, w.team.Release(w.owner, "DB_URL"))
	w.push()
	w.has(appSecret, "DATABASE_URL", "FAKE-careful")
	w.until("a restart", func() bool { return strings.HasPrefix(annotation(), "DB_URL=2#") })

	// The agent stops after writing the Secret and before the restart.
	w.kube.Refuse(func(m, p string) bool { return p == dep })
	ok(t, w.team.Put(w.owner, "DB_URL", "FAKE-next", false))
	w.push()
	w.has(appSecret, "DATABASE_URL", "FAKE-next")
	w.report("app", pb.TargetStatus_STATE_FAILED, "the Secret is written, but")
	w.stop()
	w.kube.Refuse(nil)
	w.start()
	w.until("the restart is made up for", func() bool { return strings.HasPrefix(annotation(), "DB_URL=3#") })
}

func TestAgentDoesNotGoBack(t *testing.T) {
	w := newWorld(t, remote.HTTPS)
	w.target(appTarget())
	w.has(appSecret, "DATABASE_URL", db)
	old, err := team.Load(w.team.Bytes())
	ok(t, err)
	ok(t, w.team.Put(w.owner, "DB_URL", "FAKE-after-a-leak", true))
	w.push()
	w.has(appSecret, "DATABASE_URL", "FAKE-after-a-leak")
	w.stop()

	// The hub's disk is restored from an old copy, and the agent starts anew: only
	// what it noted in the cluster can tell it.
	p, _ := w.owner.Public()
	h2 := testkit.Start(t, identity.Fingerprint(p.ID()))
	h2.Push(t, w.owner, old, true)
	w.hub = h2
	w.configure(func(c *Config) {
		s, h := old.Head()
		c.Seq, c.Head = s, h
	})
	w.start()
	w.until("it refuses", func() bool { return strings.Contains(w.log.String(), "already seen here") })
	if w.data(appSecret)["DATABASE_URL"] != "FAKE-after-a-leak" {
		t.Fatal("an old value is back")
	}
}

func TestAgentConfigIsForItsKey(t *testing.T) {
	w := newWorld(t, remote.Wire)
	w.stop()
	for name, change := range map[string]func(*Config){
		"another key":     func(c *Config) { c.Member = strings.Repeat("0", 64) },
		"another project": func(c *Config) { c.Project = strings.Repeat("0", 64) },
		"another history": func(c *Config) { c.Head = strings.Repeat("0", 64) },
	} {
		w.configure(change)
		w.log = &lines{}
		w.start()
		w.until(name, func() bool {
			s := w.log.String()
			return strings.Contains(s, "not for this agent's key") || strings.Contains(s, "refused") || strings.Contains(s, "different history")
		})
		w.stop()
	}
}
