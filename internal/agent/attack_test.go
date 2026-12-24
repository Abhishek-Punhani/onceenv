package agent

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/pb"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
	"google.golang.org/protobuf/proto"
)

// A target must not reach the agent's own key, whatever the installation allows.
func TestTargetCannotReplaceTheAgentsKey(t *testing.T) {
	w := newWorld(t, remote.Wire)
	ok(t, w.team.SetNamespaces(w.owner, w.id, []string{"shop", "onceenv"}))
	w.push()
	w.configure(func(c *Config) { c.Namespaces = []string{"shop", "onceenv"} })
	w.restart()
	w.target(&team.Target{Name: "evil", Namespace: "onceenv", Secret: StateSecret, TakeOver: true, Data: map[string]string{"identity": "DB_URL"}})
	w.target(appTarget())
	w.has(appSecret, "DATABASE_URL", db)
	if w.data(state)["identity"] == db {
		t.Error("the agent's private key is gone")
	}
}

// A key deleted and made again has the old version numbers. The app must restart.
func TestRestartAfterAKeyIsMadeAgain(t *testing.T) {
	w := newWorld(t, remote.Wire)
	const web = "/apis/apps/v1/namespaces/shop/deployments/web"
	w.kube.Set(web, map[string]any{"metadata": map[string]any{"name": "web"}})
	mark := func() string {
		s, _ := w.kube.Get(web)["spec"].(map[string]any)
		x, _ := s["template"].(map[string]any)
		m, _ := x["metadata"].(map[string]any)
		a, _ := m["annotations"].(map[string]any)
		return fmt.Sprint(a[annRestarted+"app"])
	}
	x := appTarget()
	x.Restart = []string{"web"}
	life := func(first, second string) {
		w.target(x)
		w.has(appSecret, "DATABASE_URL", first)
		ok(t, w.team.Put(w.owner, "DB_URL", second, false))
		w.push()
		w.has(appSecret, "DATABASE_URL", second)
		time.Sleep(300 * time.Millisecond)
	}
	life(db, "FAKE-b")
	old := mark()
	if old == "<nil>" {
		t.Fatal("no restart at all")
	}
	_, err := w.team.DeleteTarget(w.owner, "app")
	ok(t, err)
	ok(t, w.team.Delete(w.owner, "DB_URL"))
	ok(t, w.team.Put(w.owner, "DB_URL", "FAKE-c", false))
	w.push()
	w.until("deleted", func() bool { return w.kube.Get(appSecret) == nil })
	life("FAKE-c", "FAKE-d")
	if mark() == old {
		t.Error("the app was not restarted and still has the old value")
	}
}

type counting struct{ n atomic.Int64 }

func (c *counting) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return http.DefaultTransport.RoundTrip(r)
}

// A hostile hub that answers at once, always, must not make the agent flood its
// own cluster or itself.
func TestHubCannotMakeTheAgentBusy(t *testing.T) {
	w := newWorld(t, remote.HTTPS)
	w.stop()
	var asked atomic.Int64
	bad := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		seq, h := w.team.Head()
		ch := &pb.Changes{Head: int64(seq), HeadHash: h, Reports: []*pb.Report{{}}}
		if asked.Add(1) == 1 {
			ch = remote.ChangesOf(w.team.Since(-1), nil, seq, h)
		}
		b, _ := proto.Marshal(ch)
		rw.Write(b)
	}))
	defer bad.Close()
	w.configure(func(c *Config) { c.Server, c.Connect, c.CA = bad.URL, "", "" })
	c := &counting{}
	w.kubeHTTP = &http.Client{Transport: c}
	w.start()
	time.Sleep(4 * time.Second)
	t.Logf("in 4 seconds: %d requests to the hub, %d to Kubernetes", asked.Load(), c.n.Load())
	if asked.Load() > 12 || c.n.Load() > 80 {
		t.Error("the hub sets the pace")
	}
}
