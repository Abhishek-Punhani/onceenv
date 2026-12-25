// Package sdk_test runs the SDKs of all languages against a real hub.
package sdk_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Abhishek-Punhani/onceenv"
	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
	"github.com/Abhishek-Punhani/onceenv/internal/testkit"
)

const first, second, third = "FAKE-first", "FAKE-second ü\n line two", "FAKE-third"

func ok(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type world struct {
	hub   *testkit.Hub
	owner *identity.Private
	team  *team.Team
	id    string
	token string
}

func newWorld(t *testing.T) *world {
	w := &world{}
	var err error
	w.owner, err = identity.Generate("Asha")
	ok(t, err)
	p, err := w.owner.Public()
	ok(t, err)
	w.hub = testkit.Start(t, identity.Fingerprint(p.ID()))
	w.team, err = team.Create("shop", w.owner)
	ok(t, err)
	ok(t, w.team.Put(w.owner, "DB_URL", first, false))
	ok(t, w.team.Put(w.owner, "OTHER", "FAKE-other", false))
	m, err := identity.Generate("api")
	ok(t, err)
	mp, err := m.Public()
	ok(t, err)
	ok(t, w.team.AddMachine(w.owner, mp, []string{"DB_URL"}, nil))
	w.id = mp.ID()
	w.hub.Push(t, w.owner, w.team, true)
	seq, h := w.team.Head()
	w.token = (&remote.Token{Server: w.hub.URL, Project: w.team.ID(), Seq: seq, Head: h, Key: m}).String()
	return w
}

func (w *world) set(t *testing.T, v string) {
	t.Helper()
	ok(t, w.team.Put(w.owner, "DB_URL", v, false))
	w.hub.Push(t, w.owner, w.team, false)
}

const pythonApp = `
import json, os, sys, threading, warnings
import onceenv_sdk as sdk
def out(**k): print(json.dumps(k), flush=True)
way = os.environ["WAY"]
v = sdk.load(connect=way)
assert "ONCEENV_TOKEN" not in os.environ, "the token stays in the environment"
assert "FAKE" not in repr(v) and "FAKE" not in str(v), "values are shown"
assert v.versions["DB_URL"] == 1 and list(v) == ["DB_URL"]
out(db=v["DB_URL"])
w = sdk.watch(connect=way)
try:
    for v in w: out(db=v["DB_URL"])
except sdk.OnceenvError as e:
    out(error=str(e), retryable=e.retryable)
# Closing from another thread ends the loop.
try: sdk.load(connect="ftp://x")
except sdk.OnceenvError as e: out(error=str(e), retryable=e.retryable)
`

const nodeApp = `
const sdk = require(process.env.SDK_DIR);
const util = require("node:util");
const out = (o) => console.log(JSON.stringify(o));
const connect = process.env.WAY;
(async () => {
  let v = await sdk.load({ connect });
  if (process.env.ONCEENV_TOKEN) throw new Error("the token stays in the environment");
  if ((util.inspect(v, { showHidden: true, depth: 9 }) + JSON.stringify(v)).includes("FAKE")) throw new Error("values are shown");
  if (v.version("DB_URL") !== 1 || v.names().join() !== "DB_URL") throw new Error("versions");
  out({ db: v.get("DB_URL") });
  try { for await (v of sdk.watch({ connect })) out({ db: v.get("DB_URL") }); }
  catch (e) { out({ error: e.message, retryable: e.retryable }); }
  try { await sdk.load({ connect: "ftp://x" }); } catch (e) { out({ error: e.message, retryable: e.retryable }); }
})();
`

func program(t *testing.T) string {
	exe := filepath.Join(t.TempDir(), "onceenv")
	if out, err := exec.Command("go", "build", "-o", exe, "github.com/Abhishek-Punhani/onceenv/cmd/onceenv").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return exe
}

// languages returns how to start each SDK, for those that can run here.
func languages(t *testing.T) map[string][]string {
	out := map[string][]string{}
	missing := func(what string) {
		if os.Getenv("ONCEENV_TEST_SDKS") != "" {
			t.Fatal(what)
		}
		t.Log("not tested here: " + what)
	}
	py := os.Getenv("ONCEENV_TEST_PYTHON")
	if py == "" {
		py = "python3"
	}
	if exec.Command(py, "-c", "import google.protobuf as p; assert int(p.__version__.split('.')[0]) >= 5").Run() == nil {
		out["python"] = []string{py, "-c", pythonApp}
	} else {
		missing("Python with protobuf 5 or newer (see ONCEENV_TEST_PYTHON)")
	}
	if _, err := os.Stat("node/node_modules/protobufjs"); err == nil {
		out["node"] = []string{"node", "-e", nodeApp}
	} else {
		missing("Node: run npm install in sdk/node")
	}
	return out
}

func TestSDKs(t *testing.T) {
	exe := program(t)
	dir, err := filepath.Abs(".")
	ok(t, err)
	for lang, argv := range languages(t) {
		for _, way := range testkit.Ways {
			t.Run(lang+"/"+way, func(t *testing.T) {
				t.Parallel()
				w := newWorld(t)
				ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
				defer cancel()
				c := exec.CommandContext(ctx, argv[0], argv[1:]...)
				c.Env = append(os.Environ(), "ONCEENV_BIN="+exe, "ONCEENV_TOKEN="+w.token, "ONCEENV_SERVER_CA="+w.hub.CAFile, "WAY="+w.hub.Connect[way],
					"SDK_DIR="+filepath.Join(dir, "node"), "PYTHONPATH="+filepath.Join(dir, "python"), "PYTHONDONTWRITEBYTECODE=1", "PYTHONWARNINGS=error::DeprecationWarning")
				var errs strings.Builder
				c.Stderr = &errs
				p, err := c.StdoutPipe()
				ok(t, err)
				ok(t, c.Start())
				lines := bufio.NewReader(p)
				next := func() (m struct {
					DB, Error string
					Retryable bool
				}) {
					t.Helper()
					b, err := lines.ReadBytes('\n')
					if err != nil {
						c.Wait()
						t.Fatalf("%v\n%s", err, &errs)
					}
					ok(t, json.Unmarshal(b, &m))
					return m
				}
				want := func(v string) {
					t.Helper()
					if m := next(); m.DB != v {
						t.Fatalf("got %+v, want %q", m, v)
					}
				}
				want(first)
				want(first)
				// A change to a key that this machine may not read is no news.
				ok(t, w.team.Put(w.owner, "OTHER", "FAKE-x", false))
				w.set(t, second)
				want(second)
				w.hub.Down()
				w.hub.Up()
				w.set(t, third)
				want(third)
				_, err = w.team.RemoveMember(w.owner, w.id)
				ok(t, err)
				w.hub.Push(t, w.owner, w.team, false)
				if m := next(); !strings.Contains(m.Error, "refused") && !strings.Contains(m.Error, "no longer") || m.Retryable {
					t.Errorf("after the removal: %+v", m)
				}
				if m := next(); !strings.Contains(m.Error, "must be https") || m.Retryable {
					t.Errorf("bad address: %+v", m)
				}
				io.Copy(io.Discard, lines)
				if err := c.Wait(); err != nil {
					t.Errorf("%v\n%s", err, &errs)
				}
				if strings.Contains(errs.String(), "FAKE") {
					t.Error("a value on stderr")
				}
			})
		}
	}
}

func TestGo(t *testing.T) {
	for _, way := range testkit.Ways {
		t.Run(way, func(t *testing.T) {
			w := newWorld(t)
			t.Setenv(remote.EnvCAFile, w.hub.CAFile)
			t.Setenv(remote.EnvToken, w.token)
			o := onceenv.Options{Connect: w.hub.Connect[way], CacheDir: t.TempDir(), CacheMaxAge: time.Hour}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			step := 0
			enough := errors.New("enough")
			err := onceenv.Watch(ctx, o, func(v map[string]string) error {
				if want := []string{first, second, third}[step]; v["DB_URL"] != want || len(v) != 1 {
					t.Errorf("step %d: %q", step, v["DB_URL"])
				}
				step++
				switch step {
				case 1:
					w.set(t, second)
				case 2:
					w.set(t, third)
				case 3:
					return enough
				}
				return nil
			})
			if !errors.Is(err, enough) || os.Getenv(remote.EnvToken) != "" {
				t.Fatal(err)
			}
			// The hub is down: the cache of the last change is used.
			w.hub.Down()
			t.Setenv(remote.EnvToken, w.token)
			o.Timeout = 2 * time.Second
			v, err := onceenv.Load(ctx, o)
			ok(t, err)
			if v["DB_URL"] != third {
				t.Error("the cache is not the last change")
			}
		})
	}
}
