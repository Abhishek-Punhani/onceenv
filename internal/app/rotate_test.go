package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/project"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
	"github.com/Abhishek-Punhani/onceenv/internal/vault"
)

const (
	oldKey = "FAKE-old-password/1"
	newKey = "FAKE-new-password/2"
)

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newApp(t *testing.T) *App {
	t.Helper()
	home := filepath.Join(t.TempDir(), "home")
	s, err := vault.Create(home, vault.ModePassphrase, "only-for-tests", nil)
	ok(t, err)
	a := &App{Home: home, Store: s}
	ok(t, s.Update(func(d *vault.Data) error { d.Identity.Name = "Asha"; return nil }))
	return a
}

func newProject(t *testing.T, a *App, name, toml string) *project.Config {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	ok(t, err)
	ok(t, os.WriteFile(filepath.Join(dir, project.ConfigName), []byte("project = \""+name+"\"\n[env]\n"+toml), 0o600))
	c, err := project.Load(filepath.Join(dir, project.ConfigName))
	ok(t, err)
	ks, err := VaultKeys(c, "")
	ok(t, err)
	ok(t, a.Approve(c, ks))
	return c
}

func same(ps []Place) (out []vault.Step) {
	for _, p := range ps {
		if p.Same && p.Problem == "" {
			out = append(out, p.Step)
		}
	}
	return
}

// setup has the value in six places under three names, one of them inside a URL,
// and one different value with the same name.
func setup(t *testing.T) (*App, *project.Config, *project.Config) {
	a := newApp(t)
	shop := newProject(t, a, "shop", "DB_PASSWORD = {}\nDATABASE_URL = {}\n")
	blog := newProject(t, a, "blog", "DB_PASSWORD = {}\n")
	other := newProject(t, a, "other", "DB_PASSWORD = {}\n")
	ok(t, a.SetGlobal("DB_PASSWORD", oldKey, "", false))
	ok(t, a.SetOverride("shop", "", "DATABASE_URL", "postgres://u:FAKE-old-password%2F1@db/shop", false)) // onceenv:allow
	ok(t, a.SetOverride("blog", "", "PGPASSWORD", oldKey, false))
	ok(t, a.SetOverride("blog", "api", "DB_PASSWORD", oldKey, false))
	ok(t, a.SetOverride("other", "", "DB_PASSWORD", "FAKE-different-one", false))
	_, err := a.CreateTeam(shop)
	ok(t, err)
	ok(t, a.EditTeam(shop, func(x *team.Team, me *identity.Private) error {
		return errors.Join(x.Put(me, "DB_PASSWORD", oldKey, false), x.PutBuilt(me, "FULL_URL", "pg://${DB_PASSWORD|url}@x", nil), x.Put(me, "OTHER", "FAKE-unrelated", false))
	}))
	_ = other
	return a, shop, blog
}

func values(t *testing.T, a *App, c *project.Config) string {
	t.Helper()
	d := a.Store.Data()
	x, err := a.Team(c)
	ok(t, err)
	v1, err := x.Read(d.Identity, "DB_PASSWORD")
	ok(t, err)
	v2, err := x.Read(d.Identity, "FULL_URL")
	ok(t, err)
	return strings.Join([]string{d.Globals["DB_PASSWORD"].Value, d.Projects["shop"].Overrides[""]["DATABASE_URL"].Value, d.Projects["blog"].Overrides[""]["PGPASSWORD"].Value,
		d.Projects["blog"].Overrides["api"]["DB_PASSWORD"].Value, d.Projects["other"].Overrides[""]["DB_PASSWORD"].Value, v1, v2}, " ")
}

const (
	allOld = oldKey + " postgres://u:FAKE-old-password%2F1@db/shop " + oldKey + " " + oldKey + " FAKE-different-one " + oldKey + " pg://FAKE-old-password%2F1@x" // onceenv:allow
	allNew = newKey + " postgres://u:FAKE-new-password%2F2@db/shop " + newKey + " " + newKey + " FAKE-different-one " + newKey + " pg://FAKE-new-password%2F2@x" // onceenv:allow
)

func TestRotateEverywhere(t *testing.T) {
	t.Parallel()
	a, shop, _ := setup(t)
	ps, err := a.Places("DB_PASSWORD", oldKey)
	ok(t, err)
	if len(ps) != 6 || len(same(ps)) != 5 {
		t.Fatalf("places: %+v", ps)
	}
	id, err := a.StartRotation("DB_PASSWORD", oldKey, newKey, same(ps))
	ok(t, err)
	if v := values(t, a, shop); v != allOld {
		t.Fatalf("something changed before the start: %s", v)
	}
	if _, err := a.StartRotation("DB_PASSWORD", oldKey, "FAKE-third-value", same(ps)); err == nil {
		t.Error("two replacements of the same place at once")
	}
	if err := a.FinishRotation(id, false); err == nil {
		t.Error("finished before it began: the old key would be switched off")
	}
	for range 2 { // twice is the same as once
		ok(t, a.Continue(t.Context(), id, false, nil))
		if v := values(t, a, shop); v != allNew {
			t.Fatalf("after: %s", v)
		}
	}
	x, _ := a.Team(shop)
	if v := x.State.Secrets["DB_PASSWORD"].Version; v != 2 {
		t.Errorf("version %d: it was written again for nothing", v)
	}
	ok(t, a.UndoRotation(id))
	ok(t, a.Continue(t.Context(), id, false, nil))
	if v := values(t, a, shop); v != allOld {
		t.Fatalf("after undo: %s", v)
	}
	if len(a.Store.Data().Rotations) != 0 {
		t.Error("an undone replacement is still open")
	}
}

// The program dies after every possible write. Whatever was there, going on ends
// with all new, and going back ends with all old.
func TestRotationSurvivesCrashes(t *testing.T) {
	for _, back := range []bool{false, true} {
		for at := range 4 {
			t.Run(fmt.Sprint(back, at), func(t *testing.T) {
				t.Parallel()
				a, shop, _ := setup(t)
				ps, err := a.Places("DB_PASSWORD", oldKey)
				ok(t, err)
				id, err := a.StartRotation("DB_PASSWORD", oldKey, newKey, same(ps))
				ok(t, err)
				type crash struct{}
				n := 0
				func() {
					defer func() {
						if r := recover(); r != nil && r != (crash{}) {
							panic(r)
						}
					}()
					a.Continue(t.Context(), id, false, func() {
						if n++; n > at {
							panic(crash{})
						}
					})
				}()
				if at == 1 { // the team file was written, and the note about it was not
					ok(t, a.mark(id, shop.Root, "", func(s *vault.Step) { s.State = StepWaiting }))
				}
				s, err := vault.Open(a.Home, func(string) (string, error) { return "only-for-tests", nil })
				ok(t, err)
				b := &App{Home: a.Home, Store: s}
				want := allNew
				if back {
					want = allOld
					ok(t, b.UndoRotation(id))
				}
				ok(t, b.Continue(t.Context(), id, false, nil))
				if v := values(t, b, shop); v != want {
					t.Fatalf("got %s", v)
				}
				if !back {
					ok(t, b.FinishRotation(id, false))
				}
			})
		}
	}
}

func TestRotationLeavesOthersAlone(t *testing.T) {
	t.Parallel()
	a, shop, _ := setup(t)
	ps, _ := a.Places("DB_PASSWORD", oldKey)
	id, err := a.StartRotation("DB_PASSWORD", oldKey, newKey, same(ps))
	ok(t, err)
	// Someone sets it by hand before the replacement gets there.
	ok(t, a.SetGlobal("DB_PASSWORD", "FAKE-by-hand", "", false))
	ok(t, a.EditTeam(shop, func(x *team.Team, me *identity.Private) error { return x.Put(me, "DB_PASSWORD", "FAKE-by-hand", false) }))
	ok(t, a.Continue(t.Context(), id, false, nil))
	d := a.Store.Data()
	x, _ := a.Team(shop)
	v, _ := x.Read(d.Identity, "DB_PASSWORD")
	if d.Globals["DB_PASSWORD"].Value != "FAKE-by-hand" || v != "FAKE-by-hand" {
		t.Error("a newer value was overwritten")
	}
	if l := Left(d.Rotations[id]); len(l) != 2 || !strings.Contains(l[0], "someone changed") {
		t.Errorf("left: %v", l)
	}
	if a.FinishRotation(id, false) == nil {
		t.Error("finished although two places were left out")
	}
	ok(t, a.UndoRotation(id))
	ok(t, a.Continue(t.Context(), id, false, nil))
	if a.Store.Data().Globals["DB_PASSWORD"].Value != "FAKE-by-hand" || len(a.Store.Data().Rotations) != 0 {
		t.Error("undo touched a value that is not ours")
	}
}

// A new value that contains the old one, or the other way around, must not be
// replaced again and again.
func TestInside(t *testing.T) {
	for _, c := range [][4]string{
		{"secret-one", "secret-one-more", "url://secret-one@x", "url://secret-one-more@x"},
		{"secret-one-more", "secret-one", "url://secret-one-more@x", "url://secret-one@x"},
		{"pa/ss word+1", "n?w/1&2 3", "url://pa%2Fss%20word%2B1@x", "url://n%3Fw%2F1%262%203@x"},
		{"plain-old-1", "a b/c-new-2", "url://plain-old-1@x", "url://a%20b%2Fc-new-2@x"},
		{"plain-old-1", "a b/c-new-2", "x=plain-old-1;y=plain-old-1", "x=a b/c-new-2;y=a b/c-new-2"},
	} {
		r, s := &vault.Rotation{Old: c[0], New: c[1]}, &vault.Step{Inside: true}
		got := c[2]
		for i := range 3 {
			w, change, err := next(r, s, got)
			if err != nil || change != (i == 0) {
				t.Errorf("%v, round %d: change %v, %v", c, i, change, err)
			}
			got = w
		}
		if got != c[3] {
			t.Errorf("%v: got %s", c, got)
		}
		r.Undone = true
		if w, _, err := next(r, s, got); err != nil || w != c[2] {
			t.Errorf("%v: undo gave %s, %v", c, w, err)
		}
	}
	if _, in := inside("a-short-1", "short", "x"); in {
		t.Error("a short value is looked for inside others")
	}
}

func TestBuiltValues(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	shop := newProject(t, a, "shop", "DATABASE_URL = {}\n")
	blog := newProject(t, a, "blog", "DATABASE_URL = {}\nDB_NAME = {}\nDB_PASSWORD = {}\n")
	ok(t, a.SetGlobal("DB_PASSWORD", "FAKE p/w", "", false))
	ok(t, a.SetGlobal("DB_NAME", "main", "", true))
	ok(t, a.SetBuilt("", "", "DATABASE_URL", "pg://u:${DB_PASSWORD|url}@h/${DB_NAME}"))
	ok(t, a.SetOverride("blog", "", "DB_NAME", "blog", true))
	e, err := a.Resolve(blog, nil, "")
	ok(t, err)
	if e.Vars["DATABASE_URL"] != "pg://u:FAKE%20p%2Fw@h/blog" { // onceenv:allow
		t.Errorf("got %+v", e)
	}
	// shop may read DATABASE_URL. That does not include its parts.
	e, err = a.Resolve(shop, nil, "")
	ok(t, err)
	if e.Vars["DATABASE_URL"] != "" || !slices.Equal(e.Pending, []string{"DB_NAME", "DB_PASSWORD"}) {
		t.Errorf("a part came along without being allowed: %+v", e)
	}
	ok(t, a.Approve(shop, e.Pending))
	if e, _ = a.Resolve(shop, nil, ""); e.Vars["DATABASE_URL"] != "pg://u:FAKE%20p%2Fw@h/main" || len(e.Vars) != 1 { // onceenv:allow
		t.Errorf("got %+v", e)
	}
	for _, bad := range []string{"no parts", "${X", "${X|upper}", "${a b}", "${DATABASE_URL}"} {
		if a.SetBuilt("", "", "DATABASE_URL", bad) == nil {
			t.Errorf("%q was taken", bad)
		}
	}
	ok(t, a.SetBuilt("", "", "DB_PASSWORD", "${DATABASE_URL}")) // a circle over two
	if e, _ = a.Resolve(shop, nil, ""); len(e.Errs) == 0 || e.Vars["DATABASE_URL"] != "" {
		t.Errorf("a circle: %+v", e)
	}
	ok(t, a.Undo("", "", "DB_PASSWORD"))
	if s := a.Store.Data().Globals["DB_PASSWORD"]; s.Value != "FAKE p/w" || s.Built {
		t.Errorf("undo: %+v", s)
	}
	ok(t, a.Undo("", "", "DB_PASSWORD"))
	if !a.Store.Data().Globals["DB_PASSWORD"].Built {
		t.Error("undoing the undo")
	}
	if a.Undo("", "", "DB_NAME") == nil {
		t.Error("undo without an earlier value")
	}
	for i := range 9 {
		ok(t, a.SetGlobal("MANY", fmt.Sprint("FAKE-value-", i), "", false))
	}
	if o := a.Store.Data().Globals["MANY"].Old; len(o) != 5 || o[0].Value != "FAKE-value-7" {
		t.Errorf("history: %+v", o)
	}
}

// Leaks of earlier and of built values are found too.
func TestKnownHasOldAndBuilt(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	ok(t, a.SetGlobal("K", "FAKE-first-value", "", false))
	ok(t, a.SetGlobal("K", "FAKE-second-value", "", false))
	ok(t, a.SetBuilt("", "", "URL", "x://${K}@h"))
	var all []string
	for _, k := range a.Known(nil) {
		all = append(all, k.Value)
	}
	for _, w := range []string{"FAKE-first-value", "FAKE-second-value", "x://FAKE-second-value@h"} {
		if !slices.Contains(all, w) {
			t.Errorf("%s would not be noticed in a commit", w)
		}
	}
}

func TestGenerate(t *testing.T) {
	seen := map[string]bool{}
	for _, k := range Kinds {
		for range 50 {
			v, err := Generate(k)
			ok(t, err)
			if seen[v] || len(v) < 32 {
				t.Fatalf("%s: %q", k, v)
			}
			seen[v] = true
		}
	}
	if _, err := Generate("weak"); err == nil {
		t.Error("an unknown kind")
	}
}
