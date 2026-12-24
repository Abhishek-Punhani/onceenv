package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/project"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
	"github.com/Abhishek-Punhani/onceenv/internal/vault"
)

// Someone who has the leaked key puts it into a project that they share with you,
// and waits for you to replace it everywhere.
func TestAttackPlantedValue(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	c := newProject(t, a, "club", "NOTE = {}\n")
	ok(t, a.SetGlobal("STRIPE_SECRET_KEY", oldKey, "", false))
	_, err := a.CreateTeam(c)
	ok(t, err)
	mallory, err := identity.Generate("Mallory")
	ok(t, err)
	pub, err := mallory.Public()
	ok(t, err)
	ok(t, a.EditTeam(c, func(x *team.Team, me *identity.Private) error {
		_, err := x.SetMember(me, pub, []team.Grant{{Role: team.RoleEdit, Keys: []string{"*"}}})
		return errors.Join(err, x.Put(me, "MINE", oldKey, false), x.Put(mallory, "STRIPE_SECRET_KEY", oldKey, false))
	}))
	ps, err := a.Places("STRIPE_SECRET_KEY", oldKey)
	ok(t, err)
	for _, p := range ps {
		if p.Scope != "team" {
			continue
		}
		if want := map[string]string{"MINE": "", "STRIPE_SECRET_KEY": "Mallory"}[p.Key]; p.By != want {
			t.Errorf("%s: set by %q, want %q", p.Key, p.By, want)
		}
		if p.Readers != 1 {
			t.Errorf("%s: %d others can read it", p.Key, p.Readers)
		}
	}
}

// Each value is two copies of the one before. Forty of them would fill any memory.
func TestAttackGrowingValues(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	name := func(i int) string { return "K" + strings.Repeat("I", i) }
	ok(t, a.SetGlobal(name(0), strings.Repeat("x", 1000), "", false))
	for i := 1; i <= 14; i++ {
		ok(t, a.SetBuilt("", "", name(i), "${"+name(i-1)+"}${"+name(i-1)+"}"))
	}
	d := a.Store.Data()
	began := time.Now()
	v, err := project.Build(d, "", "", d.Globals[name(14)])
	if err == nil {
		t.Errorf("a value of %d MB, after %v", len(v)>>20, time.Since(began))
	}
}

// Two windows, or a window and a terminal: one goes on while the other goes back.
func TestAttackUndoMeanwhile(t *testing.T) {
	t.Parallel()
	a, shop, _ := setup(t)
	ps, err := a.Places("DB_PASSWORD", oldKey)
	ok(t, err)
	id, err := a.StartRotation("DB_PASSWORD", oldKey, newKey, same(ps))
	ok(t, err)
	s, err := vault.Open(a.Home, func(string) (string, error) { return "only-for-tests", nil })
	ok(t, err)
	b := &App{Home: a.Home, Store: s}
	n, tried := 0, make(chan error, 1)
	a.Continue(t.Context(), id, false, func() {
		if n++; n != 1 {
			return
		}
		// The other one goes back now, in the middle of it.
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()
		err := b.UndoRotation(id)
		if err == nil {
			err = b.Continue(ctx, id, false, nil)
		}
		tried <- err
	})
	ok(t, s.Reload())
	ok(t, a.Store.Reload())
	if err := <-tried; err == nil { // it said that it went back
		if v := values(t, a, shop); v != allOld {
			t.Errorf("undone, and yet: %s", v)
		}
		return
	}
	ok(t, b.UndoRotation(id)) // it said no: later it must work
	ok(t, b.Continue(t.Context(), id, false, nil))
	ok(t, a.Store.Reload())
	if v := values(t, a, shop); v != allOld {
		t.Errorf("undone later, and yet: %s", v)
	}
}

// A cloned repository has a service that is a link to another project of yours.
func TestAttackLinkedService(t *testing.T) {
	t.Parallel()
	w := t.TempDir()
	bank, repo := filepath.Join(w, "bank"), filepath.Join(w, "repo")
	ok(t, errors.Join(os.Mkdir(bank, 0o700), os.Mkdir(repo, 0o700), os.Symlink("../bank", filepath.Join(repo, "api")),
		os.WriteFile(filepath.Join(repo, project.ConfigName), []byte("project = \"repo\"\n[services.api]\npath = \"api\"\n"), 0o600)))
	if _, err := project.Load(filepath.Join(repo, project.ConfigName)); err == nil {
		t.Error("a project reaches out of its folder")
	}
}

// A second copy of a project, where nothing was ever allowed, is found too.
func TestPlacesKnowsEveryTeam(t *testing.T) {
	t.Parallel()
	a := newApp(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	ok(t, err)
	f := filepath.Join(dir, project.ConfigName)
	ok(t, os.WriteFile(f, []byte("project = \"quiet\"\n[env]\nDB_PASSWORD = {}\n"), 0o600))
	c, err := project.Load(f)
	ok(t, err)
	_, err = a.CreateTeam(c)
	ok(t, err)
	c, err = project.Load(f)
	ok(t, err)
	ok(t, a.EditTeam(c, func(x *team.Team, me *identity.Private) error { return x.Put(me, "DB_PASSWORD", oldKey, false) }))
	ps, err := a.Places("DB_PASSWORD", oldKey)
	ok(t, err)
	if len(ps) != 1 {
		t.Errorf("%+v", ps)
	}
	if k, err := a.Pending(c); err != nil || len(k) == 0 {
		t.Errorf("knowing the folder has allowed it to read: %v %v", k, err)
	}
}
