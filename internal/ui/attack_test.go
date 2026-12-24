package ui

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/project"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
)

// The values of staging must not become the ones for development, and no value may
// be gone after "delete these files".
func TestAttackImportMixesEnvironments(t *testing.T) {
	s, code := start(t)
	tok := login(t, s, code)
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	for n, v := range map[string]string{".env": "DB=FAKE-dev\n", ".env.staging": "DB=FAKE-staging\n", ".env.production.local": "DB=FAKE-prod\n", ".env.development.local": "DB=FAKE-mine\n", ".env.local": "DB=FAKE-local\n"} {
		os.WriteFile(filepath.Join(dir, n), []byte(v), 0o600)
	}
	s.choose = func(context.Context) (string, error) { return dir, nil }
	var f struct{ Files []struct{ File, Env string } }
	json.Unmarshal(post(s, "/api/folder", tok, "{}", nil).Body.Bytes(), &f)
	got := []string{}
	for _, x := range f.Files {
		got = append(got, x.File+"="+x.Env)
	}
	if g := strings.Join(got, " "); g != ".env= .env.local= .env.development.local= .env.staging=staging .env.production.local=production" {
		t.Errorf("%s", g)
	}
	if e := ask(t, s, tok, "import", obj{"Dir": dir, "Name": "shop2", "Files": []string{".env", ".env.staging"}, "Delete": true}, nil); !strings.Contains(e, "staging") {
		t.Errorf("mixed: %q", e)
	}
	if _, err := os.Stat(filepath.Join(dir, ".env")); err != nil {
		t.Error("the file is gone")
	}
	if e := ask(t, s, tok, "import", obj{"Dir": dir, "Name": "shop2", "Files": []string{".env", ".env.development.local", ".env.local"}}, nil); e != "" {
		t.Fatal(e)
	}
	c, err := project.Find(dir)
	if err != nil {
		t.Fatal(err)
	}
	if e, err := s.App.Resolve(c, nil, ""); err != nil || e.Vars["DB"] != "FAKE-mine" {
		t.Errorf("%+v %v", e, err)
	}
}

// The window ticks only what "by" is empty for. The place that the person started
// from is their own choice, whoever set it.
func TestAttackPlantedValue(t *testing.T) {
	s, code := start(t)
	tok := login(t, s, code)
	if e := ask(t, s, tok, "name", obj{"Name": "Asha"}, nil); e != "" {
		t.Fatal(e)
	}
	if e := ask(t, s, tok, "team-create", obj{"Dir": s.Here.Root}, nil); e != "" {
		t.Fatal(e)
	}
	eve, err := identity.Generate("Eve")
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := eve.Public()
	c, _ := s.project(&req{Dir: s.Here.Root})
	if err := s.App.EditTeam(c, func(x *team.Team, me *identity.Private) error {
		_, err := x.SetMember(me, pub, []team.Grant{{Role: team.RoleEdit, Keys: []string{"*"}}})
		return errors.Join(err, x.Put(eve, "KEY", "the-secret-value", false))
	}); err != nil {
		t.Fatal(err)
	}
	for from, want := range map[string]string{"global": "Eve", "team": ""} {
		var p struct {
			Places []struct {
				Step    struct{ Scope string }
				By      string
				Readers int
			}
		}
		if e := ask(t, s, tok, "places", obj{"Scope": from, "Dir": s.Here.Root, "Key": "KEY"}, &p); e != "" || len(p.Places) != 2 {
			t.Fatalf("%s %+v", e, p)
		}
		for _, x := range p.Places {
			if x.Step.Scope == "team" && (x.By != want || x.Readers != 1) {
				t.Errorf("from %s: %+v", from, x)
			}
		}
	}
}
