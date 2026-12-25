package ui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/app"
	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/project"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
	"github.com/Abhishek-Punhani/onceenv/internal/tmpl"
	"github.com/Abhishek-Punhani/onceenv/internal/vault"
)

// closed is all that works before the vault is open.
var closed = map[string]func(*Server, *req) (any, error){
	"state": func(s *Server, _ *req) (any, error) {
		if _, err := os.Stat(vault.Path(s.Home)); errors.Is(err, fs.ErrNotExist) {
			return map[string]any{"vault": "none"}, nil
		}
		// With the key in the system's keychain there is nothing to ask for.
		err := s.unlock("")
		if err == nil {
			return s.state(&req{})
		}
		if errors.Is(err, vault.ErrLocked) {
			return map[string]any{"vault": "locked"}, nil
		}
		return nil, err
	},
	"unlock": func(s *Server, q *req) (any, error) {
		if q.Passphrase == "" {
			return nil, errors.New("enter your passphrase")
		}
		return nil, s.unlock(q.Passphrase)
	},
	"create": func(s *Server, q *req) (any, error) {
		mode := vault.ModeKeychain
		if q.Passphrase != "" {
			mode = vault.ModePassphrase
		}
		st, err := vault.Create(s.Home, mode, q.Passphrase, nil)
		if err != nil {
			return nil, err
		}
		s.opened(st)
		return nil, nil
	},
}

func (s *Server) unlock(pass string) error {
	st, err := vault.Open(s.Home, func(string) (string, error) {
		if pass == "" {
			return "", vault.ErrLocked
		}
		return pass, nil
	})
	if err == nil {
		s.opened(st)
	}
	return err
}

func (s *Server) opened(st *vault.Store) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.App == nil {
		s.App = &app.App{Home: s.Home, Store: st}
	}
}

// more is the rest of api, which was too long for one place.
var more = map[string]func(*Server, *req) (any, error){
	"undo": func(s *Server, q *req) (any, error) {
		if q.Scope == "team" {
			return nil, s.edit(q, func(t *team.Team, me *identity.Private) error { _, err := t.Undo(me, q.Key, q.Version); return err })
		}
		n, err := s.local(q)
		if err != nil {
			return nil, err
		}
		return nil, s.App.Undo(n, q.Service, q.Key)
	},
	"generate": func(_ *Server, q *req) (any, error) {
		v, err := app.Generate(q.Kind)
		return map[string]string{"value": v}, err
	},
	"places":       (*Server).places,
	"rotate-start": (*Server).rotateStart,
	"rotate":       (*Server).rotate,
	"clusters":     (*Server).clusters,
	"folder":       (*Server).folder,
	"scan": func(s *Server, q *req) (any, error) { // the same for a project that is already here
		c, err := s.project(q)
		if err != nil {
			return nil, err
		}
		return s.look(c.Root)
	},
	"service-add": func(s *Server, q *req) (any, error) {
		c, err := s.project(q)
		if err != nil {
			return nil, err
		}
		if err := c.AddService(q.Name, q.Path); err != nil {
			return nil, err
		}
		_, _, err = c.WriteExamples(false)
		return nil, err
	},
	"import": (*Server).importFiles,
	"backup": func(s *Server, q *req) (any, error) {
		h, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		f := filepath.Join(h, "onceenv-backup-"+time.Now().Format("2006-01-02-150405")+".age")
		return map[string]string{"file": f}, s.App.Backup(f, q.Passphrase)
	},
	"page": func(_ *Server, q *req) (any, error) {
		// Only pages of the catalogue, in the browser where the person is signed in.
		p := project.Page(q.ID)
		if q.Key != "" {
			_, p = project.Provider(q.Key)
		}
		if p == "" {
			return nil, errors.New("there is no page for this")
		}
		return nil, openPage(p)
	},
}

// local names the project of a value on this computer: "" for every project.
func (s *Server) local(q *req) (string, error) {
	switch {
	case q.Scope == "global":
		return "", nil
	case q.Scope != "project":
		return "", errors.New("unknown scope")
	case q.Name != "":
		if s.App.Store.Data().Projects[q.Name] == nil {
			return "", errors.New("unknown project")
		}
		return q.Name, nil
	}
	c, err := s.project(q)
	if err != nil {
		return "", err
	}
	return c.Project, nil
}

func (s *Server) read(q *req) (string, error) {
	d := s.App.Store.Data()
	if q.Scope == "team" {
		c, err := s.project(q)
		if err != nil {
			return "", err
		}
		t, err := s.App.Team(c)
		if err != nil {
			return "", err
		}
		if t == nil {
			return "", app.ErrNoTeam
		}
		return t.Read(d.Identity, q.Key)
	}
	n, err := s.local(q)
	if err != nil {
		return "", err
	}
	x := d.Globals[q.Key]
	if n != "" {
		x = d.Projects[n].Overrides[q.Service][q.Key]
	}
	if x == nil {
		return "", errors.New("not set")
	}
	return project.Build(d, n, q.Service, x)
}

func (s *Server) set(q *req) (any, error) {
	if q.Scope == "team" {
		if err := app.CleanValue(q.Value); err != nil {
			return nil, err
		}
		return nil, s.edit(q, func(t *team.Team, me *identity.Private) error {
			if q.Template {
				return t.PutBuilt(me, q.Key, q.Value, nil)
			}
			return t.Put(me, q.Key, q.Value, q.Rotated)
		})
	}
	n, err := s.local(q)
	if err != nil {
		return nil, err
	}
	switch {
	case q.Template:
		return nil, s.App.SetBuilt(n, q.Service, q.Key, q.Value)
	case n == "":
		return nil, s.App.SetGlobal(q.Key, q.Value, q.Note, q.Public)
	}
	return nil, s.App.SetOverride(n, q.Service, q.Key, q.Value, q.Public)
}

// place is one place where a key has a value.
type place struct {
	Scope    string    `json:"scope"`
	Project  string    `json:"project"` // with @env, as in the vault
	Title    string    `json:"title"`
	Service  string    `json:"service"`
	Dir      string    `json:"dir"`
	Env      string    `json:"env"`
	Mask     string    `json:"mask"`
	Template string    `json:"template"`
	Note     string    `json:"note"`
	Public   bool      `json:"public"`
	Changed  time.Time `json:"changed"`
	By       string    `json:"by"`
	Read     bool      `json:"read"`
	Edit     bool      `json:"edit"`
	Old      []old     `json:"old"`
	Clusters []string  `json:"clusters"`
}

type old struct {
	Version int       `json:"version"`
	Set     time.Time `json:"set,omitzero"`
}

type secret struct {
	Key      string   `json:"key"`
	Places   []*place `json:"places"`
	Projects []string `json:"projects"` // that ask for it
	Clusters []string `json:"clusters"`
	Values   int      `json:"values"` // how many different ones, of those this person can read
	Exposed  bool     `json:"exposed"`
	Provider string   `json:"provider"`
	Page     string   `json:"page"`
}

const dots = "••••••••"

func (s *Server) state(q *req) (any, error) {
	s.mu.Lock()
	busy := maps.Clone(s.busy) // before the data, or a replacement that ends now looks stopped half-way
	s.mu.Unlock()
	d := s.App.Store.Data()
	me, err := s.App.Me()
	if err != nil {
		return nil, err
	}
	all := map[string]*secret{}
	values := map[string]map[string]bool{}
	get := func(k string) *secret {
		if all[k] == nil {
			t, p := project.Provider(k)
			all[k] = &secret{Key: k, Places: []*place{}, Projects: []string{}, Clusters: []string{}, Provider: t, Page: p}
			values[k] = map[string]bool{}
		}
		return all[k]
	}
	local := func(proj, svc string, m map[string]*vault.Secret) {
		for k, x := range m {
			title, env, _ := strings.Cut(proj, "@")
			p := &place{Scope: "global", Project: proj, Title: title, Env: env, Service: svc, Mask: app.Mask(x), Note: x.Note, Public: x.Public, Changed: x.Updated, Read: true, Edit: true}
			if proj != "" {
				p.Scope = "project"
			}
			if x.Built {
				p.Template = x.Value
			}
			for _, o := range x.Old {
				p.Old = append(p.Old, old{Set: o.Set})
			}
			g := get(k)
			g.Places = append(g.Places, p)
			if v, err := project.Build(d, proj, svc, x); err == nil {
				values[k][v] = true
			}
		}
	}
	local("", "", d.Globals)
	for _, n := range slices.Sorted(maps.Keys(d.Projects)) {
		for _, svc := range slices.Sorted(maps.Keys(d.Projects[n].Overrides)) {
			local(n, svc, d.Projects[n].Overrides[svc])
		}
	}
	projects, hasClusters, seen := []map[string]any{}, false, map[string]bool{}
	formulas := []map[string]any{} // templates that are written in a project's onceenv.toml
	used := s.App.LastUsed(s.dirs())
	for _, dir := range s.dirs() {
		base, err := project.Load(filepath.Join(dir, project.ConfigName))
		if err != nil {
			projects = append(projects, map[string]any{"name": filepath.Base(dir), "dir": dir, "error": err.Error(), "envs": []any{}, "used": used[dir]})
			continue
		}
		envs, names := []map[string]any{}, map[string]bool{}
		for _, env := range append([]string{""}, slices.Sorted(maps.Keys(base.Environments))...) {
			c, err := base.For(env)
			if err != nil {
				continue
			}
			t, terr := s.App.Team(c)
			missing := map[string]bool{}
			for _, svc := range c.Scopes() {
				rs, err := project.Resolve(c, d, t, svc)
				if err != nil {
					continue
				}
				for _, r := range rs {
					names[r.VaultKey] = true
					if r.Source == project.SrcTemplate && env == "" && own(c, svc, &r) {
						f := map[string]any{"key": r.Name, "template": r.Template(), "title": base.Project, "dir": dir, "service": svc}
						if r.Err != nil {
							f["error"] = r.Err.Error()
						}
						formulas = append(formulas, f)
					}
					if r.Err != nil || r.Source == project.SrcMissing && !r.Optional {
						missing[r.VaultKey] = true
					}
					if g := all[r.VaultKey]; g != nil || t != nil && t.State.Secrets[r.VaultKey] != nil {
						if g := get(r.VaultKey); !slices.Contains(g.Projects, base.Project) {
							g.Projects = append(g.Projects, base.Project)
						}
					}
				}
			}
			e := map[string]any{"env": env, "team": c.Team.ID != "", "missing": len(missing), "prod": isProd(env)}
			if terr != nil {
				e["error"] = terr.Error()
			}
			envs = append(envs, e)
			if t == nil {
				continue
			}
			hasClusters = hasClusters || app.HasClusters(t)
			if seen[t.ID()] {
				continue
			}
			seen[t.ID()] = true
			for k, x := range t.State.Secrets {
				p := &place{Scope: "team", Project: c.Project, Title: base.Project, Dir: dir, Env: env, Mask: dots, Changed: x.Updated, By: t.State.Name(x.Author),
					Read: t.State.CanRead(me.ID(), k), Edit: t.State.CanEdit(me.ID(), k), Template: t.Template(d.Identity, k)}
				if p.Template != "" {
					p.Mask = "built from " + strings.Join(tmpl.Refs(p.Template), ", ")
				}
				for _, o := range x.Old {
					if o.Sealed != "" {
						p.Old = append(p.Old, old{Version: o.Version})
					}
				}
				g := get(k)
				g.Exposed = g.Exposed || len(x.Exposed) > 0
				if v, err := t.Read(d.Identity, k); err == nil {
					values[k][v] = true
				}
				for _, tg := range t.State.Targets {
					for _, y := range tg.Data {
						if n := t.State.Name(tg.Cluster); y == k && !slices.Contains(p.Clusters, n) {
							p.Clusters = append(p.Clusters, n)
							if !slices.Contains(g.Clusters, n) {
								g.Clusters = append(g.Clusters, n)
							}
						}
					}
				}
				g.Places = append(g.Places, p)
			}
		}
		projects = append(projects, map[string]any{"name": base.Project, "dir": dir, "envs": envs, "used": used[dir], "count": len(names), "services": len(base.Services)})
	}
	secrets := []*secret{}
	for _, k := range slices.Sorted(maps.Keys(all)) {
		all[k].Values = len(values[k])
		secrets = append(secrets, all[k])
	}
	contacts := []map[string]string{}
	for _, n := range slices.Sorted(maps.Keys(d.Contacts)) {
		if p, err := identity.Parse(d.Contacts[n]); err == nil {
			contacts = append(contacts, map[string]string{"name": n, "fingerprint": identity.Fingerprint(p.ID())})
		}
	}
	tpl := []map[string]any{}
	for _, n := range project.TemplateNames() {
		needs := []map[string]any{}
		for _, k := range slices.Sorted(maps.Keys(project.Templates[n].Env)) {
			x := project.Templates[n].Env[k]
			def := ""
			if x.Default != nil {
				def = *x.Default
			}
			needs = append(needs, map[string]any{"key": k, "about": x.Description, "optional": x.Optional, "default": def, "template": x.Template})
		}
		tpl = append(tpl, map[string]any{"id": n, "title": project.Templates[n].Title, "page": project.Page(n), "needs": needs})
	}
	out := map[string]any{"vault": "open", "secrets": secrets, "projects": projects, "contacts": contacts, "templates": tpl, "formulas": formulas, "keyMode": s.App.Store.Mode(),
		"rotations": rotations(d, busy), "clusters": hasClusters, "me": map[string]string{"name": me.Name, "fingerprint": identity.Fingerprint(me.ID()), "text": me.String()}}
	if !d.Backup.IsZero() {
		out["backup"] = d.Backup
	}
	if s.Here != nil {
		out["here"] = s.Here.Root
	}
	if q.Dir != "" {
		p, err := s.projectState(q, me)
		if err != nil {
			out["projectError"] = err.Error()
		} else {
			out["project"] = p
		}
	}
	return out, nil
}

func isProd(env string) bool { return strings.HasPrefix(strings.ToLower(env), "prod") }

// rotations describes unfinished replacements. The values stay out of it.
func rotations(d *vault.Data, busy map[string]bool) []map[string]any {
	out := []map[string]any{}
	for _, id := range slices.SortedFunc(maps.Keys(d.Rotations), func(a, b string) int { return d.Rotations[a].Started.Compare(d.Rotations[b].Started) }) {
		r := d.Rotations[id]
		steps := []map[string]any{}
		for _, x := range r.Steps {
			steps = append(steps, map[string]any{"name": app.StepName(x), "scope": x.Scope, "project": x.Project, "dir": x.Dir, "env": x.Env, "state": x.State, "detail": x.Detail, "clusters": x.Clusters, "first": x.First})
		}
		title, page := project.Provider(r.Key)
		out = append(out, map[string]any{"id": id, "key": r.Key, "started": r.Started, "undone": r.Undone, "busy": busy[id], "steps": steps, "left": len(app.Left(r)), "provider": title, "page": page})
	}
	return out
}

func (s *Server) places(q *req) (any, error) {
	old, err := s.read(q)
	if err != nil {
		return nil, err
	}
	ps, err := s.App.Places(q.Key, old)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	from := ""
	if q.Scope == "team" {
		c, err := s.project(q)
		if err != nil {
			return nil, err
		}
		from = c.Team.ID
	}
	for _, p := range ps {
		by := p.By
		if from != "" && p.TeamID == from && p.Key == q.Key { // the one that the person chose
			by = ""
		}
		out = append(out, map[string]any{"step": p.Step, "name": app.StepName(&p.Step), "same": p.Same, "problem": p.Problem, "by": by, "readers": p.Readers, "clusters": p.Clusters, "prod": isProd(p.Env)})
	}
	return map[string]any{"places": out}, nil
}

// rotateStart takes only places that Places finds now, and never the page's word
// for what is there.
func (s *Server) rotateStart(q *req) (any, error) {
	old, err := s.read(q)
	if err != nil {
		return nil, err
	}
	ps, err := s.App.Places(q.Key, old)
	if err != nil {
		return nil, err
	}
	var steps []vault.Step
	for _, w := range q.Steps {
		i := slices.IndexFunc(ps, func(p app.Place) bool {
			x := p.Step
			return x.Scope == w.Scope && x.Project == w.Project && x.Service == w.Service && x.Dir == w.Dir && x.Env == w.Env && x.Key == w.Key
		})
		if i < 0 || !ps[i].Same || ps[i].Problem != "" {
			return nil, errors.New("a value has changed in the meantime. Close this and look again")
		}
		x := ps[i].Step
		if x.First = w.First; x.First != "" && !slices.Contains(ps[i].Clusters, x.First) {
			return nil, fmt.Errorf("%s does not get this value", x.First)
		}
		steps = append(steps, x)
	}
	id, err := s.App.StartRotation(q.Key, old, q.New, steps)
	if err != nil {
		return nil, err
	}
	s.work(id, false)
	return map[string]string{"id": id}, nil
}

func (s *Server) rotate(q *req) (any, error) {
	s.mu.Lock()
	busy := s.busy[q.ID]
	s.mu.Unlock()
	if busy {
		return nil, errors.New("it is still working. Wait a moment")
	}
	switch q.Action {
	case "continue":
		s.work(q.ID, true)
	case "check": // the same, and the clusters that wait keep waiting
		s.work(q.ID, false)
	case "undo":
		if err := s.App.UndoRotation(q.ID); err != nil {
			return nil, err
		}
		s.work(q.ID, false)
	case "done":
		return nil, s.App.FinishRotation(q.ID, false)
	default:
		return nil, errors.New("unknown action")
	}
	return nil, nil
}

// work goes on with a replacement in the background, whether the window stays open
// or not.
func (s *Server) work(id string, release bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy[id] {
		return
	}
	s.busy[id] = true
	s.jobs.Go(func() {
		s.App.Continue(s.ctx, id, release, s.changed) // what went wrong is in the steps
		s.mu.Lock()
		delete(s.busy, id)
		s.last = time.Now()
		s.mu.Unlock()
		s.changed()
	})
}

func (s *Server) clusters(*req) (any, error) {
	type group struct{ m map[string]any }
	var out []*group
	var wg sync.WaitGroup
	seen := map[string]bool{}
	for _, dir := range s.dirs() {
		base, err := project.Load(filepath.Join(dir, project.ConfigName))
		if err != nil {
			continue
		}
		for _, env := range append([]string{""}, slices.Sorted(maps.Keys(base.Environments))...) {
			c, err := base.For(env)
			if err != nil {
				continue
			}
			t, err := s.App.Team(c)
			if err != nil || t == nil || !app.HasClusters(t) || seen[t.ID()] {
				continue
			}
			seen[t.ID()] = true
			g := &group{map[string]any{"project": base.Project, "env": env, "prod": isProd(env)}}
			out = append(out, g)
			wg.Go(func() {
				ctx, stop := context.WithTimeout(s.ctx, 10*time.Second)
				defer stop()
				if _, err := s.App.Pull(ctx, c, false); err != nil {
					g.m["error"] = err.Error()
				} else if t, err = s.App.Team(c); err != nil {
					g.m["error"] = err.Error()
					return
				}
				sts, err := s.App.Snapshot(ctx, c, t)
				if err != nil {
					g.m["error"] = err.Error()
				}
				rows := []map[string]any{}
				for _, st := range sts {
					ts, ok := []map[string]any{}, true
					for _, x := range t.State.TargetsOf(st.ID) {
						w, good := app.TargetState(t, x, st.Targets[x.Name])
						ok = ok && good
						ts = append(ts, map[string]any{"name": x.Name, "namespace": x.Namespace, "secret": x.Secret, "state": w, "ok": good})
					}
					r := map[string]any{"name": st.Name, "targets": ts, "ok": ok, "never": st.Heard.IsZero()}
					if !st.Heard.IsZero() {
						r["heard"] = st.Heard
						r["silent"] = time.Since(st.Heard) > 15*time.Minute // three times its usual
					}
					rows = append(rows, r)
				}
				g.m["clusters"] = rows
			})
		}
	}
	wg.Wait()
	res := []map[string]any{}
	for _, g := range out {
		res = append(res, g.m)
	}
	return res, nil
}

type envFile struct {
	File    string   `json:"file"`
	Service string   `json:"service"`
	Keys    []string `json:"keys"`
	Error   string   `json:"error"`
	New     bool     `json:"new"` // the project does not have this service yet
	Env     string   `json:"env"` // the environment in its name, if that is not development
}

// envOf reads .env.production.local as production. Later ranks win, as in the tools
// that read these files.
func envOf(name string) (env string, rank int) {
	env, local := strings.CutSuffix(strings.TrimPrefix(strings.TrimPrefix(name, ".env"), "."), "local")
	if env = strings.TrimSuffix(env, "."); local {
		rank = 2
	}
	switch strings.ToLower(env) {
	case "":
		return "", rank
	case "dev", "development":
		return "", rank + 1
	}
	return env, rank + 4
}

// folder opens the system's own folder dialog and says what is in the chosen
// folder: names, never values. The page cannot name a folder itself, unless this
// computer has no such dialog.
func (s *Server) folder(q *req) (any, error) {
	ctx, stop := context.WithTimeout(s.ctx, 5*time.Minute)
	defer stop()
	dir, err := s.choose(ctx)
	if errors.Is(err, errNoDialog) {
		if q.Dir == "" {
			return map[string]bool{"type": true}, nil
		}
		dir, err = q.Dir, nil
	}
	if err != nil || dir == "" {
		return map[string]bool{"cancelled": true}, err
	}
	if !filepath.IsAbs(dir) {
		return nil, errors.New("enter the full path of the folder")
	}
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return nil, errors.New("there is no such folder")
	}
	return s.look(dir)
}

// look says what is in a folder that the person chose, or that is a project.
func (s *Server) look(dir string) (any, error) {
	s.mu.Lock()
	s.last, s.picked[dir] = time.Now(), true
	s.mu.Unlock()
	c, name, err := configIn(dir)
	if err != nil {
		return nil, err
	}
	files, _, err := envFiles(dir, c)
	if err != nil {
		return nil, err
	}
	return map[string]any{"dir": dir, "name": name, "known": c != nil, "files": files}, nil
}

func configIn(dir string) (*project.Config, string, error) {
	f := filepath.Join(dir, project.ConfigName)
	if _, err := os.Stat(f); errors.Is(err, fs.ErrNotExist) {
		return nil, app.NameFor(dir), nil
	}
	c, err := project.Load(f)
	if err != nil {
		return nil, "", err
	}
	return c, c.Project, nil
}

// isEnv reports whether a file holds values, and is not an example.
func isEnv(e fs.DirEntry) bool {
	n := e.Name()
	return e.Type().IsRegular() && (n == ".env" || strings.HasPrefix(n, ".env.")) &&
		!slices.ContainsFunc([]string{"example", "sample", "template", "dist"}, func(x string) bool { return strings.Contains(n, x) })
}

// Folders that tools fill, with other people's files in them.
var notOurs = []string{"node_modules", "vendor", "dist", "build", "out", "target", "venv", "__pycache__", "bower_components"}

const (
	deepest  = 6     // folders below the project
	mostDirs = 20000 // then it is not a project, but somebody's whole disk
)

// nested finds the folders of a monorepo that have a .env file and that the
// project does not know as a service yet. It returns a name for each. It does not
// follow links, and it does not enter other repositories or other projects.
func nested(dir string, known map[string]string) (map[string]string, error) {
	have, taken := map[string]bool{".": true}, map[string]bool{}
	for n, p := range known {
		have[filepath.Clean(p)], taken[n] = true, true
	}
	var found []string
	dirs := 0
	err := filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			if p != dir && (e == nil || e.IsDir()) {
				return fs.SkipDir // not readable, so not ours to import
			}
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if !e.IsDir() {
			if at := filepath.Dir(rel); isEnv(e) && !have[at] {
				have[at], found = true, append(found, at)
			}
			return nil
		}
		if rel == "." {
			return nil
		}
		if dirs++; dirs > mostDirs {
			return errors.New("this folder is too large to look through. Choose the folder of one project")
		}
		if strings.HasPrefix(e.Name(), ".") || slices.Contains(notOurs, e.Name()) || strings.Count(rel, string(filepath.Separator)) >= deepest {
			return fs.SkipDir
		}
		for _, x := range []string{".git", project.ConfigName} {
			if _, err := os.Lstat(filepath.Join(p, x)); err == nil {
				return fs.SkipDir
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	name := func(p string) string { return strings.ReplaceAll(app.NameFor(p), ".", "-") }
	for _, p := range found { // the folder's own name, or its whole path if that is taken
		n := name(filepath.Base(p))
		if n == "" || taken[n] {
			n = name(strings.ReplaceAll(filepath.ToSlash(p), "/", "-"))
		}
		for i := 2; !project.ValidName(n) || taken[n]; i++ {
			n = fmt.Sprintf("part-%d", i)
		}
		out[n], taken[n] = p, true
	}
	return out, nil
}

// envFiles reads the .env files of a project, of its services, and of folders that
// could become services.
func envFiles(dir string, c *project.Config) ([]envFile, map[string][]project.Pair, error) {
	where := map[string]string{"": "."}
	if c != nil {
		for n, x := range c.Services {
			where[n] = x.Path
		}
	}
	more, err := nested(dir, where)
	if err != nil {
		return nil, nil, err
	}
	maps.Copy(where, more)
	out, pairs := []envFile{}, map[string][]project.Pair{}
	for _, svc := range slices.Sorted(maps.Keys(where)) {
		if svc != "" && where[svc] == "" {
			continue
		}
		es, err := os.ReadDir(filepath.Join(dir, where[svc]))
		if err != nil {
			if svc == "" {
				return nil, nil, err
			}
			continue
		}
		for _, e := range es {
			n := e.Name()
			if !isEnv(e) {
				continue
			}
			f := envFile{File: filepath.ToSlash(filepath.Join(where[svc], n)), Service: svc, New: more[svc] != "", Keys: []string{}}
			f.Env, _ = envOf(n)
			if i, err := e.Info(); err != nil || i.Size() > 1<<20 {
				f.Error = "it is too large"
			} else if b, err := os.ReadFile(filepath.Join(dir, f.File)); err != nil {
				f.Error = "it cannot be read"
			} else if ps, err := project.ParseDotenv(string(b)); err != nil {
				f.Error = err.Error()
			} else {
				for _, p := range ps {
					f.Keys = append(f.Keys, p.Key)
				}
				pairs[f.File] = ps
			}
			out = append(out, f)
		}
	}
	slices.SortStableFunc(out, func(a, b envFile) int {
		_, x := envOf(filepath.Base(a.File))
		_, y := envOf(filepath.Base(b.File))
		return cmp.Or(strings.Compare(a.Service, b.Service), x-y)
	})
	return out, pairs, nil
}

func (s *Server) importFiles(q *req) (any, error) {
	s.mu.Lock()
	ok := s.picked[q.Dir]
	s.mu.Unlock()
	if !ok {
		return nil, errors.New("choose the folder first")
	}
	c, _, err := configIn(q.Dir)
	if err != nil {
		return nil, err
	}
	if c == nil {
		if !project.ValidName(q.Name) {
			return nil, errors.New("a project name has letters, digits, dots, dashes and underscores")
		}
	}
	files, pairs, err := envFiles(q.Dir, c)
	if err != nil {
		return nil, err
	}
	envs := map[string]bool{}
	for _, f := range q.Files { // look at all of them before touching anything
		i := slices.IndexFunc(files, func(x envFile) bool { return x.File == f })
		if i < 0 {
			return nil, fmt.Errorf("%s is not there any more", f)
		}
		if e := files[i].Error; e != "" {
			return nil, fmt.Errorf("%s: %s. Nothing was imported", f, e)
		}
		envs[files[i].Env] = true
	}
	if len(envs) > 1 { // they have the same names, so one would silently replace the other
		return nil, fmt.Errorf("these files are for different environments (%s). Import one environment at a time. Nothing was imported",
			strings.Trim(strings.Join(slices.Sorted(maps.Keys(envs)), ", "), ", "))
	}
	if c == nil {
		if err := project.NewConfig(q.Dir, q.Name); err != nil {
			return nil, err
		}
		if c, _, err = configIn(q.Dir); err != nil {
			return nil, err
		}
	}
	if err := s.App.Register(c); err != nil {
		return nil, err
	}
	n, merged := 0, map[string][]project.Pair{}
	for _, f := range files {
		if !slices.Contains(q.Files, f.File) {
			continue
		}
		if f.New && c.Services[f.Service].Path == "" {
			if err := c.AddService(f.Service, filepath.Dir(f.File)); err != nil {
				return nil, fmt.Errorf("%s: %w", f.File, err)
			}
		}
		// In the project, and not for every project: that is a choice of its own.
		done, err := s.App.ImportInto(c, f.Service, pairs[f.File], "project")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.File, err)
		}
		n += len(done)
		merged[f.Service] = append(merged[f.Service], pairs[f.File]...)
		if c, _, err = configIn(q.Dir); err != nil {
			return nil, err
		}
	}
	if _, _, err := c.WriteExamples(false); err != nil {
		return nil, err
	}
	out := map[string]any{"count": n, "dir": c.Root}
	if q.Delete {
		for svc, ps := range merged {
			if err := s.App.ReadsBack(c, svc, ps); err != nil {
				return nil, fmt.Errorf("imported, but no file was deleted: %w", err)
			}
		}
		for _, f := range q.Files {
			if err := os.Remove(filepath.Join(q.Dir, f)); err != nil {
				return nil, fmt.Errorf("imported, but: %w", err)
			}
		}
	}
	return out, nil
}
