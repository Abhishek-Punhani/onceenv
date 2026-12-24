package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/project"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
	"github.com/Abhishek-Punhani/onceenv/internal/tmpl"
	"github.com/Abhishek-Punhani/onceenv/internal/vault"
	"github.com/gofrs/flock"
)

// Replacing a value everywhere takes several steps that cannot be one: values on
// this computer, team files, hubs, clusters. So it is a list of small steps that
// is kept in the vault. Each step first looks at what is there now, so doing it
// twice is the same as doing it once, and a crash at any point loses nothing.

// States of a step.
const (
	StepWaiting = "waiting" // nothing done yet
	StepFirst   = "first"   // one cluster has it, the others wait for a yes
	StepSent    = "sent"    // saved, but not confirmed by every cluster
	StepDone    = "done"
	StepFailed  = "failed"
)

// Place is somewhere a value can be.
type Place struct {
	vault.Step
	Same     bool     // it has the value in question, or contains it
	Problem  string   // why it cannot be changed from here
	Clusters []string // who receives it
	By       string   // who set a shared value, unless it was me
	TeamID   string
	Readers  int // how many other people can read it
}

// shortest is the length from which a value is looked for inside longer ones. A
// short one would be found by chance.
const shortest = 8

// inside reports whether old is a part of v, and gives v with new in its place.
func inside(v, old, new string) (string, bool) {
	if len(old) < shortest || v == old {
		return v, false
	}
	isURL := strings.Contains(v, "://")
	if e := tmpl.Escape(old); e != old && strings.Contains(v, e) {
		return strings.ReplaceAll(v, e, tmpl.Escape(new)), true
	}
	if !strings.Contains(v, old) {
		return v, false
	}
	if isURL {
		new = tmpl.Escape(new)
	}
	return strings.ReplaceAll(v, old, new), true
}

// Places finds every place that has value, under any name, and every place that has
// key, with any value. An empty value finds only by name.
func (a *App) Places(key, value string) ([]Place, error) {
	d := a.Store.Data()
	var out []Place
	local := func(st vault.Step, m map[string]*vault.Secret) {
		for _, k := range slices.Sorted(maps.Keys(m)) {
			s := m[k]
			if s.Built { // it follows its parts by itself
				continue
			}
			p := Place{Step: st}
			p.Key, p.Same = k, value != "" && s.Value == value
			if _, in := inside(s.Value, value, ""); in {
				p.Same, p.Inside = true, true
			}
			if p.Same || k == key {
				out = append(out, p)
			}
		}
	}
	local(vault.Step{Scope: "global"}, d.Globals)
	for _, n := range slices.Sorted(maps.Keys(d.Projects)) {
		for _, svc := range slices.Sorted(maps.Keys(d.Projects[n].Overrides)) {
			local(vault.Step{Scope: "project", Project: n, Service: svc}, d.Projects[n].Overrides[svc])
		}
	}
	me, err := a.Me()
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, dir := range a.Dirs() {
		base, err := project.Load(filepath.Join(dir, project.ConfigName))
		if err != nil {
			continue
		}
		for _, env := range append([]string{""}, slices.Sorted(maps.Keys(base.Environments))...) {
			c, err := base.For(env)
			if err != nil || c.Team.ID == "" || seen[c.Team.ID] { // two checkouts of one project
				continue
			}
			st := vault.Step{Scope: "team", Project: base.Project, Dir: dir, Env: env}
			t, err := a.Team(c)
			if err != nil {
				st.Key = key
				out = append(out, Place{Step: st, Problem: "cannot be read: " + err.Error()})
				continue
			}
			seen[t.ID()] = true
			for _, k := range slices.Sorted(maps.Keys(t.State.Secrets)) {
				p := Place{Step: st}
				p.Key = k
				v, err := t.Read(d.Identity, k)
				if err == nil {
					if t.Template(d.Identity, k) != "" {
						continue
					}
					p.Same = value != "" && v == value
					if _, in := inside(v, value, ""); in {
						p.Same, p.Inside = true, true
					}
				}
				if !p.Same && k != key {
					continue
				}
				switch {
				case err != nil:
					p.Problem = "you may not read it, so onceenv cannot tell whether it is the same value"
				case !t.State.CanEdit(me.ID(), k):
					p.Problem = "you may not change it"
				}
				if x := t.State.Secrets[k]; x.Author != me.ID() {
					p.By = t.State.Name(x.Author)
				}
				for _, r := range t.State.Readers(k) {
					if m := t.State.Members[r.ID()]; r.ID() != me.ID() && (m == nil || m.Machine == nil) {
						p.Readers++
					}
				}
				p.TeamID = t.ID()
				uses := append(t.Follows(d.Identity, k), k)
				for _, g := range t.State.Targets {
					for _, x := range g.Data {
						if n := t.State.Name(g.Cluster); slices.Contains(uses, x) && !slices.Contains(p.Clusters, n) {
							p.Clusters = append(p.Clusters, n)
						}
					}
				}
				slices.Sort(p.Clusters)
				out = append(out, p)
			}
		}
	}
	return out, nil
}

// StartRotation notes what is to be replaced, before anything is. Nothing has
// changed yet when it returns.
func (a *App) StartRotation(key, old, new string, steps []vault.Step) (string, error) {
	if err := errors.Join(checkKey(key), CleanValue(old), CleanValue(new)); err != nil {
		return "", err
	}
	if old == new {
		return "", errors.New("the new value is the same as the old one")
	}
	if len(steps) == 0 {
		return "", errors.New("choose at least one place")
	}
	b := make([]byte, 8)
	rand.Read(b)
	id := hex.EncodeToString(b)
	return id, a.Store.Update(func(d *vault.Data) error {
		r := &vault.Rotation{Key: key, Old: old, New: new, Started: time.Now().UTC()}
		for _, s := range steps {
			for _, o := range d.Rotations {
				for _, x := range o.Steps {
					if x.Scope == s.Scope && x.Project == s.Project && x.Service == s.Service && x.Dir == s.Dir && x.Env == s.Env && x.Key == s.Key {
						return fmt.Errorf("%s is already being replaced there: finish or undo that first", s.Key)
					}
				}
			}
			s.State, s.Detail, s.Clusters = StepWaiting, "", nil
			r.Steps = append(r.Steps, &s)
		}
		d.Rotations[id] = r
		return nil
	})
}

var errMoved = errors.New("someone changed this value in the meantime. Look at the new one first")

// next says what a place should hold now. ok is false if there is nothing to do.
func next(r *vault.Rotation, s *vault.Step, now string) (want string, ok bool, err error) {
	from, to := r.Old, r.New
	if r.Undone {
		from, to = to, from
	}
	moved := errMoved
	if r.Undone {
		moved = nil // whatever is there now is not ours to take back
	}
	if s.Inside {
		probe := now
		if strings.Contains(to, from) { // or "secret1" inside "secret12" would be replaced again and again
			probe = strings.ReplaceAll(strings.ReplaceAll(now, to, "\x00"), tmpl.Escape(to), "\x00")
		}
		if _, there := inside(probe, from, to); there {
			want, _ = inside(now, from, to)
			return want, true, nil
		}
		if _, there := inside(now, to, ""); there {
			return now, false, nil
		}
		return now, false, moved
	}
	switch now {
	case to:
		return now, false, nil
	case from:
		return to, true, nil
	}
	return now, false, moved
}

// Continue does what is left of a rotation, as far as it can. With release, places
// where one cluster went first are opened to the others. told is called after
// every step.
func (a *App) Continue(ctx context.Context, id string, release bool, told func()) error {
	if told == nil {
		told = func() {}
	}
	unlock, err := a.lockRotation(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if err := a.Store.Reload(); err != nil { // another one may have worked on it
		return err
	}
	r := a.Store.Data().Rotations[id]
	if r == nil {
		return errors.New("this replacement is finished, or was never started")
	}
	// Values on this computer, all in one write.
	if err := a.Store.Update(func(d *vault.Data) error {
		r := d.Rotations[id]
		if r == nil {
			return errors.New("this replacement is finished")
		}
		for _, s := range r.Steps {
			if s.Scope == "team" || s.State == StepDone {
				continue
			}
			var cur *vault.Secret
			if s.Scope == "global" {
				cur = d.Globals[s.Key]
			} else if p := d.Projects[s.Project]; p != nil {
				cur = p.Overrides[s.Service][s.Key]
			}
			if cur == nil || cur.Built {
				s.State, s.Detail = StepFailed, "it is no longer there"
				continue
			}
			want, change, err := next(r, s, cur.Value)
			if err != nil {
				s.State, s.Detail = StepFailed, err.Error()
				continue
			}
			if change {
				n := *cur
				n.Value, n.Updated = want, time.Now().UTC()
				m := d.Globals
				if s.Scope == "project" {
					m = place(d, s.Project, s.Service)
				}
				vault.Put(m, s.Key, &n)
			}
			s.State, s.Detail = StepDone, ""
		}
		return nil
	}); err != nil {
		return err
	}
	told()
	type where struct{ dir, env string }
	var groups []where
	for _, s := range r.Steps {
		if w := (where{s.Dir, s.Env}); s.Scope == "team" && s.State != StepDone && !slices.Contains(groups, w) {
			groups = append(groups, w)
		}
	}
	for _, w := range groups {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := a.rotateTeam(ctx, id, w.dir, w.env, release, told); err != nil {
			return err
		}
		told()
	}
	return a.Store.Update(func(d *vault.Data) error {
		if r := d.Rotations[id]; r != nil && r.Undone && len(Left(r)) == 0 {
			delete(d.Rotations, id)
		}
		return nil
	})
}

// mark changes the steps of one team in the vault.
func (a *App) mark(id, dir, env string, fn func(*vault.Step)) error {
	return a.Store.Update(func(d *vault.Data) error {
		r := d.Rotations[id]
		if r == nil {
			return errors.New("this replacement is finished")
		}
		for _, s := range r.Steps {
			if s.Scope == "team" && s.Dir == dir && s.Env == env && s.State != StepDone {
				fn(s)
			}
		}
		return nil
	})
}

func (a *App) rotateTeam(ctx context.Context, id, dir, env string, release bool, told func()) error {
	fail := func(err error) error {
		if ctx.Err() != nil { // the program was closed. Whether the hub has it, the next look will tell
			err = errors.New("it was stopped before it was finished")
		}
		return a.mark(id, dir, env, func(s *vault.Step) {
			if s.State == StepWaiting || s.State == StepFailed {
				s.State = StepFailed
			}
			s.Detail = err.Error()
		})
	}
	c, err := project.Load(filepath.Join(dir, project.ConfigName))
	if err == nil {
		c, err = c.For(env)
	}
	if err != nil {
		return fail(err)
	}
	r := a.Store.Data().Rotations[id]
	if r == nil {
		return errors.New("this replacement is finished")
	}
	var steps []*vault.Step
	for _, s := range r.Steps {
		if s.Scope == "team" && s.Dir == dir && s.Env == env && s.State != StepDone {
			steps = append(steps, s)
		}
	}
	nothing := errors.New("nothing to change")
	apart := map[string]string{} // key -> why it could not be done, although the others were
	cctx, stop := context.WithTimeout(ctx, time.Minute)
	t, _, err := a.Change(cctx, c, false, func(t *team.Team, me *identity.Private) error {
		did := false
		for _, s := range steps {
			now, err := t.Read(me, s.Key)
			if err != nil {
				apart[s.Key] = err.Error()
				continue
			}
			want, change, err := next(r, s, now)
			if err != nil {
				apart[s.Key] = err.Error()
				continue
			}
			x := t.State.Secrets[s.Key]
			switch {
			case change:
				var first []string
				if s.First != "" && !r.Undone {
					id, err := FindMember(t, s.First)
					if err != nil {
						apart[s.Key] = err.Error()
						continue
					}
					first = []string{id}
				}
				// Not for undo: going back does not make an exposed value safe again.
				if err := t.PutFirst(me, s.Key, want, !r.Undone, first); err != nil {
					apart[s.Key] = err.Error()
					continue
				}
				did = true
			case len(x.First) > 0 && (release || r.Undone):
				if err := t.Release(me, s.Key); err != nil {
					apart[s.Key] = err.Error()
					continue
				}
				did = true
			}
		}
		if !did {
			return nothing
		}
		return nil
	})
	stop()
	if errors.Is(err, nothing) {
		if t, err = a.Team(c); err == nil && t == nil {
			err = ErrNoTeam
		}
	}
	if err != nil {
		return fail(err)
	}
	var keys []string
	if err := a.mark(id, dir, env, func(s *vault.Step) {
		if why := apart[s.Key]; why != "" {
			s.State, s.Detail = StepFailed, why
			return
		}
		keys = append(keys, s.Key)
		s.State, s.Detail = StepSent, ""
		if x := t.State.Secrets[s.Key]; x != nil && len(x.First) > 0 {
			s.State = StepFirst
		}
	}); err != nil {
		return err
	}
	told()
	if len(keys) == 0 {
		return nil
	}
	got := map[string]string{}
	if OnHub(c, t) {
		dctx, stop := context.WithTimeout(ctx, ConfirmWithin)
		got, err = a.Delivered(dctx, c, t, keys)
		stop()
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return a.mark(id, dir, env, func(s *vault.Step) {
				if slices.Contains(keys, s.Key) {
					s.Detail = "saved, but the clusters could not be asked: " + err.Error()
				}
			})
		}
	}
	bad := false
	for _, w := range got {
		bad = bad || w != ""
	}
	return a.mark(id, dir, env, func(s *vault.Step) {
		if !slices.Contains(keys, s.Key) {
			return
		}
		s.Clusters, s.Detail = got, ""
		if !OnHub(c, t) {
			s.Detail = "Commit " + c.TeamFile() + ", so that your team gets it"
		}
		if s.State == StepSent && !bad {
			s.State = StepDone
		}
	})
}

// ConfirmWithin is how long to wait for clusters. A variable for the tests.
var ConfirmWithin = 45 * time.Second

// lockRotation makes sure that one onceenv at a time works on replacements. Without
// it, one that goes on could overtake another that goes back. The system lets go
// of the lock if the program dies.
func (a *App) lockRotation(ctx context.Context) (func(), error) {
	l := flock.New(filepath.Join(a.Home, ".rotate.lock"))
	if ok, err := l.TryLockContext(ctx, 100*time.Millisecond); err != nil && ctx.Err() == nil {
		return nil, err
	} else if !ok {
		return nil, errors.New("onceenv is still working on a replacement, in another window or terminal. Try again in a moment")
	}
	return func() { l.Unlock() }, nil
}

// UndoRotation turns a rotation around: Continue then puts the old value back
// wherever the new one arrived.
func (a *App) UndoRotation(id string) error {
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	unlock, err := a.lockRotation(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	return a.Store.Update(func(d *vault.Data) error {
		r := d.Rotations[id]
		if r == nil {
			return errors.New("this replacement is finished. To go back now, undo each value")
		}
		if r.Undone {
			return nil
		}
		r.Undone = true
		// All of them, also those that seem not to have run: a hub may have taken a
		// change and lost the connection before it could say so.
		for _, s := range r.Steps {
			s.State, s.Detail, s.Clusters = StepWaiting, "", nil
		}
		return nil
	})
}

// Left lists what stops a rotation from being finished.
func Left(r *vault.Rotation) []string {
	var out []string
	for _, s := range r.Steps {
		if s.State == StepDone {
			continue
		}
		w := s.Detail
		for _, n := range slices.Sorted(maps.Keys(s.Clusters)) {
			if x := s.Clusters[n]; x != "" {
				w = n + ": " + x
			}
		}
		if w == "" {
			w = s.State
		}
		out = append(out, StepName(s)+": "+w)
	}
	return out
}

// StepName says where a step is.
func StepName(s *vault.Step) string {
	n := map[string]string{"global": "every project", "project": s.Project, "team": s.Project + ", shared"}[s.Scope]
	if s.Service != "" {
		n += "/" + s.Service
	}
	if s.Env != "" {
		n = s.Project + ", " + s.Env
	}
	n = s.Key + " in " + n
	if s.Inside {
		n = "inside " + n
	}
	return n
}

// FinishRotation forgets a rotation, and with it the old value. It says no while a
// place still uses the old one, because the next thing people do is to switch
// that off. force is for a place that will never answer.
func (a *App) FinishRotation(id string, force bool) error {
	return a.Store.Update(func(d *vault.Data) error {
		r := d.Rotations[id]
		if r == nil {
			return nil
		}
		if l := Left(r); len(l) > 0 && !force {
			return fmt.Errorf("not everything has the new value yet, so keep the old one on: %s", strings.Join(l, "; "))
		}
		delete(d.Rotations, id)
		return nil
	})
}
