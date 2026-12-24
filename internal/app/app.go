// Package app holds the operations behind both the CLI and the web UI.
package app

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/broker"
	"github.com/Abhishek-Punhani/onceenv/internal/fsx"
	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/project"
	"github.com/Abhishek-Punhani/onceenv/internal/scan"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
	"github.com/Abhishek-Punhani/onceenv/internal/vault"
	"github.com/gofrs/flock"
)

// Home is where onceenv keeps its vault and logs.
func Home() (string, error) {
	if h := os.Getenv("ONCEENV_HOME"); h != "" {
		return filepath.Abs(h)
	}
	d, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "onceenv"), nil
}

// App is an open vault plus the operations on it.
type App struct {
	Home  string
	Store *vault.Store
}

// Me returns this user's public identity.
func (a *App) Me() (*identity.Public, error) { return a.Store.Data().Identity.Public() }

// CleanValue rejects values that cannot be passed in an environment variable.
func CleanValue(v string) error {
	if v == "" {
		return errors.New("the value is empty")
	}
	if strings.ContainsRune(v, 0) {
		return errors.New("the value contains a NUL byte, which an environment variable cannot hold")
	}
	return nil
}

func checkKey(k string) error {
	if !team.ValidKey(k) {
		return fmt.Errorf("%q is not a valid variable name", k)
	}
	return nil
}

// SetGlobal stores a default for every project.
func (a *App) SetGlobal(key, value, note string, public bool) error {
	if err := errors.Join(checkKey(key), CleanValue(value)); err != nil {
		return err
	}
	return a.Store.Update(func(d *vault.Data) error {
		if old := d.Globals[key]; old != nil && note == "" {
			note = old.Note
		}
		vault.Put(d.Globals, key, &vault.Secret{Value: value, Note: note, Public: public, Updated: time.Now().UTC()})
		return nil
	})
}

// SetOverride stores a value for one project, or for one of its services.
func (a *App) SetOverride(proj, service, key, value string, public bool) error {
	if err := errors.Join(checkKey(key), CleanValue(value)); err != nil {
		return err
	}
	return a.Store.Update(func(d *vault.Data) error {
		vault.Put(place(d, proj, service), key, &vault.Secret{Value: value, Public: public, Updated: time.Now().UTC()})
		return nil
	})
}

// Remove deletes a global (proj "") or an override.
func (a *App) Remove(proj, service, key string) error {
	return a.Store.Update(func(d *vault.Data) error {
		m := d.Globals
		if proj != "" {
			m = d.Project(proj).Overrides[service]
		}
		if m[key] == nil {
			return fmt.Errorf("%s is not set there", key)
		}
		delete(m, key)
		return nil
	})
}

// Approve lets a checkout read the given vault keys.
func (a *App) Approve(c *project.Config, keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	return a.Store.Update(func(d *vault.Data) error {
		p := d.Project(c.Project)
		l := append(slices.Clone(p.Approved[c.Root]), keys...)
		slices.Sort(l)
		p.Approved[c.Root] = slices.Compact(l)
		return nil
	})
}

// VaultKeys lists the vault names a scope asks for.
func VaultKeys(c *project.Config, service string) ([]string, error) {
	needs, err := c.Needs(service)
	if err != nil {
		return nil, err
	}
	var out []string
	for n, x := range needs {
		if x.From != "" {
			n = x.From
		}
		out = append(out, n)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func teamPath(c *project.Config) string { return filepath.Join(c.Root, c.TeamFile()) }

// ReadTeam loads and verifies the team file without looking at the pin.
func ReadTeam(c *project.Config) (*team.Team, error) {
	b, err := os.ReadFile(teamPath(c))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("onceenv.toml names a team, but %s is missing", c.TeamFile())
	}
	if err != nil {
		return nil, err
	}
	return team.Load(b)
}

// Team returns the verified team of a project, or nil if it has none. It moves
// the pin forward.
func (a *App) Team(c *project.Config) (*team.Team, error) {
	if c.Team.ID == "" {
		if p := a.Store.Data().Projects[c.Project]; p != nil && p.TeamID != "" {
			return nil, fmt.Errorf("project %q has a team on this machine, but onceenv.toml no longer names it", c.Project)
		}
		return nil, nil
	}
	t, err := ReadTeam(c)
	if err != nil {
		return nil, err
	}
	pin, err := project.CheckTeam(c, a.Store.Data(), t)
	if err != nil {
		return nil, err
	}
	if pin != nil {
		if err := a.pin(t.ID(), pin); err != nil {
			return nil, err
		}
	}
	// Know every checkout whose shared values this computer uses. Otherwise a
	// replacement would miss one, and say that the old key can be switched off.
	if p := a.Store.Data().Projects[c.Project]; p == nil || p.Approved[c.Root] == nil {
		if err := a.Register(c); err != nil {
			return nil, err
		}
	}
	return t, nil
}

func (a *App) pin(id string, p *vault.Pin) error {
	return a.Store.Update(func(d *vault.Data) error {
		if old := d.Teams[id]; old != nil && old.Seq > p.Seq {
			return nil // another process has already accepted a later one
		}
		d.Teams[id] = p
		return nil
	})
}

// saveTeam writes the file first and pins it second. After a crash in between,
// the pin is behind the file, which is accepted.
func (a *App) saveTeam(c *project.Config, t *team.Team) error {
	if err := fsx.WriteAtomic(teamPath(c), t.Bytes(), 0o644); err != nil {
		return err
	}
	seq, h := t.Head()
	return a.Store.Update(func(d *vault.Data) error {
		d.Teams[t.ID()] = &vault.Pin{Name: t.State.Project, OwnerID: t.State.Founder, Seq: seq, Hash: h}
		d.Project(c.Project).TeamID = t.ID()
		return nil
	})
}

// ErrNoTeam means the project is not shared.
var ErrNoTeam = errors.New("this project has no team yet: run `onceenv team create`")

// EditTeam changes the team file under a lock.
func (a *App) EditTeam(c *project.Config, fn func(*team.Team, *identity.Private) error) error {
	l := flock.New(filepath.Join(a.Home, ".team.lock"))
	if err := l.Lock(); err != nil {
		return err
	}
	defer l.Unlock()
	t, err := a.Team(c)
	if err != nil {
		return err
	}
	if t == nil {
		return ErrNoTeam
	}
	if err := fn(t, a.Store.Data().Identity); err != nil {
		return err
	}
	return a.saveTeam(c, t)
}

// CreateTeam starts sharing a project.
func (a *App) CreateTeam(c *project.Config) (*team.Team, error) {
	if c.Team.ID != "" {
		return nil, errors.New("this project already has a team")
	}
	if _, err := os.Stat(teamPath(c)); err == nil {
		return nil, fmt.Errorf("%s already exists", c.TeamFile())
	}
	if a.Store.Data().Identity.Name == "" {
		return nil, errors.New("set your name first: onceenv id --name \"Your Name\"")
	}
	t, err := team.Create(c.Project, a.Store.Data().Identity)
	if err != nil {
		return nil, err
	}
	if err := a.saveTeam(c, t); err != nil {
		return nil, err
	}
	return t, c.SetTeam(t.ID())
}

// Trust pins a team after the user confirmed the owner's fingerprint.
func (a *App) Trust(c *project.Config, fingerprint string) (*team.Team, error) {
	t, err := ReadTeam(c)
	if err != nil {
		return nil, err
	}
	if t.ID() != c.Team.ID {
		return nil, errors.New("onceenv.toml and " + c.TeamFile() + " name different teams")
	}
	if !identity.MatchFingerprint(fingerprint, t.State.Founder) {
		return nil, errors.New("that is not the fingerprint of the person who founded this team. Do not use this file until you know why")
	}
	if old := a.Store.Data().Teams[t.ID()]; old != nil && !t.Contains(old.Seq, old.Hash) {
		return nil, team.ErrDiverged
	}
	seq, h := t.Head()
	return t, a.Store.Update(func(d *vault.Data) error {
		d.Teams[t.ID()] = &vault.Pin{Name: t.State.Project, OwnerID: t.State.Founder, Seq: seq, Hash: h}
		d.Project(c.Project).TeamID = t.ID()
		return nil
	})
}

// MergeTeam resolves a split. oursRaw is this side's file from before the pull.
func (a *App) MergeTeam(c *project.Config, oursRaw []byte) (team.Replayed, error) {
	var r team.Replayed
	theirs, err := ReadTeam(c)
	if err != nil {
		return r, err
	}
	pin := a.Store.Data().Teams[theirs.ID()]
	if pin == nil {
		return r, project.ErrUntrusted
	}
	if theirs.Contains(pin.Seq, pin.Hash) {
		return r, nil
	}
	ours, err := team.Load(oursRaw)
	if err != nil {
		return r, fmt.Errorf("this side's copy: %w", err)
	}
	if !ours.Contains(pin.Seq, pin.Hash) {
		return r, errors.New("that is not the version this machine last accepted: pass the file from your own last commit")
	}
	out, r, err := team.Merge(ours, theirs, a.Store.Data().Identity)
	if err != nil {
		return r, err
	}
	return r, a.saveTeam(c, out)
}

// AddContact stores someone's public identity after its fingerprint was checked.
func (a *App) AddContact(name, text, fingerprint string) (*identity.Public, error) {
	pub, err := identity.Parse(text)
	if err != nil {
		return nil, err
	}
	if name == "" {
		name = pub.Name
	}
	if name = strings.TrimSpace(name); name == "" || strings.ContainsAny(name, "\r\n\t") {
		return nil, errors.New("give the contact a name")
	}
	if !identity.MatchFingerprint(fingerprint, pub.ID()) {
		return nil, errors.New("the fingerprint does not match. Ask them to read it to you again, by voice or in person. " +
			"If it still differs, someone may have changed the text on the way")
	}
	pub.Name = name // the label this user chose, not one the sender claims
	return pub, a.Store.Update(func(d *vault.Data) error {
		if old, ok := d.Contacts[name]; ok {
			if p, err := identity.Parse(old); err == nil && p.ID() != pub.ID() {
				return fmt.Errorf("you already have a different %q: remove it first if they really have a new key", name)
			}
		}
		d.Contacts[name] = pub.String()
		return nil
	})
}

// Contact finds a verified contact by name.
func (a *App) Contact(name string) (*identity.Public, error) {
	s, ok := a.Store.Data().Contacts[name]
	if !ok {
		return nil, fmt.Errorf("no contact named %q: ask them to run `onceenv id`, then run `onceenv contact add`", name)
	}
	return identity.Parse(s)
}

// FindMember finds a team member by name or by the start of the fingerprint.
func FindMember(t *team.Team, who string) (string, error) {
	var hits []string
	for id, m := range t.State.Members {
		if m.Public.Name == who || (len(who) >= 5 && strings.HasPrefix(identity.Fingerprint(id), strings.ToUpper(who))) {
			hits = append(hits, id)
		}
	}
	switch len(hits) {
	case 0:
		return "", fmt.Errorf("no member named %q", who)
	case 1:
		return hits[0], nil
	}
	return "", fmt.Errorf("%q fits more than one member: use the start of the fingerprint", who)
}

// Env is the outcome of resolving a project for a run.
type Env struct {
	Vars    map[string]string
	Broker  []string // variables that go through the broker
	Pending []string // vault keys that need approval
	Missing []string
	Errs    []error
}

// Resolve prepares the variables for one scope.
func (a *App) Resolve(c *project.Config, t *team.Team, service string) (*Env, error) {
	return ResolveFor(c, a.Store.Data(), t, service)
}

// ResolveFor is Resolve for vault data that is not on disk.
func ResolveFor(c *project.Config, d *vault.Data, t *team.Team, service string) (*Env, error) {
	rs, err := project.Resolve(c, d, t, service)
	if err != nil {
		return nil, err
	}
	e := &Env{Vars: map[string]string{}}
	for _, r := range rs {
		switch {
		case r.Err != nil:
			if r.Inject && !r.Optional {
				e.Errs = append(e.Errs, fmt.Errorf("%s: %w", r.Name, r.Err))
			}
		case r.NeedsApproval:
			if r.Ask {
				e.Pending = append(e.Pending, r.VaultKey)
			}
		case r.Source == project.SrcMissing:
			if !r.Optional {
				e.Missing = append(e.Missing, r.Name)
			}
		case !r.Inject:
		case r.Source == project.SrcBroker:
			if r.Name != r.VaultKey {
				e.Errs = append(e.Errs, fmt.Errorf("%s: a use-only key cannot be renamed with from", r.Name))
				continue
			}
			e.Broker = append(e.Broker, r.Name)
		default:
			e.Vars[r.Name] = r.Value
		}
	}
	return e, nil
}

// StartAgent opens the local side of the broker for the given keys.
func (a *App) StartAgent(t *team.Team, keys []string) (*broker.Agent, map[string]string, error) {
	b := t.State.Broker
	if b == nil {
		return nil, nil, errors.New("you may use some keys only through a broker, and this team has not set one: " +
			"ask a manager to run `onceenv broker set`")
	}
	ag := &broker.Agent{Me: a.Store.Data().Identity, TeamID: t.ID(), Broker: *b, Peer: t.State.Members[b.Member].Public,
		Keys: map[string]*team.Policy{}}
	for _, k := range keys {
		p := t.State.Policies[k]
		if p == nil {
			return nil, nil, fmt.Errorf("%s has no broker policy: ask a manager to run `onceenv policy set %s`", k, k)
		}
		ag.Keys[k] = p
	}
	env, err := ag.Start(a.Home)
	return ag, env, err
}

// BrokerSource returns a team source for the broker server. It re-reads the file
// when it changes, and refuses to serve one that does not verify.
func (a *App) BrokerSource(c *project.Config) broker.Source {
	var mu sync.Mutex
	var last *team.Team
	var mod time.Time
	var size int64
	return func() (*team.Team, error) {
		mu.Lock()
		defer mu.Unlock()
		fi, err := os.Stat(teamPath(c))
		if err != nil {
			return nil, err
		}
		// A file changed within the last two seconds may change again without
		// the timestamp moving, so do not trust the cache for it.
		if last != nil && fi.ModTime().Equal(mod) && fi.Size() == size && time.Since(mod) > 2*time.Second {
			return last, nil
		}
		if err := a.Store.Reload(); err != nil {
			return nil, err
		}
		t, err := a.Team(c)
		if err != nil {
			return nil, err
		}
		if t == nil {
			return nil, ErrNoTeam
		}
		last, mod, size = t, fi.ModTime(), fi.Size()
		return t, nil
	}
}

// Known lists the values the leak scan searches for: everything in the vault,
// plus the team values this user can read.
func (a *App) Known(c *project.Config) []scan.Known {
	d := a.Store.Data()
	var out []scan.Known
	add := func(name, proj, svc string, s *vault.Secret) {
		if s.Public {
			return
		}
		if v, err := project.Build(d, proj, svc, s); err == nil {
			out = append(out, scan.Known{Name: name, Value: v})
		}
		for _, o := range s.Old { // an earlier key may still work at the provider
			if !o.Built {
				out = append(out, scan.Known{Name: name + ", an earlier value", Value: o.Value})
			}
		}
	}
	for _, k := range slices.Sorted(maps.Keys(d.Globals)) {
		add(k, "", "", d.Globals[k])
	}
	for _, p := range slices.Sorted(maps.Keys(d.Projects)) {
		for _, svc := range slices.Sorted(maps.Keys(d.Projects[p].Overrides)) {
			for k, s := range d.Projects[p].Overrides[svc] {
				add(k+" ("+p+")", p, svc, s)
			}
		}
	}
	if c != nil {
		for _, env := range append([]string{""}, slices.Sorted(maps.Keys(c.Environments))...) {
			e, err := c.For(env)
			if err != nil {
				continue
			}
			t, err := a.Team(e)
			if err != nil || t == nil {
				continue
			}
			for k := range t.State.Secrets {
				if v, err := t.Read(d.Identity, k); err == nil {
					out = append(out, scan.Known{Name: strings.TrimSpace(k+" (team "+env) + ")", Value: v})
				}
			}
		}
	}
	out = append(out, scan.Known{Name: "your onceenv identity", Value: d.Identity.Age})
	return out
}

// Mask shows enough to tell two values apart and no more.
func Mask(s *vault.Secret) string {
	if s.Built {
		return "built from " + strings.Join(project.Refs(s.Value), ", ")
	}
	if s.Public {
		return s.Value
	}
	return "••••••••"
}

// Imported says where one .env entry went.
type Imported struct{ Key, To string }

// Import stores .env pairs. to is "project", "global" or "auto". Auto puts a key
// that a catalogue template knows, and that has no global value yet, in the
// global defaults, and everything else in the project. A value equal to the
// global one is not copied.
func (a *App) Import(c *project.Config, service string, pairs []project.Pair, to string) ([]Imported, error) {
	catalogue := map[string]bool{}
	for _, t := range project.Templates {
		for k, n := range t.Env {
			if n.Template == "" && n.Default == nil && k != "DATABASE_URL" && !strings.HasPrefix(k, "DB_") && !strings.HasPrefix(k, "SUPABASE_") {
				catalogue[k] = true
			}
		}
	}
	var out []Imported
	err := a.Store.Update(func(d *vault.Data) error {
		out = nil
		now := time.Now().UTC()
		for _, kv := range pairs {
			if kv.Value == "" {
				out = append(out, Imported{kv.Key, "declared only (empty in the file)"})
				continue
			}
			if err := CleanValue(kv.Value); err != nil {
				return fmt.Errorf("%s: %w", kv.Key, err)
			}
			s := &vault.Secret{Value: kv.Value, Updated: now, Public: looksPublic(kv.Key, kv.Value)}
			g := d.Globals[kv.Key]
			switch {
			case g != nil && g.Value == kv.Value:
				out = append(out, Imported{kv.Key, "already a global default"})
			case to == "global" && g != nil:
				return fmt.Errorf("%s already has a different global value: remove it first, or import with --to project", kv.Key)
			case to == "global" || (to == "auto" && g == nil && catalogue[kv.Key]):
				vault.Put(d.Globals, kv.Key, s)
				out = append(out, Imported{kv.Key, "global default"})
			default:
				vault.Put(place(d, c.Project, service), kv.Key, s)
				out = append(out, Imported{kv.Key, "this project"})
			}
		}
		return nil
	})
	return out, err
}

var plainSetting = regexp.MustCompile(`^(?:true|false|yes|no|on|off|[0-9]{1,6}|[0-9.]{1,8}|dev|development|prod|production|test|testing|staging|local|` +
	`debug|info|warn|warning|error|trace|(?:https?://)?(?:localhost|127\.0\.0\.1)(?::[0-9]{1,5})?/?|[a-z]{2}(?:-[a-z]+)+-[0-9])$`)

// looksPublic spots ordinary settings, so that "3000" or "development" does not
// make the leak scan fire on every file. It is a short list on purpose: a wrong
// "public" would hide a real secret from the scan.
func looksPublic(k, v string) bool {
	for _, s := range []string{"KEY", "SECRET", "TOKEN", "PASS", "PWD", "CREDENTIAL", "PIN", "CODE"} {
		if strings.Contains(strings.ToUpper(k), s) {
			return false
		}
	}
	return plainSetting.MatchString(v)
}

// BrokerLog is the path of the broker's audit log.
func (a *App) BrokerLog() string { return filepath.Join(a.Home, "broker.log.jsonl") }
