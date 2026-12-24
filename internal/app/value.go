package app

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/fsx"
	"github.com/Abhishek-Punhani/onceenv/internal/project"
	"github.com/Abhishek-Punhani/onceenv/internal/tmpl"
	"github.com/Abhishek-Punhani/onceenv/internal/vault"
)

// place is the map that holds a scope's values: the global ones for proj "".
func place(d *vault.Data, proj, service string) map[string]*vault.Secret {
	if proj == "" {
		return d.Globals
	}
	p := d.Project(proj)
	if p.Overrides[service] == nil {
		p.Overrides[service] = map[string]*vault.Secret{}
	}
	return p.Overrides[service]
}

// SetBuilt stores a value that is made from others, such as
// postgres://${DB_USER}:${DB_PASSWORD|url}@localhost/shop. A global one is filled
// in with the parts of each project that uses it.
func (a *App) SetBuilt(proj, service, key, template string) error {
	if err := errors.Join(checkKey(key), CleanValue(template), tmpl.Check(template)); err != nil {
		return err
	}
	if slices.Contains(tmpl.Refs(template), key) {
		return fmt.Errorf("%s would be built from itself", key)
	}
	return a.Store.Update(func(d *vault.Data) error {
		m := place(d, proj, service)
		note := ""
		if m[key] != nil {
			note = m[key].Note
		}
		vault.Put(m, key, &vault.Secret{Value: template, Built: true, Note: note, Updated: time.Now().UTC()})
		return nil
	})
}

// Undo brings back the value that a global (proj "") or an override had before.
// Undo twice, and the newer value is back.
func (a *App) Undo(proj, service, key string) error {
	return a.Store.Update(func(d *vault.Data) error {
		m := d.Globals
		if proj != "" {
			m = d.Project(proj).Overrides[service]
		}
		s := m[key]
		if s == nil {
			return fmt.Errorf("%s is not set there", key)
		}
		if len(s.Old) == 0 {
			return fmt.Errorf("%s has no earlier value", key)
		}
		n := *s
		n.Value, n.Built, n.Updated = s.Old[0].Value, s.Old[0].Built, time.Now().UTC()
		rest := s.Old[1:]
		vault.Put(m, key, &n)
		m[key].Old = append(m[key].Old[:1:1], rest...)
		return nil
	})
}

// Pending lists what this checkout still has to be allowed to read, with the
// parts of built values.
func (a *App) Pending(c *project.Config) ([]string, error) {
	t, _ := a.Team(c) // without the team, its values are not pending either
	var out []string
	for _, svc := range c.Scopes() {
		rs, err := project.Resolve(c, a.Store.Data(), t, svc)
		if err != nil {
			return nil, err
		}
		for _, r := range rs {
			if r.Ask {
				out = append(out, r.VaultKey)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// Dirs lists the checkouts that this vault knows and that still exist.
func (a *App) Dirs() []string {
	var out []string
	for _, p := range a.Store.Data().Projects {
		for d := range p.Approved {
			if _, err := os.Stat(filepath.Join(d, project.ConfigName)); err == nil {
				out = append(out, d)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Kinds of values that Generate makes.
var Kinds = []string{"password", "hex", "base64"}

// Generate makes a random value. password has 32 letters and digits, which every
// database, URL and shell takes as they are; the others are 32 random bytes.
func Generate(kind string) (string, error) {
	b := make([]byte, 32)
	rand.Read(b)
	switch kind {
	case "", "password":
		return rand.Text() + rand.Text()[:6], nil
	case "hex":
		return hex.EncodeToString(b), nil
	case "base64":
		return base64.StdEncoding.EncodeToString(b), nil
	}
	return "", fmt.Errorf("a value can be password, hex or base64, and not %q", kind)
}

// Backup writes the whole vault to a new file, locked with a passphrase.
func (a *App) Backup(file, pass string) error {
	if len(pass) < 8 {
		return errors.New("use a passphrase of at least 8 characters")
	}
	if _, err := os.Stat(file); err == nil {
		return fmt.Errorf("%s already exists", file)
	}
	b, err := a.Store.Export()
	if err != nil {
		return err
	}
	s, err := vault.SealPassphrase(b, pass)
	if err != nil {
		return err
	}
	if err := fsx.WriteAtomic(file, []byte(s), 0o600); err != nil {
		return err
	}
	return a.Store.Update(func(d *vault.Data) error { d.Backup = time.Now().UTC(); return nil })
}

// Register makes a checkout known to the vault. It allows nothing yet.
func (a *App) Register(c *project.Config) error {
	return a.Store.Update(func(d *vault.Data) error {
		if p := d.Project(c.Project); p.Approved[c.Root] == nil {
			p.Approved[c.Root] = []string{}
		}
		return nil
	})
}

// NameFor makes a project name out of a directory's.
func NameFor(dir string) string {
	return strings.Trim(strings.Map(func(r rune) rune {
		if strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-", r) {
			return r
		}
		return '-'
	}, filepath.Base(dir)), "-._")
}

// ReadsBack checks that imported values come out as they went in, before the
// only other copy is deleted.
func (a *App) ReadsBack(c *project.Config, svc string, pairs []project.Pair) error {
	if err := a.Store.Reload(); err != nil {
		return err
	}
	rs, err := project.Resolve(c, a.Store.Data(), nil, svc)
	if err != nil {
		return err
	}
	got, last := map[string]string{}, map[string]string{}
	for _, r := range rs {
		got[r.Name] = r.Value
	}
	for _, p := range pairs {
		last[p.Key] = p.Value
	}
	for k, v := range last {
		if v != "" && v != got[k] {
			return fmt.Errorf("%s does not read back as it was in the file, so the file was kept", k)
		}
	}
	return nil
}

// ImportInto stores .env pairs, declares them in onceenv.toml and lets this
// checkout read them.
func (a *App) ImportInto(c *project.Config, svc string, pairs []project.Pair, to string) ([]Imported, error) {
	done, err := a.Import(c, svc, pairs, to)
	if err != nil {
		return nil, err
	}
	needs := map[string]project.Need{}
	for _, p := range pairs {
		needs[p.Key] = project.Need{}
		for _, t := range project.Templates {
			if n, ok := t.Env[p.Key]; ok {
				needs[p.Key] = project.Need{Description: n.Description}
			}
		}
	}
	keys := slices.Collect(maps.Keys(needs))
	if svc != "" { // a key that every service gets does not need to be declared again
		for k := range c.Env {
			delete(needs, k)
		}
	}
	if _, err := c.Add(svc, needs); err != nil {
		return nil, err
	}
	return done, a.Approve(c, keys)
}
