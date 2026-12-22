package team

import (
	"crypto/rand"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/tmpl"
)

// Put writes a value. rotated says it was also replaced at the provider.
func (t *Team) Put(by *identity.Private, key, value string, rotated bool) error {
	return t.PutFirst(by, key, value, rotated, nil)
}

// PutFirst is Put, but until Release only the clusters in first use the value.
// Values that are built from this key are built again, in the same step.
func (t *Team) PutFirst(by *identity.Private, key, value string, rotated bool, first []string) error {
	return t.write(by, payload{Key: key, Value: value}, rotated, first)
}

// PutBuilt stores a value that is made from other keys of this team, and is made
// again whenever one of them changes.
func (t *Team) PutBuilt(by *identity.Private, key, template string, first []string) error {
	if err := tmpl.Check(template); err != nil {
		return err
	}
	return t.write(by, payload{Key: key, Template: template}, false, first)
}

// Template says how a value is built, or "" if it is a value of its own.
func (t *Team) Template(me *identity.Private, key string) string {
	p, err := t.current(me, key)
	if err != nil {
		return ""
	}
	return p.Template
}

func (t *Team) current(me *identity.Private, key string) (*payload, error) {
	if _, err := t.Read(me, key); err != nil { // its errors say more
		return nil, err
	}
	s := t.State.Secrets[key]
	return t.open(me, key, Old{s.Version, s.Sealed, s.Commit})
}

// builtFrom lists the values that use key, directly or through another, each
// after everything it needs. It finds only those that me can read.
func (t *Team) builtFrom(me *identity.Private, key string) []payload {
	all := map[string]payload{}
	for k, s := range t.State.Secrets {
		if p, err := t.open(me, k, Old{s.Version, s.Sealed, s.Commit}); err == nil && p.Template != "" {
			all[k] = *p
		}
	}
	touched := map[string]bool{key: true}
	for grew := true; grew; {
		grew = false
		for k, p := range all {
			if !touched[k] && slices.ContainsFunc(tmpl.Refs(p.Template), func(r string) bool { return touched[r] }) {
				touched[k], grew = true, true
			}
		}
	}
	delete(touched, key)
	var out []payload
	for len(touched) > 0 {
		n := len(touched)
		for _, k := range slices.Sorted(maps.Keys(touched)) {
			if !slices.ContainsFunc(tmpl.Refs(all[k].Template), func(r string) bool { return touched[r] }) {
				out = append(out, all[k])
				delete(touched, k)
			}
		}
		if len(touched) == n {
			break // a circle: write refuses to make one, but a file may hold one
		}
	}
	return out
}

// firstOf is the unfinished rollout that a built value has to join: with a part
// that only some clusters may have, the whole is for these clusters too.
func (t *Team) firstOf(template string) []string {
	for _, r := range tmpl.Refs(template) {
		if s := t.State.Secrets[r]; s != nil && len(s.First) > 0 {
			return s.First
		}
	}
	return nil
}

func (t *Team) build(me *identity.Private, key, template string) (string, error) {
	return tmpl.Build(template, func(name string) (string, error) {
		if t.State.Secrets[name] == nil {
			return "", fmt.Errorf("%s needs %s, which is not shared here", key, name)
		}
		v, err := t.Read(me, name)
		if err != nil {
			err = fmt.Errorf("%s needs %s: %w", key, name, err)
		}
		return v, err
	})
}

func (t *Team) write(by *identity.Private, p payload, rotated bool, first []string) error {
	pub, err := by.Public()
	if err != nil {
		return err
	}
	after := t.builtFrom(by, p.Key)
	for _, d := range after {
		if d.Key == p.Key || slices.Contains(tmpl.Refs(p.Template), d.Key) {
			return fmt.Errorf("%s would be built from itself, through %s", p.Key, d.Key)
		}
		if !t.State.CanEdit(pub.ID(), d.Key) {
			return fmt.Errorf("%s is built from %s, and you may not change it. Ask someone who may change both, or apps would get a new part inside an old whole", d.Key, p.Key)
		}
	}
	if slices.Contains(tmpl.Refs(p.Template), p.Key) {
		return fmt.Errorf("%s would be built from itself", p.Key)
	}
	to := t
	if len(after) > 0 { // all of it or nothing
		if to, err = t.clone(); err != nil {
			return err
		}
	}
	if err := to.put(by, p, rotated, first); err != nil {
		return err
	}
	for _, d := range after {
		safe := rotated && !slices.ContainsFunc(tmpl.Refs(d.Template), func(r string) bool {
			s := to.State.Secrets[r]
			return s != nil && len(s.Exposed) > 0
		})
		if err := to.put(by, payload{Key: d.Key, Template: d.Template}, safe, first); err != nil {
			return err
		}
	}
	*t = *to
	return nil
}

func (t *Team) put(by *identity.Private, p payload, rotated bool, first []string) (err error) {
	if p.Template != "" {
		if p.Value, err = t.build(by, p.Key, p.Template); err != nil {
			return err
		}
		if len(first) == 0 {
			first = t.firstOf(p.Template)
		}
	}
	p.Team, p.Version, p.Salt = t.ID(), 1, make([]byte, 32)
	if s := t.State.Secrets[p.Key]; s != nil {
		p.Version = s.Version + 1
	}
	rand.Read(p.Salt)
	h, c, err := seal(p, t.State.Readers(p.Key))
	if err != nil {
		return err
	}
	return t.commit(by, Entry{Op: "secret.put", Key: p.Key, Version: p.Version, Rotated: rotated, Commit: p.commit(), First: first, Sealed: map[string]string{p.Key: h}},
		map[string][]byte{h: c})
}

// Undo goes back to an earlier version (0: the one before) and says which.
func (t *Team) Undo(by *identity.Private, key string, version int) (int, error) {
	s := t.State.Secrets[key]
	if s == nil {
		return 0, fmt.Errorf("the team has no value for %s", key)
	}
	if version == 0 {
		version = s.Version - 1
	}
	if version < 1 || version >= s.Version {
		return 0, fmt.Errorf("%s has no earlier version to go back to", key)
	}
	p, err := t.openOld(by, key, version)
	if err != nil {
		return 0, err
	}
	if p.Template != "" && p.Template == t.Template(by, key) {
		return 0, fmt.Errorf("%s is built from %s. Go back with one of those, and it follows", key, strings.Join(tmpl.Refs(p.Template), ", "))
	}
	return version, t.write(by, payload{Key: key, Value: p.Value, Template: p.Template}, false, nil)
}

// Delete removes a secret.
func (t *Team) Delete(by *identity.Private, key string) error {
	if d := t.builtFrom(by, key); len(d) > 0 {
		return fmt.Errorf("%s is built from %s: change it first", d[0].Key, key)
	}
	return t.commit(by, Entry{Op: "secret.delete", Key: key}, nil)
}

// Follows names the values that are built from key, as far as me can read them.
func (t *Team) Follows(me *identity.Private, key string) []string {
	var out []string
	for _, p := range t.builtFrom(me, key) {
		out = append(out, p.Key)
	}
	return out
}
