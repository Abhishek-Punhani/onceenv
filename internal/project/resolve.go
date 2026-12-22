package project

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Abhishek-Punhani/onceenv/internal/team"
	"github.com/Abhishek-Punhani/onceenv/internal/tmpl"
	"github.com/Abhishek-Punhani/onceenv/internal/vault"
)

// Where a value came from.
const (
	SrcService  = "service override"
	SrcProject  = "project override"
	SrcTeam     = "team"
	SrcGlobal   = "global"
	SrcDefault  = "default"
	SrcTemplate = "template"
	SrcBroker   = "broker (use only)"
	SrcMissing  = "missing"
)

// Resolved is one variable with its value, if this machine has it.
type Resolved struct {
	Name, VaultKey string
	Value          string
	Source         string
	Public         bool
	Optional       bool
	Inject         bool
	NeedsApproval  bool // the value exists, but this checkout was not allowed to read it, or a part of it
	Ask            bool // VaultKey itself is what has to be allowed
	Err            error

	template string // how to build it, wherever that was written
	built    bool
}

// Template is how the value is built from others, or "".
func (r *Resolved) Template() string { return r.template }

// Built reports whether the value is made from others.
func (r *Resolved) Built() bool { return r.template != "" }

// Resolve finds every variable of a scope. Order: service override, project
// override, team value, global default, committed default.
//
// Values from the vault or the team are withheld until the user approved the key
// for this directory, so a cloned repo cannot name a key and receive it.
func Resolve(c *Config, d *vault.Data, t *team.Team, service string) ([]Resolved, error) {
	needs, err := c.Needs(service)
	if err != nil {
		return nil, err
	}
	p := d.Projects[c.Project]
	if p == nil {
		p = &vault.Project{}
	}
	globals := d.Globals
	if c.Environment != "" {
		// Another environment never borrows a value from this laptop: a missing
		// production value must be an error, and not a test key.
		p, globals = &vault.Project{Approved: p.Approved}, nil
	}
	approved := p.Approved[c.Root]
	var meID string
	if t != nil {
		pub, err := d.Identity.Public()
		if err != nil {
			return nil, err
		}
		meID = pub.ID()
	}
	res := &resolver{all: map[string]*Resolved{}}
	res.one = func(name string, n Need) *Resolved {
		key := name
		if n.From != "" {
			key = n.From
		}
		r := &Resolved{Name: name, VaultKey: key, Optional: n.Optional, Inject: n.Inject == nil || *n.Inject, Source: SrcMissing}
		overridden := p.Overrides[""][key] != nil || (service != "" && p.Overrides[service][key] != nil)
		if n.Template != "" && !overridden {
			r.Source, r.template = SrcTemplate, n.Template
			return r
		}
		var s *vault.Secret
		if v := p.Overrides[service][key]; service != "" && v != nil {
			s, r.Source = v, SrcService
		} else if v := p.Overrides[""][key]; v != nil {
			s, r.Source = v, SrcProject
		} else if t != nil && t.State.Secrets[key] != nil && t.State.Role(meID, key) != "" {
			if t.State.CanRead(meID, key) {
				r.Source = SrcTeam
				if r.Value, r.Err = t.Read(d.Identity, key); r.Err != nil {
					r.Source = SrcMissing
				}
			} else {
				r.Source = SrcBroker
			}
		} else if v := globals[key]; v != nil {
			s, r.Source = v, SrcGlobal
		} else if n.Default != nil {
			r.Value, r.Source, r.Public = *n.Default, SrcDefault, true
		}
		if s != nil {
			r.Value, r.Public = s.Value, s.Public
			if s.Built {
				r.Value, r.template = "", s.Value
			}
		}
		if r.Source != SrcMissing && r.Source != SrcDefault && !slices.Contains(approved, key) {
			r.NeedsApproval, r.Ask, r.Value = true, true, ""
		}
		return r
	}
	for name, n := range needs {
		res.all[name] = res.one(name, n)
	}
	for _, name := range slices.Sorted(maps.Keys(res.all)) {
		res.build(res.all[name], nil)
	}
	var list []Resolved
	for _, name := range slices.Sorted(maps.Keys(res.all)) {
		list = append(list, *res.all[name])
	}
	return list, nil
}

type resolver struct {
	all map[string]*Resolved
	one func(name string, n Need) *Resolved
}

// build fills in a template. One in onceenv.toml may use only what that file
// declares. One from the vault may use any key, but each of them needs the same
// approval as if the project had asked for it, or a cloned repo could get a value
// by naming another that contains it.
func (x *resolver) build(r *Resolved, stack []string) {
	if r.template == "" || r.built || r.Err != nil {
		return
	}
	if slices.Contains(stack, r.Name) {
		r.Err = fmt.Errorf("the template refers to itself: %s", strings.Join(append(stack, r.Name), " -> "))
		return
	}
	stack = append(stack, r.Name)
	waits := r.NeedsApproval
	v, err := tmpl.Build(r.template, func(name string) (string, error) {
		dep := x.all[name]
		if dep == nil {
			if r.Source == SrcTemplate {
				return "", fmt.Errorf("the template uses %s, which is not declared in onceenv.toml", name)
			}
			dep = x.one(name, Need{})
			dep.Inject = false
			x.all[name] = dep
		}
		x.build(dep, stack)
		switch {
		case dep.Err != nil:
			return "", fmt.Errorf("needs %s: %w", name, dep.Err)
		case dep.NeedsApproval:
			waits = true // go on, to ask for all of them at once
		case dep.Source == SrcMissing:
			return "", fmt.Errorf("needs %s, which has no value", name)
		case dep.Source == SrcBroker:
			return "", fmt.Errorf("needs %s, which you may use only through the broker, so its value cannot go into a template", name)
		}
		return dep.Value, nil
	})
	r.built = true
	switch {
	case err != nil:
		r.Err = err
	case waits:
		r.NeedsApproval = true
	default:
		r.Value = v
	}
}

// Build fills in a value of the vault for a person who asks for it directly, with
// the parts that the given project and service would use. proj may be "".
func Build(d *vault.Data, proj, service string, s *vault.Secret) (string, error) {
	return build(d, proj, service, s, 0)
}

func build(d *vault.Data, proj, service string, s *vault.Secret, depth int) (string, error) {
	if !s.Built {
		return s.Value, nil
	}
	if depth > 20 {
		return "", errors.New("the template refers to itself")
	}
	return tmpl.Build(s.Value, func(name string) (string, error) {
		v := d.Globals[name]
		if p := d.Projects[proj]; p != nil {
			if o := p.Overrides[""][name]; o != nil {
				v = o
			}
			if o := p.Overrides[service][name]; o != nil {
				v = o
			}
		}
		if v == nil {
			return "", fmt.Errorf("needs %s, which has no value here", name)
		}
		return build(d, proj, service, v, depth+1)
	})
}

// CheckTeam verifies a team file against what this machine accepted before. It
// returns the pin to store if the file moved forward.
func CheckTeam(c *Config, d *vault.Data, t *team.Team) (*vault.Pin, error) {
	if c.Team.ID != t.ID() {
		return nil, errors.New("onceenv.toml and " + c.TeamFile() + " name different teams")
	}
	if p := d.Projects[c.Project]; p != nil && p.TeamID != "" && p.TeamID != t.ID() {
		return nil, fmt.Errorf("project %q was linked to a different team on this machine. "+
			"Someone may have replaced the team file. If this is a new team, run: onceenv team trust", c.Project)
	}
	pin := d.Teams[t.ID()]
	if pin == nil {
		return nil, ErrUntrusted
	}
	if !t.Contains(pin.Seq, pin.Hash) {
		return nil, team.ErrDiverged
	}
	seq, h := t.Head()
	if seq == pin.Seq {
		return nil, nil
	}
	return &vault.Pin{Name: pin.Name, OwnerID: pin.OwnerID, Seq: seq, Hash: h}, nil
}

// ErrUntrusted means the user has not confirmed the owner's fingerprint.
var ErrUntrusted = errors.New("you have not confirmed this team's owner yet: run `onceenv team trust`")
