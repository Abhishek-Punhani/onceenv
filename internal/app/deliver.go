package app

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/pb"
	"github.com/Abhishek-Punhani/onceenv/internal/project"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
)

// HasClusters reports whether changes of t go into Kubernetes.
func HasClusters(t *team.Team) bool {
	for _, m := range t.State.Members {
		if m.Machine != nil && m.Machine.Cluster != nil {
			return true
		}
	}
	return false
}

// OnHub reports whether a change has to be accepted by the hub before it counts.
// That is so for an environment with a hub, and for any team with clusters.
func OnHub(c *project.Config, t *team.Team) bool {
	return c.Server.URL != "" && (c.Environment != "" || HasClusters(t))
}

// Change changes shared values: on the hub first if OnHub says so, else in the
// local file. Every way to change them, from the command line and from the UI,
// comes through here. before describes the targets as they were, for Confirm.
func (a *App) Change(ctx context.Context, c *project.Config, hub bool, fn func(*team.Team, *identity.Private) error) (t *team.Team, before map[string]string, err error) {
	if t, err = a.Team(c); err != nil {
		return nil, nil, err
	}
	if t == nil {
		return nil, nil, ErrNoTeam
	}
	do := func(x *team.Team, me *identity.Private) error { t, before = x, Wants(x); return fn(x, me) }
	if !hub && !OnHub(c, t) {
		if err := a.EditTeam(c, do); err != nil {
			return nil, nil, err
		}
		return t, before, nil
	}
	if _, err := a.Pull(ctx, c, false); err != nil {
		return nil, nil, err
	}
	t, err = a.EditOnServer(ctx, c, do)
	return t, before, err
}

// Wants describes what each target asks for, to see which ones a change touches.
func Wants(t *team.Team) map[string]string {
	out := map[string]string{}
	for n, g := range t.State.Targets {
		s := fmt.Sprintf("%+v", *g)
		for _, d := range slices.Sorted(maps.Keys(g.Data)) {
			if k := t.State.Secrets[g.Data[d]]; k != nil {
				s += fmt.Sprintf(" %d%v", k.Version, k.First)
			}
		}
		out[n] = s
	}
	return out
}

// Clean keeps text from a cluster from steering a terminal.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			return ' '
		}
		return r
	}, s)
}

// TargetState puts a cluster's report about one target in words. ok means it has
// the last version of everything it may have.
func TargetState(t *team.Team, tg *team.Target, r *pb.TargetStatus) (words string, ok bool) {
	if r == nil {
		return "not reported yet", false
	}
	var old []string
	for _, k := range tg.Data {
		s := t.State.Secrets[k]
		if v := s.Version; int(r.Versions[k]) != v && t.State.Ready(tg.Cluster, k) {
			old = append(old, fmt.Sprintf("%s has version %d, not %d", k, r.Versions[k], v))
		}
	}
	slices.Sort(old)
	switch {
	case r.State == pb.TargetStatus_STATE_FAILED:
		return "FAILED: " + Clean(r.Detail), false
	case r.State == pb.TargetStatus_STATE_WAITING:
		return "waiting: " + Clean(r.Detail), false
	case len(old) > 0:
		return strings.Join(old, ", "), false
	case r.Detail != "":
		return "up to date. " + Clean(r.Detail), true
	}
	return "up to date", true
}

// Snapshot asks the hub once what the clusters last said.
func (a *App) Snapshot(ctx context.Context, c *project.Config, t *team.Team) (out []ClusterStatus, err error) {
	err = a.Watch(ctx, c, t, func(all []ClusterStatus) bool { out = all; return true })
	return
}

// Delivered waits until every cluster that uses one of keys has its last version.
// It returns what is wrong by cluster name, "" for those that have it. A cluster
// that a rollout has not reached yet is left out.
func (a *App) Delivered(ctx context.Context, c *project.Config, t *team.Team, keys []string) (map[string]string, error) {
	all := slices.Clone(keys)
	for _, k := range keys {
		all = append(all, t.Follows(a.Store.Data().Identity, k)...)
	}
	state := map[string]string{}
	use := map[string][]*team.Target{}
	for _, g := range t.State.Targets {
		for _, k := range g.Data {
			if slices.Contains(all, k) && t.State.Ready(g.Cluster, k) && !slices.Contains(use[g.Cluster], g) {
				use[g.Cluster] = append(use[g.Cluster], g)
				state[t.State.Name(g.Cluster)] = "did not answer"
			}
		}
	}
	if len(use) == 0 {
		return state, nil
	}
	heard := false
	err := a.Watch(ctx, c, t, func(sts []ClusterStatus) bool {
		done := true
		heard = true
		for _, s := range sts {
			for _, g := range use[s.ID] {
				words, r := "", s.Targets[g.Name]
				bad := false
				for _, k := range g.Data {
					// Only the keys in question: another one may wait for its own reasons.
					if slices.Contains(all, k) && t.State.Ready(g.Cluster, k) && (r == nil || int(r.Versions[k]) < t.State.Secrets[k].Version) {
						bad = true
					}
				}
				if bad {
					words, _ = TargetState(t, g, r)
					done = false
				}
				state[s.Name] = words
				if bad {
					break
				}
			}
		}
		return done
	})
	if heard && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		err = nil // what is missing is in state
	}
	return state, err
}
