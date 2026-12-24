package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"

	"github.com/Abhishek-Punhani/onceenv/internal/app"
	"github.com/Abhishek-Punhani/onceenv/internal/project"
	"github.com/Abhishek-Punhani/onceenv/internal/tmpl"
	"github.com/Abhishek-Punhani/onceenv/internal/vault"
)

func cmdRotate(x *ctx, args []string) error {
	var gen, choose, first string
	var yes, cont, undo, done, force bool
	pos, err := x.flags("rotate", args, func(f *flag.FlagSet) {
		f.StringVar(&gen, "generate", "", "make the new value: password, hex or base64. Only for a value that is yours, not a provider's")
		f.StringVar(&choose, "places", "", "only these places, by number (default: all with the same value)")
		f.StringVar(&first, "first", "", "this cluster goes first, the others wait for --continue")
		f.BoolVar(&yes, "yes", false, "do not ask")
		f.BoolVar(&cont, "continue", false, "go on with one that is not finished")
		f.BoolVar(&undo, "undo", false, "put the old value back everywhere")
		f.BoolVar(&done, "done", false, "the old key is switched off: forget it")
		f.BoolVar(&force, "force", false, "with --done: although a place still has the old value")
	})
	if err != nil {
		return err
	}
	if err := x.open(); err != nil {
		return err
	}
	open := x.app.Store.Data().Rotations
	if len(pos) == 0 {
		if len(open) == 0 {
			fmt.Fprintln(x.out, "Nothing is being replaced. Start with: onceenv rotate KEY")
		}
		for _, id := range slices.Sorted(maps.Keys(open)) {
			x.rotation(open[id])
		}
		return nil
	}
	if len(pos) != 1 {
		return errUsage
	}
	key, id := pos[0], ""
	for i, r := range open {
		if r.Key == key {
			id = i
		}
	}
	if cont || undo || done {
		if id == "" {
			return fmt.Errorf("%s is not being replaced", key)
		}
		if done {
			if err := x.app.FinishRotation(id, force); err != nil {
				return err
			}
			fmt.Fprintln(x.out, "Finished.")
			return nil
		}
		if undo {
			if err := x.app.UndoRotation(id); err != nil {
				return err
			}
		}
		return x.rotate(id, cont)
	}
	if id != "" {
		x.rotation(open[id])
		return fmt.Errorf("%s is being replaced already: go on with --continue, or go back with --undo", key)
	}
	old, err := x.current(key)
	if err != nil {
		return err
	}
	places, err := x.app.Places(key, old)
	if err != nil {
		return err
	}
	only := map[int]bool{}
	for _, s := range csv(choose) {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > len(places) {
			return fmt.Errorf("there is no place %q", s)
		}
		only[n] = true
	}
	var steps []vault.Step
	rows := [][]string{{"", "PLACE", "", "CLUSTERS"}}
	usesFirst, theirs := false, false
	for i, p := range places {
		take, note := p.Same, "same value"
		if !p.Same {
			note = "another value, left as it is"
		}
		if len(only) > 0 {
			take = only[i+1]
			if take && !p.Same {
				return fmt.Errorf("place %d has another value: replace that one by itself", i+1)
			}
		}
		if p.Problem != "" {
			note = p.Problem
			if take && len(only) > 0 {
				return fmt.Errorf("place %d: %s", i+1, p.Problem)
			}
			take = false
		}
		if p.Same && p.Problem == "" && p.Readers > 0 {
			note += fmt.Sprintf(", others who can read it: %d", p.Readers)
		}
		if p.Same && p.Problem == "" && p.By != "" {
			note += ", set by " + p.By
			if len(only) == 0 { // or they could have put it there to be given the new one
				take, theirs = false, true
			}
		}
		mark := " "
		if take {
			mark = "*"
			s := p.Step
			if first != "" && slices.Contains(p.Clusters, first) {
				s.First, usesFirst = first, true
			}
			steps = append(steps, s)
		}
		rows = append(rows, []string{fmt.Sprintf("%s %d", mark, i+1), app.StepName(&p.Step), app.Clean(note), strings.Join(p.Clusters, ", ")})
	}
	x.table(rows...)
	if theirs {
		fmt.Fprintln(x.err, "Someone else set some of these, so they are left out. To give those people the new value too, choose with --places.")
	}
	if len(steps) == 0 {
		return errors.New("there is no place to change")
	}
	if first != "" && !usesFirst {
		return fmt.Errorf("no cluster %q gets this value", first)
	}
	if title, page := project.Provider(key); gen == "" && title != "" {
		fmt.Fprintf(x.err, "Make the new key at %s: %s\nKeep the old one on until everything has the new one.\n", title, page)
	}
	if !yes {
		if y, err := x.confirm(fmt.Sprintf("Replace it in %d places (marked *)?", len(steps))); err != nil || !y {
			return errors.Join(err, errors.New("nothing changed"))
		}
	}
	var v string
	if gen != "" {
		v, err = app.Generate(gen)
	} else {
		v, err = x.value(key)
	}
	if err != nil {
		return err
	}
	if id, err = x.app.StartRotation(key, old, v, steps); err != nil {
		return err
	}
	return x.rotate(id, false)
}

// current finds the value that is to be replaced: the global one, else the one that
// this project uses, else the only one there is.
func (x *ctx) current(key string) (string, error) {
	d := x.app.Store.Data()
	built := fmt.Errorf("%s is built from others: rotate one of those, and it follows", key)
	if s := d.Globals[key]; s != nil {
		if s.Built {
			return "", built
		}
		return s.Value, nil
	}
	places, err := x.app.Places(key, "")
	if err != nil {
		return "", err
	}
	var vals []string
	for _, p := range places {
		if p.Problem != "" || p.Key != key {
			continue
		}
		var v string
		if p.Scope == "project" {
			v = d.Projects[p.Project].Overrides[p.Service][key].Value
		} else {
			c, err := project.Load(p.Dir + "/" + project.ConfigName)
			if err == nil {
				c, err = c.For(p.Env)
			}
			if err != nil {
				return "", err
			}
			t, err := x.app.Team(c)
			if err != nil {
				return "", err
			}
			if v, err = t.Read(d.Identity, key); err != nil {
				return "", err
			}
		}
		if !slices.Contains(vals, v) {
			vals = append(vals, v)
		}
	}
	switch len(vals) {
	case 0:
		return "", fmt.Errorf("there is no value for %s that you can read and change", key)
	case 1:
		return vals[0], nil
	}
	return "", fmt.Errorf("%s has %d different values and no global one. Choose which to replace in `onceenv ui`", key, len(vals))
}

func (x *ctx) rotate(id string, release bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), forwarded...)
	defer stop()
	key := x.app.Store.Data().Rotations[id].Key
	if err := x.app.Continue(ctx, id, release, nil); err != nil {
		return fmt.Errorf("%w. Nothing is lost: onceenv rotate %s --continue", err, key)
	}
	r := x.app.Store.Data().Rotations[id]
	if r == nil {
		fmt.Fprintf(x.out, "The old value of %s is back everywhere. Restart apps that took the new one.\n", key)
		return nil
	}
	x.rotation(r)
	left := app.Left(r)
	if slices.ContainsFunc(r.Steps, func(s *vault.Step) bool { return s.State == app.StepFirst }) && !r.Undone {
		fmt.Fprintf(x.out, "Look at the first cluster's app. Then: onceenv rotate %s --continue   (or --undo)\n", key)
		return nil
	}
	if len(left) > 0 {
		return fmt.Errorf("keep the old key on: %d of %d places do not have the new one. Again: onceenv rotate %s --continue   (or --undo)", len(left), len(r.Steps), key)
	}
	fmt.Fprintf(x.out, "Restart your apps: a running program keeps the value it started with.\nThen switch the old key off, and run: onceenv rotate %s --done\n", key)
	return nil
}

func (x *ctx) rotation(r *vault.Rotation) {
	what := "is being replaced"
	if r.Undone {
		what = "goes back to its old value"
	}
	fmt.Fprintf(x.out, "%s %s, since %s\n", r.Key, what, r.Started.Local().Format("2006-01-02 15:04"))
	var rows [][]string
	for _, s := range r.Steps {
		d := []string{}
		if s.Detail != "" {
			d = append(d, app.Clean(s.Detail))
		}
		for _, n := range slices.Sorted(maps.Keys(s.Clusters)) {
			w := ": " + s.Clusters[n]
			if w == ": " {
				w = " has it"
			}
			d = append(d, n+app.Clean(w))
		}
		rows = append(rows, []string{"  " + s.State, app.StepName(s), strings.Join(d, "; ")})
	}
	x.table(rows...)
}

func cmdRender(x *ctx, args []string) error {
	var svc string
	pos, err := x.flags("render", args, func(f *flag.FlagSet) { f.StringVar(&svc, "service", "", "with the values of one service") })
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errUsage
	}
	b, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	c, err := x.both()
	if err != nil {
		return err
	}
	e, _, err := x.values(c, service(c, svc))
	if err != nil {
		return err
	}
	// To stdout and not to a file: a file with values in it is what this tool is
	// meant to do away with.
	out, err := tmpl.Build(string(b), func(name string) (string, error) {
		v, ok := e.Vars[name]
		if !ok {
			return "", fmt.Errorf("%s uses %s, which onceenv.toml does not list", pos[0], name)
		}
		return v, nil
	})
	if err != nil {
		return err
	}
	_, err = fmt.Fprint(x.out, out)
	return err
}
