package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/app"
	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/project"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
	"github.com/Abhishek-Punhani/onceenv/internal/vault"
)

func timeout() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), time.Minute)
}

func cmdServer(x *ctx, args []string) error {
	var create, merge bool
	pos, err := x.flags("server", args, func(f *flag.FlagSet) {
		f.BoolVar(&create, "create", false, "push: store this project on the server for the first time (owner only)")
		f.BoolVar(&merge, "merge", false, "pull: if both sides changed, keep theirs and sign your values again on top")
	})
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errUsage
	}
	c, err := x.both()
	if err != nil {
		return err
	}
	ctx, stop := timeout()
	defer stop()
	switch pos[0] {
	case "set":
		if len(pos) != 2 {
			return errUsage
		}
		u, err := remote.ServerURL(pos[1])
		if err != nil {
			return err
		}
		if err := c.SetServer(u); err != nil {
			return err
		}
		fmt.Fprintf(x.out, "This project uses %s. Next: onceenv server push --create\n", u)
		return nil
	case "push":
		t, err := x.app.Push(ctx, c, create)
		if err != nil {
			return err
		}
		seq, _ := t.Head()
		fmt.Fprintf(x.out, "The server has change %d.\n", seq)
		return nil
	case "pull":
		p, err := x.app.Pull(ctx, c, merge)
		if err != nil {
			return err
		}
		for _, a := range p.Replayed.Applied {
			fmt.Fprintln(x.out, "signed again: "+a)
		}
		for _, d := range p.Replayed.Dropped {
			fmt.Fprintln(x.out, "NOT carried over, do it again if you still want it: "+d)
		}
		seq, _ := p.Team.Head()
		fmt.Fprintf(x.out, "%s is at change %d.\n", c.TeamFile(), seq)
		if p.New {
			fmt.Fprintln(x.out, "Confirm its owner next: onceenv team trust")
		} else if p.Ahead {
			fmt.Fprintln(x.out, "You have changes that the server does not: onceenv server push")
		}
		return nil
	}
	return errUsage
}

// pushHint reminds people that deployed programs read from the server.
func (x *ctx) pushHint(c *project.Config) {
	if c.Server.URL != "" {
		fmt.Fprintln(x.out, "Deployed programs see this after: onceenv server push")
	}
}

func cmdMachine(x *ctx, args []string) error {
	var keys, out, issuer, subject, audience, connect string
	pos, err := x.flags("machine", args, func(f *flag.FlagSet) {
		f.StringVar(&keys, "keys", "", "add: the keys it may read, each by its full name")
		f.StringVar(&out, "out", "", "add: write the token to this new file, and not to the output")
		f.StringVar(&issuer, "oidc-issuer", "", "add: also ask for a workload identity from this issuer")
		f.StringVar(&subject, "oidc-subject", "", "add: the exact subject it must have")
		f.StringVar(&connect, "connect", "", "add: https (the default), grpc://host:port or wire://host:port")
		f.StringVar(&audience, "oidc-audience", "", "add: the audience it must have (default: the server's address)")
	})
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errUsage
	}
	c, t, err := x.team()
	if err != nil {
		return err
	}
	ctx, stop := timeout()
	defer stop()
	switch pos[0] {
	case "list":
		rows := [][]string{{"NAME", "FINGERPRINT", "KEYS", "WORKLOAD IDENTITY"}}
		for _, id := range slices.Sorted(maps.Keys(t.State.Members)) {
			m := t.State.Members[id]
			if m.Machine == nil {
				continue
			}
			var ks []string
			for _, g := range m.Grants {
				ks = append(ks, g.Keys...)
			}
			w := "-"
			if o := m.Machine.OIDC; o != nil {
				w = o.Subject + " from " + o.Issuer
			}
			rows = append(rows, []string{m.Public.Name, identity.Fingerprint(id), strings.Join(ks, ","), w})
		}
		x.table(rows...)
		return nil
	case "add":
		ks := csv(keys)
		if len(pos) != 2 || len(ks) == 0 {
			return errUsage
		}
		name := pos[1]
		if !project.ValidName(name) {
			return errors.New("a machine's name may have letters, digits, dots, dashes and underscores")
		}
		if _, err := app.FindMember(t, name); err == nil {
			return fmt.Errorf("there is already a member named %q", name)
		}
		for _, k := range ks {
			if t.State.Secrets[k] == nil {
				return fmt.Errorf("the team has no value for %q. Set it first: onceenv set KEY --team", k)
			}
		}
		server, err := remote.ServerURL(c.Server.URL)
		if err != nil {
			return errors.New("this project has no server yet: run `onceenv server set https://...`")
		}
		if _, _, err := remote.ParseConnect(connect); err != nil {
			return err
		}
		var o *team.OIDC
		if issuer != "" || subject != "" || audience != "" {
			if audience == "" {
				audience = server
			}
			o = &team.OIDC{Issuer: issuer, Audience: audience, Subject: subject}
		}
		key, err := identity.Generate(name)
		if err != nil {
			return err
		}
		pub, err := key.Public()
		if err != nil {
			return err
		}
		var f *os.File
		if out != "" { // before the change, so that a bad path does not lose the token
			if f, err = os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err != nil {
				return err
			}
			defer f.Close()
		}
		nt, err := x.app.EditOnServer(ctx, c, func(t *teamT, me *privT) error { return t.AddMachine(me, pub, ks, o) })
		if nt == nil {
			if f != nil {
				os.Remove(out)
			}
			return err
		}
		seq, h := nt.Head()
		tk := &remote.Token{Server: server, Project: nt.ID(), Seq: seq, Head: h, Key: key, Connect: connect}
		if o != nil {
			tk.OIDC = o.Audience
		}
		if f != nil {
			if _, werr := fmt.Fprintln(f, tk); werr != nil {
				return errors.Join(err, werr)
			}
			fmt.Fprintf(x.err, "Wrote the token of %s to %s.\n", name, out)
		} else {
			fmt.Fprintln(x.out, tk)
		}
		fmt.Fprintf(x.err, "%s can read %s. Its token is a private key: it cannot be shown again, and whoever has it is %s.\n"+
			"On the server that runs your program: %s=/path/to/token onceenv run --remote -- COMMAND\n", name, strings.Join(ks, ", "), name, remote.EnvTokenFile)
		return err
	case "rm":
		if len(pos) != 2 {
			return errUsage
		}
		id, err := app.FindMember(t, pos[1])
		if err != nil {
			return err
		}
		if t.State.Members[id].Machine == nil {
			return fmt.Errorf("%s is a person: use onceenv member rm", pos[1])
		}
		var lost []string
		if _, err := x.app.EditOnServer(ctx, c, func(t *teamT, me *privT) (err error) {
			lost, err = t.RemoveMember(me, id)
			return err
		}); err != nil {
			return err
		}
		fmt.Fprintf(x.out, "Removed %s. The server refuses its token from now on.\n", pos[1])
		x.exposed(pos[1], lost)
		return nil
	}
	return errUsage
}

type remoteFlags struct {
	service, cache string
	age, timeout   time.Duration
	noConfig       bool
}

func (r *remoteFlags) add(f *flag.FlagSet) {
	f.StringVar(&r.cache, "cache", "", "with --remote: keep an encrypted copy in this directory, for when the server cannot be reached")
	f.DurationVar(&r.age, "cache-max-age", 24*time.Hour, "with --remote: the oldest copy to use")
	f.DurationVar(&r.timeout, "timeout", 30*time.Second, "with --remote: give up on the server after this long")
	f.BoolVar(&r.noConfig, "no-config", false, "with --remote: ignore onceenv.toml and pass every key the machine has")
}

// remoteEnv gets this machine's values from the server. If there is an
// onceenv.toml, its names, defaults and templates apply as they do locally.
func (x *ctx) remoteEnv(r *remoteFlags) (map[string]string, error) {
	tk, err := remote.TokenFromEnv()
	if err != nil {
		return nil, err
	}
	res, err := remote.Fetch(context.Background(), tk, remote.Options{Timeout: r.timeout, CacheDir: r.cache, CacheAge: r.age, Connect: os.Getenv(remote.EnvConnect),
		Warn: func(s string) { fmt.Fprintln(x.err, "onceenv: "+s) }})
	if err != nil {
		return nil, err
	}
	c, err := x.config()
	if r.noConfig || errors.Is(err, project.ErrNoConfig) {
		return res.Values()
	}
	if err != nil {
		return nil, err
	}
	for env := range c.Environments { // a token says which environment it is for
		if c.Environments[env].Team == tk.Project {
			if c, err = c.For(env); err != nil {
				return nil, err
			}
			break
		}
	}
	if c.Team.ID != tk.Project {
		return nil, fmt.Errorf("%s/%s is for another project than this token. To ignore it, pass --no-config", c.Root, project.ConfigName)
	}
	// Whoever made the token chose its keys, so there is nothing left to approve.
	d := &vault.Data{Identity: res.Key, Projects: map[string]*vault.Project{c.Project: {Approved: map[string][]string{c.Root: res.Keys()}}}}
	e, err := app.ResolveFor(c, d, res.Team, service(c, r.service))
	if err != nil {
		return nil, err
	}
	if len(e.Missing) > 0 {
		return nil, fmt.Errorf("this machine has no value for %s: the team may not have one, or the machine was not given it", strings.Join(e.Missing, ", "))
	}
	return e.Vars, errors.Join(e.Errs...)
}

func cmdFetch(x *ctx, args []string) error {
	var r remoteFlags
	if _, err := x.flags("fetch", args, func(f *flag.FlagSet) {
		r.add(f)
		f.StringVar(&r.service, "service", "", "for one service")
	}); err != nil {
		return err
	}
	if isTTY(x.out) {
		return errors.New("this prints values, so it writes only to a pipe. To start a program with them: onceenv run --remote -- COMMAND")
	}
	v, err := x.remoteEnv(&r)
	if err != nil {
		return err
	}
	return json.NewEncoder(x.out).Encode(v)
}
