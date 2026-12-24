package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/app"
	"github.com/Abhishek-Punhani/onceenv/internal/broker"
	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/project"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
	"github.com/Abhishek-Punhani/onceenv/internal/vault"
)

type (
	teamT = team.Team
	privT = identity.Private
)

func cmdID(x *ctx, args []string) error {
	var name string
	if _, err := x.flags("id", args, func(f *flag.FlagSet) { f.StringVar(&name, "name", "", "set the name others see") }); err != nil {
		return err
	}
	if err := x.open(); err != nil {
		return err
	}
	if name != "" {
		if err := x.app.Store.Update(func(d *vault.Data) error { d.Identity.Name = name; return nil }); err != nil {
			return err
		}
	}
	me, err := x.app.Me()
	if err != nil {
		return err
	}
	// The long text goes to stdout, so `onceenv id > me.txt` gives a clean file.
	fmt.Fprintf(x.err, "Name:         %s\nFingerprint:  %s\n\nSend the text below to the other person in any chat. "+
		"Then read the fingerprint to them by voice or in person.\n\n", me.Name, identity.Fingerprint(me.ID()))
	fmt.Fprintln(x.out, me.String())
	return nil
}

// text reads a pasted blob from a file, a pipe or the terminal.
func (x *ctx) text(pos []string, what string) (string, error) {
	if len(pos) > 0 {
		b, err := os.ReadFile(pos[0])
		return string(b), err
	}
	if isTTY(x.in) {
		// A terminal cuts long pasted lines at 1024 characters, and these are longer.
		return "", fmt.Errorf("save the %s to a file and pass its name, or pipe it in (for example: pbpaste | onceenv ...)", what)
	}
	b, err := io.ReadAll(io.LimitReader(x.in, 1<<20))
	return string(b), err
}

func cmdContact(x *ctx, args []string) error {
	var name, fp string
	pos, err := x.flags("contact", args, func(f *flag.FlagSet) {
		f.StringVar(&name, "name", "", "what to call them")
		f.StringVar(&fp, "fingerprint", "", "the fingerprint they read to you")
	})
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errUsage
	}
	if err := x.open(); err != nil {
		return err
	}
	switch pos[0] {
	case "add":
		s, err := x.text(pos[1:], "identity text")
		if err != nil {
			return err
		}
		if _, err := identity.Parse(s); err != nil {
			return err
		}
		if fp == "" {
			// Do not show the fingerprint of the received text: people would agree
			// without comparing. They have to type what the other person says.
			if fp, err = x.ask("Ask them, by voice or in person, for their fingerprint and type it here: "); err != nil {
				return fmt.Errorf("%w: pass --fingerprint", err)
			}
		}
		p, err := x.app.AddContact(name, s, fp)
		if err != nil {
			return err
		}
		fmt.Fprintf(x.out, "Verified and saved %s.\n", p.Name)
		return nil
	case "list":
		d := x.app.Store.Data()
		rows := [][]string{{"NAME", "FINGERPRINT"}}
		for _, n := range slices.Sorted(maps.Keys(d.Contacts)) {
			p, err := identity.Parse(d.Contacts[n])
			if err != nil {
				return err
			}
			rows = append(rows, []string{n, identity.Fingerprint(p.ID())})
		}
		x.table(rows...)
		return nil
	case "rm":
		if len(pos) != 2 {
			return errUsage
		}
		return x.app.Store.Update(func(d *vault.Data) error {
			if _, ok := d.Contacts[pos[1]]; !ok {
				return fmt.Errorf("no contact named %q", pos[1])
			}
			delete(d.Contacts, pos[1])
			return nil
		})
	}
	return errUsage
}

func cmdShare(x *ctx, args []string) error {
	var to string
	pos, err := x.flags("share", args, func(f *flag.FlagSet) { f.StringVar(&to, "to", "", "a verified contact") })
	if err != nil {
		return err
	}
	if len(pos) == 0 || to == "" {
		return errUsage
	}
	if err := x.open(); err != nil {
		return err
	}
	p, err := x.app.Contact(to)
	if err != nil {
		return err
	}
	d := x.app.Store.Data()
	vals := map[string]string{}
	for _, k := range pos {
		s := d.Globals[k]
		if c, err := x.config(); err == nil && d.Projects[c.Project] != nil {
			if o := d.Projects[c.Project].Overrides[""][k]; o != nil {
				s = o
			}
		}
		if s == nil {
			return fmt.Errorf("%s has no value in your vault", k)
		}
		vals[k] = s.Value
	}
	t, err := x.app.Share(p, vals)
	if err != nil {
		return err
	}
	fmt.Fprintf(x.err, "Only %s can open this text, so any chat will do. They run: onceenv receive\n"+
		"They will be able to read, keep and pass on the value. To let someone use a key without that, see `onceenv help broker`.\n\n", to)
	fmt.Fprintln(x.out, t)
	return nil
}

func cmdReceive(x *ctx, args []string) error {
	pos, err := x.flags("receive", args, nil)
	if err != nil {
		return err
	}
	s, err := x.text(pos, "share text")
	if err != nil {
		return err
	}
	if err := x.open(); err != nil {
		return err
	}
	r, err := x.app.Receive(s)
	if err != nil {
		return err
	}
	fmt.Fprintf(x.out, "From %s, %s:\n", r.From, r.Time.Local().Format("2006-01-02 15:04"))
	return x.app.Store.Update(func(d *vault.Data) error {
		for _, k := range slices.Sorted(maps.Keys(r.Values)) {
			if old := d.Globals[k]; old != nil && old.Value != r.Values[k] {
				return fmt.Errorf("you already have a different global %s. Remove it first with `onceenv rm %s`, then receive again. Nothing was saved", k, k)
			}
			d.Globals[k] = &vault.Secret{Value: r.Values[k], Note: "from " + r.From, Updated: time.Now().UTC()}
			fmt.Fprintf(x.out, "  saved %s\n", k)
		}
		return nil
	})
}

func (x *ctx) team() (*project.Config, *team.Team, error) {
	c, err := x.both()
	if err != nil {
		return nil, nil, err
	}
	t, err := x.app.Team(c)
	if err == nil && t == nil {
		err = app.ErrNoTeam
	}
	return c, t, err
}

func cmdTeam(x *ctx, args []string) error {
	var fp string
	pos, err := x.flags("team", args, func(f *flag.FlagSet) {
		f.StringVar(&fp, "fingerprint", "", "trust: the owner's fingerprint, as they read it to you")
	})
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errUsage
	}
	switch pos[0] {
	case "create":
		c, err := x.both()
		if err != nil {
			return err
		}
		t, err := x.app.CreateTeam(c)
		if err != nil {
			return err
		}
		fmt.Fprintf(x.out, "Created a team for %s. Your fingerprint is %s.\nCommit onceenv.toml and %s: values in it are encrypted.\n",
			c.Project, identity.Fingerprint(t.State.Founder), c.TeamFile())
		return nil
	case "trust":
		c, err := x.both()
		if err != nil {
			return err
		}
		t, err := app.ReadTeam(c)
		if err != nil {
			return err
		}
		if fp == "" {
			if fp, err = x.ask(fmt.Sprintf("This team says it was founded by %q. Ask them, by voice or in person, for their fingerprint and type it here: ",
				t.FounderName())); err != nil {
				return fmt.Errorf("%w: pass --fingerprint", err)
			}
		}
		if _, err := x.app.Trust(c, fp); err != nil {
			return err
		}
		fmt.Fprintln(x.out, "Trusted. Later changes to the team file are checked against the owner's key.")
		return nil
	case "status":
		c, t, err := x.team()
		if err != nil {
			return err
		}
		seq, h := t.Head()
		me, err := x.app.Me()
		if err != nil {
			return err
		}
		var owners []string
		for _, id := range t.State.Owners() {
			owners = append(owners, t.State.Name(id))
		}
		role := t.State.Role(me.ID(), "")
		if role == "" {
			role = "limited to some keys, or none"
		}
		fmt.Fprintf(x.out, "%s, change %d (%s)\nOwners: %s\nFounded by: %s, %s\nYour role: %s\n", c.Project, seq, h[:12], strings.Join(owners, ", "),
			t.FounderName(), identity.Fingerprint(t.State.Founder), role)
		if b := t.State.Broker; b != nil {
			fmt.Fprintf(x.out, "Broker: %s, run by %s\n", b.Addr, t.State.Name(b.Member))
		}
		rows := [][]string{{"KEY", "VERSION", "BY", "YOU", ""}}
		for _, k := range slices.Sorted(maps.Keys(t.State.Secrets)) {
			s := t.State.Secrets[k]
			warn := ""
			if len(s.Exposed) > 0 {
				warn = "ROTATE: " + strings.Join(s.Exposed, ", ") + " had this value"
			}
			r := t.State.Role(me.ID(), k)
			if r == "" {
				r = "-"
			}
			rows = append(rows, []string{k, fmt.Sprint(s.Version), t.State.Name(s.Author), r, warn})
		}
		x.table(rows...)
		return nil
	case "merge":
		c, err := x.both()
		if err != nil {
			return err
		}
		if len(pos) != 2 {
			return errors.New("usage: onceenv team merge FILE\n\nFirst put the other side's onceenv.team.json in place and save your own version to a file:\n" +
				"  git show ORIG_HEAD:./onceenv.team.json > /tmp/mine.json   (your commit from before the merge)\n" +
				"  git checkout --theirs onceenv.team.json\n  onceenv team merge /tmp/mine.json")
		}
		b, err := os.ReadFile(pos[1])
		if err != nil {
			return err
		}
		r, err := x.app.MergeTeam(c, b)
		if err != nil {
			return err
		}
		for _, a := range r.Applied {
			fmt.Fprintln(x.out, "signed again: "+a)
		}
		for _, d := range r.Dropped {
			fmt.Fprintln(x.out, "NOT carried over, do it again if you still want it: "+d)
		}
		fmt.Fprintln(x.out, "The team file is in order.")
		return nil
	}
	return errUsage
}

func csv(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func describe(g team.Grant) string {
	s := g.Role
	if len(g.Keys) > 0 {
		s += " " + strings.Join(g.Keys, ",")
	}
	if len(g.Methods) > 0 {
		s += ", methods " + strings.Join(g.Methods, ",")
	}
	if len(g.Paths) > 0 {
		s += ", paths " + strings.Join(g.Paths, ",")
	}
	if g.RPM > 0 {
		s += fmt.Sprintf(", %d a minute", g.RPM)
	}
	if g.Expires != nil {
		s += ", until " + g.Expires.Local().Format("2006-01-02 15:04")
	}
	return s
}

func (x *ctx) exposed(who string, keys []string) {
	if len(keys) == 0 {
		return
	}
	fmt.Fprintf(x.out, "\n%s had these values and may still have them:\n  %s\n"+
		"New versions are encrypted without them, but only the provider can stop an old key. For each one, create a new key there, revoke the old one, then run:\n"+
		"  onceenv set KEY --team --rotated\n", who, strings.Join(keys, "\n  "))
}

func cmdMember(x *ctx, args []string) error {
	var role, keys, methods, paths string
	var rpm int
	var expires time.Duration
	pos, err := x.flags("member", args, func(f *flag.FlagSet) {
		f.StringVar(&role, "role", "", "use, view, edit, manage or owner")
		x.noWaitFlag(f)
		f.StringVar(&keys, "keys", "", "limit to these keys, for example STRIPE_*,OPENAI_API_KEY")
		f.DurationVar(&expires, "expires", 0, "use only: stop after this long, for example 72h")
		f.IntVar(&rpm, "rpm", 0, "use only: requests a minute")
		f.StringVar(&methods, "methods", "", "use only: for example GET,POST")
		f.StringVar(&paths, "paths", "", "use only: for example /v1/customers/*")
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
	switch pos[0] {
	case "list":
		rows := [][]string{{"NAME", "FINGERPRINT", "ACCESS"}}
		for _, id := range slices.Sorted(maps.Keys(t.State.Members)) {
			m := t.State.Members[id]
			for i, g := range m.Grants {
				n, f := m.Public.Name, identity.Fingerprint(id)
				if i > 0 {
					n, f = "", ""
				}
				a := describe(g)
				if m.Machine != nil {
					a += " (machine)"
				}
				rows = append(rows, []string{n, f, a})
			}
		}
		x.table(rows...)
		return nil
	case "add", "set":
		if len(pos) != 2 || role == "" {
			return errUsage
		}
		var pub *identity.Public
		var grants, old []team.Grant
		if id, err := app.FindMember(t, pos[1]); err == nil {
			pub, old = t.State.Members[id].Public, t.State.Members[id].Grants
			if pos[0] == "add" { // a second grant next to the first
				grants = append(grants, old...)
			}
		} else if pub, err = x.app.Contact(pos[1]); err != nil {
			return err
		}
		g := team.Grant{Role: role, Keys: csv(keys), RPM: rpm, Methods: csv(strings.ToUpper(methods)), Paths: csv(paths)}
		if expires > 0 {
			e := time.Now().Add(expires).UTC().Truncate(time.Second)
			g.Expires = &e
		}
		if err := team.CheckReplace(old, g); err != nil {
			return err
		}
		grants = append(grants, g)
		var lost []string
		if _, err := x.edit(c, func(t *teamT, me *privT) (err error) {
			lost, err = t.SetMember(me, pub, grants)
			return err
		}, nil); err != nil {
			return err
		}
		if pos[0] == "set" {
			for _, o := range old {
				fmt.Fprintf(x.out, "%s had: %s\n", pub.Name, describe(o))
			}
		}
		for _, n := range grants {
			fmt.Fprintf(x.out, "%s now has: %s\n", pub.Name, describe(n))
		}
		if role == team.RoleUse {
			fmt.Fprintln(x.out, "They never receive the value. They need the broker: see `onceenv help broker` and `onceenv policy list`.")
		} else {
			fmt.Fprintln(x.out, "They receive the values and can copy them. Taking the role away later does not take back what they copied.")
		}
		x.exposed(pub.Name, lost)
		if h := commitHint(c); h != "" {
			fmt.Fprintln(x.out, strings.TrimSpace(h))
		}
		return nil
	case "rm":
		if len(pos) != 2 {
			return errUsage
		}
		id, err := app.FindMember(t, pos[1])
		if err != nil {
			return err
		}
		var lost []string
		_, err = x.edit(c, func(t *teamT, me *privT) (err error) {
			lost, err = t.RemoveMember(me, id)
			return err
		}, func(*teamT) {
			fmt.Fprintf(x.out, "Removed %s. Every value they could read is encrypted again without them.\n", pos[1])
			x.exposed(pos[1], lost)
		})
		if err != nil {
			return err
		}
		if c.Environment == "" {
			fmt.Fprintf(x.out, "Commit and push %s now: others, and a broker on another machine, learn of this only from the file.\n", c.TeamFile())
		}
		return nil
	}
	return errUsage
}

func cmdPolicy(x *ctx, args []string) error {
	var host, header, format, methods, paths, placeholder, baseEnv, basePath string
	var anyPath, private, super, pg bool
	pos, err := x.flags("policy", args, func(f *flag.FlagSet) {
		f.StringVar(&host, "host", "", "exact host, for example api.stripe.com")
		f.StringVar(&header, "header", "Authorization", "header that carries the key")
		f.StringVar(&format, "format", "Bearer {}", "{} is the key; {basic:USER} is basic auth with the key as password")
		f.StringVar(&methods, "methods", "", "allowed methods (default: all)")
		f.StringVar(&paths, "paths", "", "allowed paths: * is one segment, a final ** is the rest")
		f.BoolVar(&anyPath, "any-path", false, "allow every path, including any that create or show keys")
		f.BoolVar(&private, "allow-private", false, "allow a private or local address")
		f.StringVar(&placeholder, "placeholder", "", "start of the placeholder, for SDKs that check the format (sk_test_)")
		f.StringVar(&baseEnv, "base-url-env", "", "variable that points an SDK at the local gateway (OPENAI_BASE_URL)")
		f.StringVar(&basePath, "base-path", "", "path to add to that URL (/v1)")
		f.BoolVar(&pg, "postgres", false, "the key is a postgres:// URL")
		f.BoolVar(&super, "allow-superuser", false, "postgres: allow a role that can create other logins")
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
	switch pos[0] {
	case "list":
		rows := [][]string{{"KEY", "KIND", "HOSTS", "METHODS", "PATHS"}}
		all := func(s []string) string {
			if len(s) == 0 {
				return "all"
			}
			return strings.Join(s, " ")
		}
		for _, k := range slices.Sorted(maps.Keys(t.State.Policies)) {
			p := t.State.Policies[k]
			m, pa := all(p.Methods), all(p.Paths)
			if p.Kind == "postgres" {
				m, pa = "-", "whatever the database role can do"
			}
			rows = append(rows, []string{k, p.Kind, strings.Join(p.Hosts, " "), m, pa})
		}
		x.table(rows...)
		return nil
	case "rm":
		if len(pos) != 2 {
			return errUsage
		}
		return x.app.EditTeam(c, func(t *teamT, me *privT) error { return t.SetPolicy(me, pos[1], nil) })
	case "set":
		if len(pos) != 2 {
			return errUsage
		}
		var p *team.Policy
		switch {
		case pg:
			if host == "" {
				return errors.New("give the database host: --host db.example.com:5432")
			}
			p = &team.Policy{Kind: "postgres", Hosts: csv(host), AllowPrivate: private, AllowSuper: super}
		case host == "":
			if p = project.SuggestPolicy(pos[1]); p == nil {
				return errors.New("no built-in policy for this key: give --host and --paths")
			}
			p.AllowPrivate = private
			if paths != "" {
				p.Paths = csv(paths)
			}
			if anyPath {
				p.Paths = nil
			}
			if methods != "" {
				p.Methods = csv(strings.ToUpper(methods))
			}
		default:
			if paths == "" && !anyPath {
				return errors.New("list the paths people need with --paths, or pass --any-path. " +
					"Many APIs have an endpoint that creates or shows keys, and --any-path includes it")
			}
			p = &team.Policy{Kind: "http", Hosts: csv(strings.ToLower(host)), Header: header, Format: format, Methods: csv(strings.ToUpper(methods)),
				Paths: csv(paths), AllowPrivate: private, Placeholder: placeholder, BaseURLEnv: baseEnv, BasePath: basePath}
		}
		if err := x.app.EditTeam(c, func(t *teamT, me *privT) error { return t.SetPolicy(me, pos[1], p) }); err != nil {
			return err
		}
		fmt.Fprintf(x.out, "The broker may send %s to %s. Commit %s.\n", pos[1], strings.Join(p.Hosts, ", "), c.TeamFile())
		return nil
	}
	return errUsage
}

const brokerHelp = `The broker lets someone use a key that never leaves your machine.

  1. onceenv policy set STRIPE_SECRET_KEY       where the key may be sent
  2. onceenv broker set 100.64.1.5:7443         where teammates reach you (VPN or LAN address)
  3. onceenv member add Sam --role use --keys STRIPE_SECRET_KEY
  4. onceenv broker serve                       keep this running

Sam runs "onceenv run -- npm start" as usual. The process gets a placeholder. Requests to the
allowed host travel to your machine, get the key there, and go on to the provider.

It stops when your machine sleeps. For something always on, run it on a small server: make an
identity there, add it as a member with --role view for those keys, and point "broker set" at it
with --member.`

func cmdBroker(x *ctx, args []string) error {
	var listen, member string
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(x.out, brokerHelp)
		if len(args) == 0 {
			return errUsage
		}
	}
	pos, err := x.flags("broker", args, func(f *flag.FlagSet) {
		f.StringVar(&listen, "listen", "", "serve: address to listen on (default: the address from `broker set`)")
		f.StringVar(&member, "member", "", "set: the member whose machine runs it (default: you)")
	})
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errUsage
	}
	switch pos[0] {
	case "set":
		if len(pos) != 2 {
			return errUsage
		}
		if err := broker.SplitAddr(pos[1]); err != nil {
			return err
		}
		c, t, err := x.team()
		if err != nil {
			return err
		}
		me, err := x.app.Me()
		if err != nil {
			return err
		}
		id := me.ID()
		if member != "" {
			if id, err = app.FindMember(t, member); err != nil {
				return err
			}
		}
		if err := x.app.EditTeam(c, func(t *teamT, me *privT) error { return t.SetBroker(me, pos[1], id) }); err != nil {
			return err
		}
		fmt.Fprintf(x.out, "Teammates will use the broker at %s. Commit %s, then run: onceenv broker serve\n", pos[1], c.TeamFile())
		return nil
	case "serve":
		c, t, err := x.team()
		if err != nil {
			return err
		}
		if t.State.Broker == nil {
			return errors.New("first say where teammates reach this machine: onceenv broker set HOST:PORT")
		}
		me, err := x.app.Me()
		if err != nil {
			return err
		}
		if t.State.Broker.Member != me.ID() {
			return fmt.Errorf("the team file says %s runs the broker, so teammates would reject this one", t.State.Name(t.State.Broker.Member))
		}
		if listen == "" {
			listen = t.State.Broker.Addr
		}
		log, err := os.OpenFile(x.app.BrokerLog(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer log.Close()
		ln, err := net.Listen("tcp", listen)
		if err != nil {
			return err
		}
		c1, stop := signal.NotifyContext(context.Background(), forwarded...)
		defer stop()
		fmt.Fprintf(x.err, "Broker for %s on %s. Requests are logged in %s. Stop with Ctrl-C.\n", c.Project, ln.Addr(), x.app.BrokerLog())
		s := &broker.Server{Me: x.app.Store.Data().Identity, Source: x.app.BrokerSource(c), Audit: broker.NewAudit(log)}
		return s.Serve(c1, ln)
	case "log":
		if err := x.open(); err != nil {
			return err
		}
		b, err := os.ReadFile(x.app.BrokerLog())
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(x.out, "No requests yet.")
			return nil
		}
		if err != nil {
			return err
		}
		rows := [][]string{{"TIME", "WHO", "KEY", "REQUEST", "RESULT"}}
		for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			var e broker.Event
			if json.Unmarshal([]byte(l), &e) != nil {
				continue
			}
			r := fmt.Sprint(e.Status)
			if e.Denied != "" {
				r = "refused: " + e.Denied
			}
			if e.Redacted > 0 {
				r += fmt.Sprintf(" (the provider sent the key back; removed %d times)", e.Redacted)
			}
			rows = append(rows, []string{e.Time.Local().Format("01-02 15:04:05"), e.Member, e.Key, strings.TrimSpace(e.Method + " " + e.Host + e.Path), r})
		}
		x.table(rows...)
		return nil
	}
	return errUsage
}

func cmdBackup(x *ctx, args []string) error {
	pos, err := x.flags("backup", args, nil)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errUsage
	}
	if _, err := os.Stat(pos[0]); err == nil {
		return fmt.Errorf("%s already exists", pos[0])
	}
	if err := x.open(); err != nil {
		return err
	}
	p, err := x.backupPass(true)
	if err != nil {
		return err
	}
	if err := x.app.Backup(pos[0], p); err != nil {
		return err
	}
	fmt.Fprintf(x.out, "Wrote %s. It holds every value and your identity. Keep it and its passphrase apart, off this machine.\n", pos[0])
	return nil
}

// backupPass uses its own variable, so a vault passphrase in the environment is
// not reused by accident.
func (x *ctx) backupPass(create bool) (string, error) {
	if p := os.Getenv("ONCEENV_BACKUP_PASSPHRASE_FILE"); p != "" {
		b, err := os.ReadFile(p)
		return strings.TrimRight(string(b), "\r\n"), err
	}
	p, err := x.hidden("Backup passphrase: ")
	if err != nil || !create {
		return p, err
	}
	if len(p) < 8 {
		return "", errors.New("use a passphrase of at least 8 characters")
	}
	q, err := x.hidden("Repeat it: ")
	if err == nil && p != q {
		err = errors.New("the two passphrases differ")
	}
	return p, err
}

func cmdRestore(x *ctx, args []string) error {
	var pass bool
	pos, err := x.flags("restore", args, func(f *flag.FlagSet) {
		f.BoolVar(&pass, "passphrase", false, "protect the new vault with a passphrase, not the OS keychain")
	})
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errUsage
	}
	h, err := app.Home()
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	bp, err := x.backupPass(false)
	if err != nil {
		return err
	}
	b, err := vault.OpenPassphrase(string(raw), bp)
	if err != nil {
		return err
	}
	d, err := vault.Import(b)
	if err != nil {
		return err
	}
	mode, vp := vault.ModeKeychain, ""
	if pass {
		mode = vault.ModePassphrase
		if vp, err = x.newPassphrase("vault passphrase"); err != nil {
			return err
		}
	}
	// Keep an existing vault: it may hold values newer than the backup.
	moved := ""
	if _, err := os.Stat(vault.Path(h)); err == nil {
		moved = filepath.Join(h, "vault.replaced-"+time.Now().Format("20060102-150405"))
		if err := os.Rename(vault.Path(h), moved); err != nil {
			return err
		}
		os.Remove(filepath.Join(h, "seq"))
	}
	if _, err := vault.Create(h, mode, vp, d); err != nil {
		if moved != "" {
			err = errors.Join(err, os.Rename(moved, vault.Path(h)))
		}
		return err
	}
	fmt.Fprintf(x.out, "Restored %d global values and %d projects.\n", len(d.Globals), len(d.Projects))
	if moved != "" {
		fmt.Fprintf(x.out, "The previous vault is kept as %s.\n", moved)
	}
	return nil
}

func cmdVault(x *ctx, args []string) error {
	var pass, chain bool
	pos, err := x.flags("vault", args, func(f *flag.FlagSet) {
		f.BoolVar(&pass, "passphrase", false, "rekey: protect it with a new passphrase")
		f.BoolVar(&chain, "keychain", false, "rekey: keep the key in the OS keychain")
	})
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errUsage
	}
	switch pos[0] {
	case "info":
		if err := x.open(); err != nil {
			return err
		}
		fmt.Fprintf(x.out, "File: %s\nKey:  %s\n", vault.Path(x.app.Home), x.app.Store.Mode())
		return nil
	case "accept-rollback":
		h, err := app.Home()
		if err != nil {
			return err
		}
		if y, err := x.confirm("Use this older vault file? Values changed since then will be lost."); err != nil || !y {
			return errors.Join(err, errors.New("nothing changed"))
		}
		_, err = vault.AcceptRollback(h, x.passphrase)
		return err
	case "rekey":
		if err := x.open(); err != nil {
			return err
		}
		mode, p := x.app.Store.Mode(), ""
		if pass {
			mode = vault.ModePassphrase
		} else if chain {
			mode = vault.ModeKeychain
		}
		if mode == vault.ModePassphrase {
			if p, err = x.hidden("New vault passphrase: "); err != nil {
				return err
			}
			q, err := x.hidden("Repeat it: ")
			if err != nil {
				return err
			}
			if p != q {
				return errors.New("the two passphrases differ")
			}
		}
		if err := x.app.Store.Rekey(mode, p); err != nil {
			return err
		}
		fmt.Fprintf(x.out, "The vault has a new key (%s).\n", mode)
		return nil
	}
	return errUsage
}
