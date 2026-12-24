// Package cli is the command line of onceenv.
package cli

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/Abhishek-Punhani/onceenv/internal/app"
	"github.com/Abhishek-Punhani/onceenv/internal/project"
	"github.com/Abhishek-Punhani/onceenv/internal/vault"
	"golang.org/x/term"
)

// Version is set at release time with -ldflags.
var Version = "dev"

type ctx struct {
	in       io.Reader
	out, err io.Writer
	app      *app.App
	line     *bufio.Reader
	env      string // --env
	newEnv   bool   // it need not exist yet
	noWait   bool   // --no-wait

	noWaitOnce bool
	before     map[string]string // what each target was before a change; see wants
}

type command struct {
	usage, short string
	run          func(*ctx, []string) error
}

// exitError carries a child's exit code.
type exitError int

func (e exitError) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

var errUsage = errors.New("usage")

var commands map[string]command

func init() {
	commands = map[string]command{
		"init":      {"init [--name PROJECT] [--passphrase] [--vault-only]", "create your vault, and onceenv.toml in this directory", cmdInit},
		"set":       {"set KEY [--project] [--service S] [--team] [--env E [--first CLUSTER,...]] [--rotated] [--public] [--note TEXT] [--generate KIND | --template T]", "store a value (typed or piped, never an argument)", cmdSet},
		"get":       {"get KEY [--project] [--service S] [--team]", "print one value", cmdGet},
		"rm":        {"rm KEY [--project] [--service S] [--team]", "delete a value", cmdRm},
		"list":      {"list", "list what is in your vault, without values", cmdList},
		"add":       {"add KEY|TEMPLATE... [--service S]", "declare keys in onceenv.toml, or everything a template needs", cmdAdd},
		"templates": {"templates", "list the key templates", cmdTemplates},
		"import":    {"import [FILE] [--to auto|project|global] [--service S] [--delete]", "read a .env file into the vault", cmdImport},
		"discover":  {"discover [DIR]", "find .env files under a directory and show which values repeat", cmdDiscover},
		"status":    {"status [--service S]", "show where each key of this project comes from", cmdStatus},
		"allow":     {"allow [--yes]", "let this directory read the keys it asks for", cmdAllow},
		"run":       {"run [--service S] [--remote [--cache DIR]] -- COMMAND [ARGS...]", "run a command with its keys in the environment", cmdRun},
		"example":   {"example [--force]", "write .env.example (names only)", cmdExample},
		"ui":        {"ui [--no-open]", "open the UI in your browser", cmdUI},
		"app":       {"app | app install | app uninstall", "open the UI in a window of its own, or add its icon to your apps", cmdApp},
		"scan":      {"scan [--staged] [--patterns-only] [PATH...]", "look for leaked secrets", cmdScan},
		"hook":      {"hook install|uninstall", "add the scan to this repo's pre-commit hook", cmdHook},
		"id":        {"id [--name NAME]", "show your identity and fingerprint", cmdID},
		"contact":   {"contact add [FILE] [--name N] [--fingerprint F] | list | rm NAME", "manage the people you share with", cmdContact},
		"share":     {"share KEY... --to CONTACT", "encrypt values for one person, as text to paste in a chat", cmdShare},
		"receive":   {"receive [FILE]", "open such a text and store the values", cmdReceive},
		"team":      {"team create|trust|status|merge", "share this project", cmdTeam},
		"member":    {"member add|set CONTACT --role use|view|edit|manage [--keys K,...] [limits] | rm NAME | list", "manage who can do what", cmdMember},
		"policy":    {"policy set KEY ... | rm KEY | list", "say where the broker may send a key", cmdPolicy},
		"broker":    {"broker set HOST:PORT | serve [--listen A] | log", "let people use keys without receiving them", cmdBroker},
		"server":    {"server set URL | push [--create] | pull [--merge]", "keep the team file on a server, for deployed programs", cmdServer},
		"machine":   {"machine add NAME --keys K,... [--out FILE] [--oidc-issuer URL --oidc-subject S] | rm NAME | list", "give a deployed program its own token", cmdMachine},
		"env":       {"env create NAME | list", "keep production apart: own people, values and clusters", cmdEnv},
		"cluster":   {"cluster add NAME --namespaces N,... --image I [--connect C] [--allow-restart] [--context K] | status | rm NAME | manifest", "bring values into Kubernetes clusters", cmdCluster},
		"target":    {"target set NAME --cluster C --namespace N --secret S --keys K,... | import NAME ... | rm NAME | list", "say which Kubernetes Secret gets which keys", cmdTarget},
		"release":   {"release KEY", "let all clusters use a value that was set with --first", cmdRelease},
		"undo":      {"undo KEY [--project] [--service S] [--team] [--env E] [--to VERSION]", "bring an earlier value back", cmdUndo},
		"rotate":    {"rotate [KEY [--generate KIND] [--places N,...] [--first CLUSTER]] | KEY --continue|--undo|--done", "replace a value in every project, team and cluster that uses it", cmdRotate},
		"render":    {"render FILE [--service S]", "print a config file with ${KEY} filled in", cmdRender},
		"fetch":     {"fetch [--service S] [--cache DIR]", "write a machine's values to a pipe as JSON (for the Node and Python helpers)", cmdFetch},
		"sdk":       {"sdk", "serve one SDK over stdin and stdout (started by the Python and Node SDKs)", cmdSDK},
		"backup":    {"backup FILE", "write a passphrase-protected copy of the whole vault", cmdBackup},
		"restore":   {"restore FILE [--passphrase]", "rebuild the vault from a backup", cmdRestore},
		"vault":     {"vault info | rekey [--passphrase|--keychain] | accept-rollback", "manage the vault file", cmdVault},
		"version":   {"version", "print the version", cmdVersion},
	}
}

var groups = []struct {
	title string
	names []string
}{
	{"Everyday", []string{"init", "set", "add", "import", "run", "status", "rotate", "undo", "app", "ui"}},
	{"Values", []string{"get", "rm", "list", "templates", "discover", "allow", "example", "render"}},
	{"Leak protection", []string{"hook", "scan"}},
	{"Sharing", []string{"id", "contact", "share", "receive", "team", "member", "policy", "broker"}},
	{"Clusters", []string{"env", "cluster", "target", "release"}},
	{"Deployed programs", []string{"server", "machine", "fetch", "sdk"}},
	{"Safety", []string{"backup", "restore", "vault", "version"}},
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "onceenv: set a secret once, use it in every project.\n\nUsage: onceenv COMMAND")
	for _, g := range groups {
		fmt.Fprintf(w, "\n%s\n", g.title)
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		for _, n := range g.names {
			fmt.Fprintf(tw, "  %s\t%s\n", n, commands[n].short)
		}
		tw.Flush()
	}
	fmt.Fprintln(w, "\nRun `onceenv help COMMAND` for its options.")
}

const configHelp = `onceenv.toml lists the keys a project needs. Commit it.

  project = "shop"

  [env]                                  # for every service
  STRIPE_SECRET_KEY = {}                 # same name in the vault
  OPENAI_API_KEY = { from = "OPENAI_WORK_KEY" }
  PORT = { default = "3000" }            # not a secret: committed as it is
  SENTRY_DSN = { optional = true }
  DB_USER = { inject = false }           # only for use in templates
  DB_PASSWORD = { inject = false }
  DATABASE_URL = { template = "postgres://${DB_USER}:${DB_PASSWORD|url}@localhost/shop" }

  [services.api]                         # chosen by directory, or with --service api
  path = "services/api"
  [services.api.env]
  REDIS_URL = {}

A value is looked up in this order: service override, project override, team,
global default, then the default in this file.`

// Main runs the CLI and returns the exit code.
func Main(args []string, in io.Reader, out, errw io.Writer) int {
	if len(args) == 0 {
		usage(out)
		return 0
	}
	name := args[0]
	if name == "help" || name == "-h" || name == "--help" {
		if len(args) > 1 && args[1] == "config" {
			fmt.Fprintln(out, configHelp)
		} else if len(args) > 1 && commands[args[1]].run != nil {
			return Main([]string{args[1], "-h"}, in, out, errw)
		} else {
			usage(out)
		}
		return 0
	}
	if name == "--version" {
		name = "version"
	}
	c, ok := commands[name]
	if !ok {
		fmt.Fprintf(errw, "onceenv: unknown command %q. Run `onceenv help`.\n", name)
		return 2
	}
	x := &ctx{in: in, out: out, err: errw}
	err := c.run(x, args[1:])
	var ee exitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee):
		return int(ee)
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, errUsage):
		fmt.Fprintf(errw, "usage: onceenv %s\n", c.usage)
		return 2
	}
	fmt.Fprintf(errw, "onceenv: %v\n", err)
	return 1
}

// flags parses args with options allowed after positional arguments.
func (x *ctx) flags(name string, args []string, setup func(*flag.FlagSet)) ([]string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if setup != nil {
		setup(fs)
	}
	if envCommands[strings.Fields(name)[0]] {
		fs.StringVar(&x.env, "env", "", "the environment, for example prod")
	}
	help := func() {
		c := commands[strings.Fields(name)[0]]
		fmt.Fprintf(x.out, "%s\n\nusage: onceenv %s\n", c.short, c.usage)
		fs.SetOutput(x.out)
		any := false
		fs.VisitAll(func(*flag.Flag) { any = true })
		if any {
			fmt.Fprintln(x.out, "\noptions:")
			fs.PrintDefaults()
		}
	}
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				help()
				return nil, err
			}
			return nil, fmt.Errorf("%w. See `onceenv help %s`", err, strings.Fields(name)[0])
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		if n := len(args) - fs.NArg(); n > 0 && args[n-1] == "--" {
			return append(pos, fs.Args()...), nil
		}
		pos, args = append(pos, fs.Arg(0)), fs.Args()[1:]
	}
}

func isTTY(v any) bool {
	f, ok := v.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

func (x *ctx) reader() *bufio.Reader {
	if x.line == nil {
		x.line = bufio.NewReader(x.in)
	}
	return x.line
}

// hidden reads one line without showing it. It uses the terminal even when
// stdin is a pipe or a git hook.
func (x *ctx) hidden(prompt string) (string, error) {
	f, ok := x.in.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		t, err := openTTY()
		if err != nil {
			return "", vault.ErrLocked
		}
		defer t.Close()
		f = t
	}
	fmt.Fprint(x.err, prompt)
	b, err := term.ReadPassword(int(f.Fd()))
	fmt.Fprintln(x.err)
	return string(b), err
}

func (x *ctx) passphrase(prompt string) (string, error) {
	if p := os.Getenv("ONCEENV_PASSPHRASE_FILE"); p != "" {
		b, err := os.ReadFile(p)
		return strings.TrimRight(string(b), "\r\n"), err
	}
	if p, ok := os.LookupEnv("ONCEENV_PASSPHRASE"); ok {
		return p, nil
	}
	return x.hidden(prompt)
}

func (x *ctx) newPassphrase(what string) (string, error) {
	p, err := x.passphrase("New " + what + ": ")
	if err != nil {
		return "", err
	}
	if len(p) < 8 {
		return "", errors.New("use a passphrase of at least 8 characters")
	}
	if os.Getenv("ONCEENV_PASSPHRASE_FILE") != "" || os.Getenv("ONCEENV_PASSPHRASE") != "" {
		return p, nil
	}
	q, err := x.hidden("Repeat it: ")
	if err == nil && p != q {
		err = errors.New("the two passphrases differ")
	}
	return p, err
}

// ask reads a visible answer. Without a terminal it fails, so a script never
// agrees to something by accident.
func (x *ctx) ask(prompt string) (string, error) {
	if !isTTY(x.in) {
		return "", errors.New("this needs an answer, and there is no terminal to ask in")
	}
	fmt.Fprint(x.err, prompt)
	s, err := x.reader().ReadString('\n')
	return strings.TrimSpace(s), err
}

func (x *ctx) confirm(q string) (bool, error) {
	a, err := x.ask(q + " [y/N] ")
	return strings.EqualFold(a, "y") || strings.EqualFold(a, "yes"), err
}

// value reads a secret from a hidden prompt or from a pipe.
func (x *ctx) value(key string) (string, error) {
	if isTTY(x.in) {
		return x.hidden("Value of " + key + " (hidden): ")
	}
	b, err := io.ReadAll(io.LimitReader(x.in, 1<<20))
	s := string(b)
	if strings.Count(s, "\n") == 1 { // a single line from echo; keep a PEM file as it is
		s = strings.TrimRight(s, "\r\n")
	}
	return s, err
}

func (x *ctx) open() error {
	if x.app != nil {
		return nil
	}
	h, err := app.Home()
	if err != nil {
		return err
	}
	s, err := vault.Open(h, x.passphrase)
	if err != nil {
		return err
	}
	x.app = &app.App{Home: h, Store: s}
	return nil
}

func (x *ctx) config() (*project.Config, error) {
	d, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	c, err := project.Find(d)
	if err != nil {
		return nil, err
	}
	if x.env != "" && c.Environments[x.env].Team == "" && !x.newEnv {
		return nil, fmt.Errorf("onceenv.toml has no environment %q: create it with `onceenv env create %s`", x.env, x.env)
	}
	return c.For(x.env)
}

// both opens the vault and the project.
func (x *ctx) both() (*project.Config, error) {
	if err := x.open(); err != nil {
		return nil, err
	}
	return x.config()
}

func service(c *project.Config, flagged string) string {
	if flagged != "" {
		return flagged
	}
	d, _ := os.Getwd()
	return c.ServiceFor(d)
}

func (x *ctx) table(rows ...[]string) {
	tw := tabwriter.NewWriter(x.out, 0, 0, 2, ' ', 0)
	for _, r := range rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	tw.Flush()
}

func cmdVersion(x *ctx, args []string) error {
	if _, err := x.flags("version", args, nil); err != nil {
		return err
	}
	v := Version
	if bi, ok := debug.ReadBuildInfo(); ok && v == "dev" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		v = bi.Main.Version
	}
	fmt.Fprintln(x.out, "onceenv "+v)
	return nil
}

func cmdInit(x *ctx, args []string) error {
	var name string
	var pass, only bool
	pos, err := x.flags("init", args, func(f *flag.FlagSet) {
		f.StringVar(&name, "name", "", "project name (default: the directory name)")
		f.BoolVar(&pass, "passphrase", false, "protect the vault with a passphrase, not the OS keychain")
		f.BoolVar(&only, "vault-only", false, "do not create onceenv.toml")
	})
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return errUsage
	}
	h, err := app.Home()
	if err != nil {
		return err
	}
	if _, err := os.Stat(vault.Path(h)); err == nil {
		if err := x.open(); err != nil {
			return err
		}
	} else {
		mode, p := vault.ModeKeychain, ""
		if !pass {
			s, err := vault.Create(h, mode, "", nil)
			if err == nil {
				x.app = &app.App{Home: h, Store: s}
				fmt.Fprintf(x.out, "Created your vault in %s. Its key is in the OS keychain.\n", h)
			} else {
				fmt.Fprintf(x.err, "%v\nUsing a passphrase instead.\n", err)
				pass = true
			}
		}
		if pass {
			if p, err = x.newPassphrase("vault passphrase"); err != nil {
				return err
			}
			s, err := vault.Create(h, vault.ModePassphrase, p, nil)
			if err != nil {
				return err
			}
			x.app = &app.App{Home: h, Store: s}
			fmt.Fprintf(x.out, "Created your vault in %s. Nobody can recover it without the passphrase.\n", h)
		}
		fmt.Fprintln(x.out, "Make a backup soon: onceenv backup ~/onceenv-backup.age")
	}
	if only {
		return nil
	}
	d, err := os.Getwd()
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(d, project.ConfigName)); err == nil {
		fmt.Fprintln(x.out, "This project already has onceenv.toml. See `onceenv status`.")
		return nil
	}
	if name == "" {
		name = app.NameFor(d)
	}
	if !project.ValidName(name) {
		return errors.New("choose a project name with --name (letters, digits, dots, dashes, underscores)")
	}
	if p := x.app.Store.Data().Projects[name]; p != nil && len(p.Overrides) > 0 {
		fmt.Fprintf(x.out, "Your vault already has values for a project named %q. They will be used here.\n", name)
	}
	if err := project.NewConfig(d, name); err != nil {
		return err
	}
	c, err := project.Load(filepath.Join(d, project.ConfigName))
	if err != nil {
		return err
	}
	if c.Root, err = filepath.EvalSymlinks(d); err != nil { // as Find names it
		return err
	}
	if err := x.app.Register(c); err != nil { // so that the app lists it
		return err
	}
	fmt.Fprintf(x.out, "Created onceenv.toml for %q.\n", name)
	if _, err := os.Stat(filepath.Join(d, ".env")); err == nil {
		fmt.Fprintln(x.out, "Found a .env file. Next: onceenv import")
	} else {
		fmt.Fprintln(x.out, "Next: onceenv add stripe   (or any KEY), then: onceenv run -- <command>")
	}
	fmt.Fprintln(x.out, "Block leaks in this repo with: onceenv hook install")
	return nil
}

type where struct {
	project, team bool
	service       string
}

func (w *where) add(f *flag.FlagSet) {
	f.BoolVar(&w.project, "project", false, "only for the project in this directory")
	f.StringVar(&w.service, "service", "", "only for one service of this project")
	f.BoolVar(&w.team, "team", false, "the value shared with this project's team")
}

func cmdSet(x *ctx, args []string) error {
	var w where
	var public, rotated bool
	var note, first, gen, tpl string
	pos, err := x.flags("set", args, func(f *flag.FlagSet) {
		w.add(f)
		f.BoolVar(&public, "public", false, "not a secret: show it in lists and skip it in leak scans")
		f.BoolVar(&rotated, "rotated", false, "with --team: this is a new key from the provider, and the old one is revoked")
		f.StringVar(&note, "note", "", "a reminder for yourself")
		f.StringVar(&gen, "generate", "", "make a random value: password, hex or base64")
		f.StringVar(&tpl, "template", "", "build it from other values, and again when they change: 'postgres://${DB_USER}:${DB_PASSWORD|url}@db/shop'")
		f.StringVar(&first, "first", "", "with --env: only these clusters use the new value until `onceenv release KEY`")
		x.noWaitFlag(f)
	})
	if err != nil {
		return err
	}
	if err := w.inEnv(x); err != nil {
		return err
	}
	if len(pos) != 1 || strings.Contains(pos[0], "=") {
		if len(pos) > 0 {
			return errors.New("give only the name, for example: onceenv set STRIPE_SECRET_KEY\n" +
				"It then asks for the value. A value typed on the command line would stay in your shell history. " +
				"If you just typed a real one, delete that line from the history")
		}
		return errUsage
	}
	key := pos[0]
	if err := x.open(); err != nil {
		return err
	}
	var c *project.Config
	if w.project || w.team || w.service != "" {
		if c, err = x.config(); err != nil {
			return err
		}
		if w.service != "" {
			if _, err := c.Needs(w.service); err != nil {
				return err
			}
		}
	}
	var v string
	switch {
	case gen != "" && tpl != "":
		return errUsage
	case gen != "":
		if v, err = app.Generate(gen); err != nil {
			return err
		}
	case tpl != "":
		v = tpl
	default:
		if v, err = x.value(key); err != nil {
			return err
		}
	}
	switch {
	case w.team:
		if err := app.CleanValue(v); err != nil {
			return err
		}
		var version int
		_, err := x.edit(c, func(t *teamT, me *privT) error {
			ids, err := clusterIDs(t, csv(first))
			if err != nil {
				return err
			}
			if s := t.State.Secrets[key]; s != nil && x.env != "" {
				fmt.Fprintf(x.out, "Replaces version %d, set by %s on %s.\n", s.Version, t.State.Name(s.Author), s.Updated.Local().Format("2006-01-02 15:04"))
			}
			if tpl != "" {
				err = t.PutBuilt(me, key, v, ids)
			} else {
				err = t.PutFirst(me, key, v, rotated, ids)
			}
			if err == nil {
				version = t.State.Secrets[key].Version
			}
			return err
		}, func(t *teamT) {
			fmt.Fprintf(x.out, "Saved %s for the team%s, version %d.%s\n", key, inEnv(x.env), version, commitHint(c))
			if first != "" {
				fmt.Fprintf(x.out, "Only %s gets it now. For all clusters: onceenv release %s%s\n", first, key, envFlag(x.env))
			}
		})
		return err
	case tpl != "":
		where := "Every project that lists it gets it, with its own parts."
		proj := ""
		if c != nil {
			proj, where = c.Project, "Only for "+scopeName(c, w.service)+"."
		}
		if err := x.app.SetBuilt(proj, w.service, key, v); err != nil {
			return err
		}
		fmt.Fprintf(x.out, "Saved %s, built from %s. %s\n", key, strings.Join(project.Refs(v), ", "), where)
	case c != nil:
		if err := x.app.SetOverride(c.Project, w.service, key, v, public); err != nil {
			return err
		}
		fmt.Fprintf(x.out, "Saved %s for %s only.\n", key, scopeName(c, w.service))
	default:
		if err := x.app.SetGlobal(key, v, note, public); err != nil {
			return err
		}
		fmt.Fprintf(x.out, "Saved %s. Every project that lists it now gets it.\n", key)
	}
	return nil
}

func scopeName(c *project.Config, svc string) string {
	if svc == "" {
		return c.Project
	}
	return c.Project + "/" + svc
}

func cmdGet(x *ctx, args []string) error {
	var w where
	pos, err := x.flags("get", args, w.add)
	if err != nil {
		return err
	}
	if err := w.inEnv(x); err != nil {
		return err
	}
	if len(pos) != 1 {
		return errUsage
	}
	if err := x.open(); err != nil {
		return err
	}
	key := pos[0]
	d := x.app.Store.Data()
	var s *vault.Secret
	proj := ""
	if w.project || w.team || w.service != "" {
		c, err := x.config()
		if err != nil {
			return err
		}
		if w.team {
			t, err := x.app.Team(c)
			if err != nil {
				return err
			}
			if t == nil {
				return app.ErrNoTeam
			}
			v, err := t.Read(d.Identity, key)
			if err != nil {
				return err
			}
			fmt.Fprintln(x.out, v)
			return nil
		}
		proj = c.Project
		if p := d.Projects[proj]; p != nil {
			s = p.Overrides[w.service][key]
		}
	} else {
		s = d.Globals[key]
	}
	if s == nil {
		return fmt.Errorf("%s is not set there", key)
	}
	v, err := project.Build(d, proj, w.service, s)
	if err != nil {
		return fmt.Errorf("%s is built from others, and %w. Its template: %s", key, err, s.Value)
	}
	fmt.Fprintln(x.out, v)
	return nil
}

func cmdRm(x *ctx, args []string) error {
	var w where
	pos, err := x.flags("rm", args, func(f *flag.FlagSet) { w.add(f); x.noWaitFlag(f) })
	if err != nil {
		return err
	}
	if err := w.inEnv(x); err != nil {
		return err
	}
	if len(pos) != 1 {
		return errUsage
	}
	if err := x.open(); err != nil {
		return err
	}
	if w.project || w.team || w.service != "" {
		c, err := x.config()
		if err != nil {
			return err
		}
		if w.team {
			_, err := x.edit(c, func(t *teamT, me *privT) error { return t.Delete(me, pos[0]) }, nil)
			return err
		}
		return x.app.Remove(c.Project, w.service, pos[0])
	}
	return x.app.Remove("", "", pos[0])
}

func cmdList(x *ctx, args []string) error {
	if _, err := x.flags("list", args, nil); err != nil {
		return err
	}
	if err := x.open(); err != nil {
		return err
	}
	d := x.app.Store.Data()
	rows := [][]string{{"SCOPE", "KEY", "VALUE", "CHANGED", "NOTE"}}
	row := func(scope, k string, s *vault.Secret) {
		rows = append(rows, []string{scope, k, app.Mask(s), s.Updated.Local().Format("2006-01-02"), s.Note})
	}
	for _, k := range slices.Sorted(maps.Keys(d.Globals)) {
		row("global", k, d.Globals[k])
	}
	for _, p := range slices.Sorted(maps.Keys(d.Projects)) {
		o := d.Projects[p].Overrides
		for _, svc := range slices.Sorted(maps.Keys(o)) {
			n := p
			if svc != "" {
				n += "/" + svc
			}
			for _, k := range slices.Sorted(maps.Keys(o[svc])) {
				row(n, k, o[svc][k])
			}
		}
	}
	if len(rows) == 1 {
		fmt.Fprintln(x.out, "Your vault is empty. Add a value with: onceenv set KEY")
		return nil
	}
	x.table(rows...)
	return nil
}
