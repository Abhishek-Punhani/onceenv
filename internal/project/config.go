// Package project reads onceenv.toml, parses .env files and resolves values.
package project

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Abhishek-Punhani/onceenv/internal/fsx"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
	"github.com/Abhishek-Punhani/onceenv/internal/tmpl"
	"github.com/BurntSushi/toml"
)

// File names in a project.
const (
	ConfigName  = "onceenv.toml"
	TeamName    = "onceenv.team.json"
	ExampleName = ".env.example"
)

// Need is one variable a project asks for.
type Need struct {
	From        string  `toml:"from"`     // vault name, if it differs from the variable name
	Default     *string `toml:"default"`  // non-secret fallback, committed in plain text
	Template    string  `toml:"template"` // built from other declared variables: ${NAME}
	Description string  `toml:"description"`
	Optional    bool    `toml:"optional"`
	Inject      *bool   `toml:"inject"` // false: usable in templates, not passed to the process
}

// Service is one part of a monorepo.
type Service struct {
	Path string          `toml:"path"`
	Env  map[string]Need `toml:"env"`
}

// Config is onceenv.toml.
type Config struct {
	Project string `toml:"project"`
	Team    struct {
		ID string `toml:"id"`
	} `toml:"team"`
	Server struct {
		URL string `toml:"url"` // where `onceenv server` pushes and pulls
	} `toml:"server"`
	Env          map[string]Need        `toml:"env"`
	Services     map[string]Service     `toml:"services"`
	Environments map[string]Environment `toml:"environments"`

	Root        string `toml:"-"` // absolute directory of the file
	Environment string `toml:"-"` // which one this is about, or "" for the usual one
}

// Environment is a separate team with its own history, people and values.
type Environment struct {
	Team string `toml:"team"`
}

// For returns the config as seen from one environment. Its project name differs,
// so nothing that is stored under the usual name is mixed up with it.
func (c *Config) For(env string) (*Config, error) {
	if env == "" {
		return c, nil
	}
	if !ValidName(env) {
		return nil, errors.New("an environment's name may have letters, digits, dots, dashes and underscores")
	}
	n := *c
	n.Project, n.Environment, n.Team.ID = c.Project+"@"+env, env, c.Environments[env].Team
	return &n, nil
}

// TeamFile is the name of the file with this environment's shared values.
func (c *Config) TeamFile() string {
	if c.Environment == "" {
		return TeamName
	}
	return strings.TrimSuffix(TeamName, ".json") + "." + c.Environment + ".json"
}

var (
	projectName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// ErrNoConfig means there is no onceenv.toml here or above.
var ErrNoConfig = errors.New("no onceenv.toml here or in a parent directory: run `onceenv init`")

// ValidName reports whether s can name a project or service.
func ValidName(s string) bool { return projectName.MatchString(s) }

// Find loads the nearest onceenv.toml at or above dir.
func Find(dir string) (*Config, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if r, err := filepath.EvalSymlinks(dir); err == nil {
		dir = r
	}
	for {
		p := filepath.Join(dir, ConfigName)
		if _, err := os.Stat(p); err == nil {
			return Load(p)
		}
		up := filepath.Dir(dir)
		if up == dir {
			return nil, ErrNoConfig
		}
		dir = up
	}
}

// Load reads one config file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := parse(string(b))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.Root = filepath.Dir(path)
	// No service may leave the project through a link either: a cloned repository
	// could bring one that points at another project of yours.
	root, err := filepath.EvalSymlinks(c.Root)
	if err != nil {
		return nil, err
	}
	for name, s := range c.Services {
		dir, err := filepath.EvalSymlinks(filepath.Join(root, s.Path))
		if err != nil { // not there yet
			continue
		}
		if rel, err := filepath.Rel(root, dir); err != nil || !filepath.IsLocal(rel) {
			return nil, fmt.Errorf("%s: service %s: path is a link that leaves the project", path, name)
		}
	}
	return c, nil
}

func parse(s string) (*Config, error) {
	c := &Config{}
	md, err := toml.Decode(s, c)
	if err != nil {
		return nil, err
	}
	if u := md.Undecoded(); len(u) > 0 {
		return nil, fmt.Errorf("unknown setting %q", u[0].String())
	}
	if !ValidName(c.Project) {
		return nil, errors.New("project must be a name of letters, digits, dots, dashes and underscores")
	}
	check := func(env map[string]Need) error {
		for k, n := range env {
			if !team.ValidKey(k) || (n.From != "" && !team.ValidKey(n.From)) {
				return fmt.Errorf("%q is not a valid variable name", k)
			}
			if n.Template != "" && (n.From != "" || n.Default != nil) {
				return fmt.Errorf("%s: template cannot be combined with from or default", k)
			}
		}
		return nil
	}
	if err := check(c.Env); err != nil {
		return nil, err
	}
	for name := range c.Environments {
		if !ValidName(name) {
			return nil, fmt.Errorf("bad environment name %q", name)
		}
	}
	for name, s := range c.Services {
		if !ValidName(name) {
			return nil, fmt.Errorf("bad service name %q", name)
		}
		if s.Path != "" && !filepath.IsLocal(s.Path) {
			return nil, fmt.Errorf("service %s: path must stay inside the project", name)
		}
		if err := check(s.Env); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// ServiceFor returns the service whose path contains dir, or "".
func (c *Config) ServiceFor(dir string) string {
	dir, _ = filepath.Abs(dir)
	if r, err := filepath.EvalSymlinks(dir); err == nil {
		dir = r
	}
	best, bestLen := "", -1
	for name, s := range c.Services {
		if s.Path == "" {
			continue
		}
		rel, err := filepath.Rel(filepath.Join(c.Root, s.Path), dir)
		if err == nil && filepath.IsLocal(rel) && len(s.Path) > bestLen {
			best, bestLen = name, len(s.Path)
		}
	}
	return best
}

// Needs returns the variables for a service: the shared [env] table plus the
// service's own, which wins on a clash. "" returns only the shared table.
func (c *Config) Needs(service string) (map[string]Need, error) {
	out := maps.Clone(c.Env)
	if out == nil {
		out = map[string]Need{}
	}
	if service == "" {
		return out, nil
	}
	s, ok := c.Services[service]
	if !ok {
		return nil, fmt.Errorf("no service %q in onceenv.toml (have: %s)", service,
			strings.Join(slices.Sorted(maps.Keys(c.Services)), ", "))
	}
	maps.Copy(out, s.Env)
	return out, nil
}

// Scopes lists "" and every service name.
func (c *Config) Scopes() []string {
	return append([]string{""}, slices.Sorted(maps.Keys(c.Services))...)
}

// NewConfig writes a starter file.
func NewConfig(dir, name string) error {
	return fsx.WriteAtomic(filepath.Join(dir, ConfigName), []byte(`# Which secrets this project needs. Commit this file: it holds names, never values.
# Docs: onceenv help config
project = "`+name+`"

[env]
`), 0o644)
}

// edit rewrites the file through fn and keeps comments and layout. The result
// must parse, or nothing is written.
func (c *Config) edit(fn func(lines []string) []string) error {
	p := filepath.Join(c.Root, ConfigName)
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	out := strings.Join(fn(strings.Split(strings.TrimRight(string(b), "\n"), "\n")), "\n") + "\n"
	n, err := parse(out)
	if err != nil {
		return fmt.Errorf("could not edit %s automatically (%w): please add the entry by hand", ConfigName, err)
	}
	if err := fsx.WriteAtomic(p, []byte(out), 0o644); err != nil {
		return err
	}
	n.Root = c.Root
	if n, err = n.For(c.Environment); err != nil {
		return err
	}
	*c = *n
	return nil
}

func insertInTable(lines []string, table string, add []string) []string {
	at := -1
	for i, l := range lines {
		if strings.TrimSpace(strings.SplitN(l, "#", 2)[0]) == "["+table+"]" {
			at = i
			break
		}
	}
	if at < 0 {
		return append(append(lines, "", "["+table+"]"), add...)
	}
	end := at + 1
	for i := at + 1; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		if strings.HasPrefix(t, "[") {
			break
		}
		if t != "" {
			end = i + 1
		}
	}
	return slices.Insert(slices.Clone(lines), end, add...)
}

// AddService declares a part of a monorepo. path is relative to the project.
func (c *Config) AddService(name, path string) error {
	if !ValidName(name) || strings.Contains(name, ".") { // a dot would start another table
		return errors.New("a folder's name may have letters, digits, dashes and underscores")
	}
	if _, ok := c.Services[name]; ok {
		return fmt.Errorf("%s already has a part called %q", c.Project, name)
	}
	path = filepath.ToSlash(filepath.Clean(path))
	if path == "." || !filepath.IsLocal(path) {
		return errors.New("choose a folder inside the project")
	}
	for n, s := range c.Services {
		if s.Path != "" && filepath.ToSlash(filepath.Clean(s.Path)) == path {
			return fmt.Errorf("%s is already there, as %q", path, n)
		}
	}
	root, err := filepath.EvalSymlinks(c.Root)
	if err != nil {
		return err
	}
	dir, err := filepath.EvalSymlinks(filepath.Join(root, path))
	if err != nil {
		return fmt.Errorf("there is no folder %s in this project", path)
	}
	if rel, err := filepath.Rel(root, dir); err != nil || !filepath.IsLocal(rel) {
		return fmt.Errorf("%s is a link that leaves the project", path)
	}
	if i, err := os.Stat(dir); err != nil || !i.IsDir() {
		return fmt.Errorf("%s is not a folder", path)
	}
	return c.edit(func(l []string) []string {
		return append(l, "", "[services."+name+"]", "path = "+quote(path), "", "[services."+name+".env]")
	})
}

// Add declares variables in a scope. Names already declared there are skipped.
func (c *Config) Add(service string, needs map[string]Need) ([]string, error) {
	have, table := c.Env, "env"
	if service != "" {
		s, ok := c.Services[service]
		if !ok {
			return nil, fmt.Errorf("no service %q in onceenv.toml", service)
		}
		have, table = s.Env, "services."+service+".env"
	}
	var added, lines []string
	for _, k := range slices.Sorted(maps.Keys(needs)) {
		if _, ok := have[k]; ok {
			continue
		}
		if !team.ValidKey(k) {
			return nil, fmt.Errorf("%q is not a valid variable name", k)
		}
		n := needs[k]
		var f []string
		if n.From != "" {
			f = append(f, "from = "+quote(n.From))
		}
		if n.Default != nil {
			f = append(f, "default = "+quote(*n.Default))
		}
		if n.Template != "" {
			f = append(f, "template = "+quote(n.Template))
		}
		if n.Description != "" {
			f = append(f, "description = "+quote(n.Description))
		}
		if n.Optional {
			f = append(f, "optional = true")
		}
		body := "{}"
		if len(f) > 0 {
			body = "{ " + strings.Join(f, ", ") + " }"
		}
		added, lines = append(added, k), append(lines, k+" = "+body)
	}
	if len(added) == 0 {
		return nil, nil
	}
	return added, c.edit(func(l []string) []string { return insertInTable(l, table, lines) })
}

// quoteName writes a name as a part of a table header: a dot would split it.
func quoteName(s string) string {
	if strings.Contains(s, ".") {
		return quote(s)
	}
	return s
}

func quote(s string) string {
	var sb strings.Builder
	sb.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			sb.WriteByte('\\')
			sb.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&sb, `\u%04X`, r)
		default:
			sb.WriteRune(r)
		}
	}
	sb.WriteByte('"')
	return sb.String()
}

// SetServer records the address of the server that holds the team file.
func (c *Config) SetServer(url string) error {
	return c.edit(func(l []string) []string {
		line := "url = " + quote(url)
		if c.Server.URL == "" {
			return insertInTable(l, "server", []string{line})
		}
		in := false
		for i, s := range l {
			t := strings.TrimSpace(s)
			if strings.HasPrefix(t, "[") {
				in = strings.HasPrefix(t, "[server]")
			} else if in && strings.HasPrefix(t, "url") {
				l[i] = line
			}
		}
		return l
	})
}

// SetTeam records the team ID.
func (c *Config) SetTeam(id string) error {
	if c.Team.ID != "" {
		return errors.New("onceenv.toml already names a team")
	}
	if c.Environment != "" {
		return c.edit(func(l []string) []string {
			return insertInTable(l, "environments."+quoteName(c.Environment), []string{`team = "` + id + `"`})
		})
	}
	return c.edit(func(l []string) []string { return insertInTable(l, "team", []string{`id = "` + id + `"`}) })
}

const exampleMark = "# Generated by onceenv from onceenv.toml. Names only: real values never go in this file."

// Example renders .env.example for one scope.
func (c *Config) Example(service string) (string, error) {
	needs, err := c.Needs(service)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	sb.WriteString(exampleMark + "\n# With onceenv installed you do not need a .env file: onceenv run -- <command>\n")
	for _, k := range slices.Sorted(maps.Keys(needs)) {
		n := needs[k]
		if n.Inject != nil && !*n.Inject {
			continue
		}
		sb.WriteByte('\n')
		if n.Description != "" {
			sb.WriteString("# " + strings.Join(strings.Fields(n.Description), " ") + "\n")
		}
		if n.Optional {
			sb.WriteString("# optional\n")
		}
		if n.Template != "" {
			sb.WriteString("# built from: " + strings.Join(Refs(n.Template), ", ") + "\n")
		}
		sb.WriteString(k + "=\n")
	}
	return sb.String(), nil
}

// WriteExamples updates .env.example in the root and in each service directory.
// A file that a person wrote is left alone unless force is set.
func (c *Config) WriteExamples(force bool) (written, skipped []string, err error) {
	for _, svc := range c.Scopes() {
		dir := c.Root
		if svc != "" {
			if c.Services[svc].Path == "" {
				continue
			}
			dir = filepath.Join(c.Root, c.Services[svc].Path)
			if fi, e := os.Stat(dir); e != nil || !fi.IsDir() {
				continue
			}
		}
		p := filepath.Join(dir, ExampleName)
		text, err := c.Example(svc)
		if err != nil {
			return written, skipped, err
		}
		if old, e := os.ReadFile(p); e == nil {
			if string(old) == text {
				continue
			}
			if !strings.HasPrefix(string(old), exampleMark) && !force {
				skipped = append(skipped, p)
				continue
			}
		}
		if err := fsx.WriteAtomic(p, []byte(text), 0o644); err != nil {
			return written, skipped, err
		}
		written = append(written, p)
	}
	return
}

// Refs lists the names used in a template.
func Refs(tpl string) []string { return tmpl.Refs(tpl) }
