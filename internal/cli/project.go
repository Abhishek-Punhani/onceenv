package cli

import (
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Abhishek-Punhani/onceenv/internal/app"
	"github.com/Abhishek-Punhani/onceenv/internal/project"
	"github.com/Abhishek-Punhani/onceenv/internal/scan"
)

func cmdAdd(x *ctx, args []string) error {
	var svc string
	pos, err := x.flags("add", args, func(f *flag.FlagSet) { f.StringVar(&svc, "service", "", "declare them for one service only") })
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
	needs := map[string]project.Need{}
	for _, a := range pos {
		if t, ok := project.Templates[a]; ok {
			maps.Copy(needs, t.Env)
		} else if strings.Contains(a, "=") {
			return errors.New("give only names. Store the value with: onceenv set KEY")
		} else {
			needs[a] = project.Need{}
		}
	}
	added, err := c.Add(svc, needs)
	if err != nil {
		return err
	}
	if err := x.app.Approve(c, slices.Sorted(maps.Keys(needs))); err != nil { // the user just named them
		return err
	}
	if len(added) == 0 {
		fmt.Fprintln(x.out, "Already declared.")
	}
	if err := x.examples(c, false); err != nil {
		return err
	}
	return x.status(c, svc)
}

func (x *ctx) examples(c *project.Config, force bool) error {
	w, skipped, err := c.WriteExamples(force)
	for _, p := range w {
		fmt.Fprintln(x.out, "Updated "+rel(p))
	}
	for _, p := range skipped {
		fmt.Fprintf(x.err, "Left %s alone because onceenv did not write it. Replace it with: onceenv example --force\n", rel(p))
	}
	return err
}

func rel(p string) string {
	if d, err := os.Getwd(); err == nil {
		if r, err := filepath.EvalSymlinks(d); err == nil {
			d = r
		}
		if r, err := filepath.Rel(d, p); err == nil && len(r) < len(p) {
			return r
		}
	}
	return p
}

func cmdExample(x *ctx, args []string) error {
	var force bool
	if _, err := x.flags("example", args, func(f *flag.FlagSet) { f.BoolVar(&force, "force", false, "replace a file that onceenv did not write") }); err != nil {
		return err
	}
	c, err := x.config() // needs no vault: the file has names only
	if err != nil {
		return err
	}
	return x.examples(c, force)
}

func cmdTemplates(x *ctx, args []string) error {
	if _, err := x.flags("templates", args, nil); err != nil {
		return err
	}
	rows := [][]string{{"TEMPLATE", "KEYS", "BROKER POLICY"}}
	for _, n := range project.TemplateNames() {
		t := project.Templates[n]
		p := "-"
		for _, v := range t.Policy {
			p = v.Hosts[0]
		}
		rows = append(rows, []string{n, strings.Join(slices.Sorted(maps.Keys(t.Env)), ", "), p})
	}
	x.table(rows...)
	return nil
}

func cmdStatus(x *ctx, args []string) error {
	var svc string
	if _, err := x.flags("status", args, func(f *flag.FlagSet) { f.StringVar(&svc, "service", "", "show one service") }); err != nil {
		return err
	}
	c, err := x.both()
	if err != nil {
		return err
	}
	return x.status(c, service(c, svc))
}

func (x *ctx) status(c *project.Config, svc string) error {
	t, terr := x.app.Team(c)
	if terr != nil {
		fmt.Fprintf(x.err, "Team values are not available: %v\n", terr)
	}
	rs, err := project.Resolve(c, x.app.Store.Data(), t, svc)
	if err != nil {
		return err
	}
	fmt.Fprintf(x.out, "%s (%s)\n", scopeName(c, svc), c.Root)
	rows := [][]string{{"KEY", "FROM", ""}}
	for _, r := range rs {
		msg := ""
		switch {
		case r.Err != nil:
			msg = r.Err.Error()
		case r.NeedsApproval:
			msg = "waiting for: onceenv allow"
		case r.Source == project.SrcMissing && r.Optional:
			msg = "optional"
		case r.Source == project.SrcMissing:
			msg = "set it with: onceenv set " + r.VaultKey
		case r.Source == project.SrcBroker:
			msg = "requests go through the broker; the value never reaches this machine"
		}
		rows = append(rows, []string{r.Name, r.Source, msg})
	}
	x.table(rows...)
	if svc == "" && len(c.Services) > 0 {
		fmt.Fprintf(x.out, "Services: %s\n", strings.Join(c.Scopes()[1:], ", "))
	}
	return nil
}

func cmdAllow(x *ctx, args []string) error {
	var yes bool
	if _, err := x.flags("allow", args, func(f *flag.FlagSet) { f.BoolVar(&yes, "yes", false, "do not ask") }); err != nil {
		return err
	}
	c, err := x.both()
	if err != nil {
		return err
	}
	var pending []string
	for _, svc := range c.Scopes() {
		ks, err := app.VaultKeys(c, svc)
		if err != nil {
			return err
		}
		pending = append(pending, ks...)
	}
	ok := []string{}
	if p := x.app.Store.Data().Projects[c.Project]; p != nil {
		ok = p.Approved[c.Root]
	}
	more, err := x.app.Pending(c)
	if err != nil {
		return err
	}
	pending = append(pending, more...)
	slices.Sort(pending)
	pending = slices.DeleteFunc(slices.Compact(pending), func(k string) bool { return slices.Contains(ok, k) })
	if len(pending) == 0 {
		fmt.Fprintln(x.out, "Nothing new to allow.")
		return nil
	}
	fmt.Fprintf(x.out, "Code in %s will be able to read:\n  %s\n", c.Root, strings.Join(pending, "\n  "))
	if !yes {
		y, err := x.confirm("Allow?")
		if err != nil {
			return err
		}
		if !y {
			return errors.New("nothing changed")
		}
	}
	return x.app.Approve(c, pending)
}

func cmdImport(x *ctx, args []string) error {
	var to, svc string
	var del bool
	pos, err := x.flags("import", args, func(f *flag.FlagSet) {
		f.StringVar(&to, "to", "auto", "auto, project or global")
		f.StringVar(&svc, "service", "", "import for one service")
		f.BoolVar(&del, "delete", false, "delete the file afterwards")
	})
	if err != nil {
		return err
	}
	if len(pos) > 1 || !slices.Contains([]string{"auto", "project", "global"}, to) {
		return errUsage
	}
	file := ".env"
	if len(pos) == 1 {
		file = pos[0]
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	pairs, err := project.ParseDotenv(string(b))
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	c, err := x.both()
	if err != nil {
		return err
	}
	if svc == "" {
		svc = service(c, "")
	}
	done, err := x.app.ImportInto(c, svc, pairs, to)
	if err != nil {
		return err
	}
	rows := [][]string{{"KEY", "STORED AS"}}
	for _, d := range done {
		rows = append(rows, []string{d.Key, d.To})
	}
	x.table(rows...)
	if err := x.examples(c, false); err != nil {
		return err
	}
	if del {
		// Check that every value can be read back before removing the only other copy.
		if err := x.app.ReadsBack(c, svc, pairs); err != nil {
			return err
		}
		if err := os.Remove(file); err != nil {
			return err
		}
		fmt.Fprintf(x.out, "Deleted %s.\n", file)
	} else {
		fmt.Fprintf(x.out, "%s is still on disk in plain text. Once `onceenv run` works for you, delete it.\n", file)
	}
	return nil
}

func cmdDiscover(x *ctx, args []string) error {
	pos, err := x.flags("discover", args, nil)
	if err != nil {
		return err
	}
	dir := "."
	if len(pos) == 1 {
		dir = pos[0]
	}
	type use struct{ key, file string }
	seen := map[[32]byte][]use{}
	files := 0
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable directories are not an error here
		}
		if d.IsDir() {
			if n := d.Name(); p != dir && (n == "node_modules" || n == ".git" || n == "vendor" || n == ".venv" || n == "Library") {
				return filepath.SkipDir
			}
			return nil
		}
		if scan.Name(p) == nil || !d.Type().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		pairs, err := project.ParseDotenv(string(b))
		if err != nil {
			fmt.Fprintf(x.err, "%s: %v\n", p, err)
			return nil
		}
		files++
		for _, kv := range pairs {
			if len(kv.Value) >= scan.MinKnown {
				h := sha256.Sum256([]byte(kv.Value))
				seen[h] = append(seen[h], use{kv.Key, p})
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	rows := [][]string{}
	for _, us := range seen {
		fs := []string{}
		for _, u := range us {
			fs = append(fs, u.file)
		}
		slices.Sort(fs)
		if fs = slices.Compact(fs); len(fs) > 1 {
			rows = append(rows, []string{us[0].key, fmt.Sprintf("the same value in %d files", len(fs)), strings.Join(fs, ", ")})
		}
	}
	slices.SortFunc(rows, func(a, b []string) int { return strings.Compare(a[0], b[0]) })
	fmt.Fprintf(x.out, "Found %d .env files.\n", files)
	if len(rows) == 0 {
		fmt.Fprintln(x.out, "No value repeats between them.")
		return nil
	}
	x.table(rows...)
	fmt.Fprintln(x.out, "Store each of these once with: onceenv set KEY")
	return nil
}

func cmdScan(x *ctx, args []string) error {
	var staged, patterns bool
	pos, err := x.flags("scan", args, func(f *flag.FlagSet) {
		f.BoolVar(&staged, "staged", false, "scan what the next git commit would contain")
		f.BoolVar(&patterns, "patterns-only", false, "do not open the vault (for CI)")
	})
	if err != nil {
		return err
	}
	var known []scan.Known
	if os.Getenv("ONCEENV_SCAN_PATTERNS_ONLY") == "1" {
		patterns = true
	}
	if !patterns {
		h, err := app.Home()
		if err != nil {
			return err
		}
		if _, err := os.Stat(filepath.Join(h, "vault.onceenv")); err == nil {
			if err := x.open(); err != nil {
				// Failing open would hide that the main check did not happen.
				return fmt.Errorf("%w\nThe vault could not be opened, so your real values were not checked. "+
					"To check only token patterns, set ONCEENV_SCAN_PATTERNS_ONLY=1", err)
			}
			c, _ := x.config()
			known = x.app.Known(c)
		} else {
			fmt.Fprintln(x.err, "onceenv: no vault on this machine, so only token patterns are checked.")
		}
	}
	s := scan.New(known)
	var fs []scan.Finding
	if staged {
		fs, err = s.Staged(".")
	} else {
		if len(pos) == 0 {
			pos = []string{"."}
		}
		fs, err = s.Tree(pos)
	}
	if err != nil {
		return err
	}
	if len(fs) == 0 {
		return nil
	}
	fmt.Fprintf(x.err, "onceenv: found %d possible secret(s)\n", len(fs))
	for _, f := range fs {
		fmt.Fprintln(x.err, "  "+f.String())
	}
	if staged {
		fmt.Fprintf(x.err, "The commit was stopped. Take the value out and stage the file again.\n"+
			"If a pattern match is a false alarm, put %q in a comment on that line.\n"+
			"If the secret was ever pushed, replace it at the provider: removing it from git is not enough.\n", scan.AllowMark)
	}
	return exitError(1)
}

func cmdHook(x *ctx, args []string) error {
	pos, err := x.flags("hook", args, nil)
	if err != nil {
		return err
	}
	switch strings.Join(pos, " ") {
	case "install":
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		p, err := scan.InstallHook(".", exe)
		if err != nil {
			return err
		}
		fmt.Fprintf(x.out, "Installed the check in %s.\nIt protects this clone only. `git commit --no-verify` skips it, so also run "+
			"`onceenv scan --patterns-only` in CI.\n", rel(p))
		return nil
	case "uninstall":
		return scan.UninstallHook(".")
	}
	return errUsage
}
