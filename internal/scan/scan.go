// Package scan finds secrets in files that are about to be committed. It checks
// for the exact values in the user's vault and for well-known token formats. A
// finding names the place and the kind, and never quotes the match.
package scan

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Finding is one problem.
type Finding struct {
	File string
	Line int
	What string
}

func (f Finding) String() string {
	if f.Line == 0 {
		return fmt.Sprintf("%s: %s", f.File, f.What)
	}
	return fmt.Sprintf("%s:%d: %s", f.File, f.Line, f.What)
}

// Known is a value that must not appear, and what to call it.
type Known struct{ Name, Value string }

// MinKnown is the shortest value searched for. Shorter ones match by chance.
const MinKnown = 8

// AllowMark on a line silences the pattern rules for that line. It does not
// silence a match with a real vault value.
const AllowMark = "onceenv:allow"

type rule struct {
	name string
	re   *regexp.Regexp
}

func r(name, re string) rule { return rule{name, regexp.MustCompile(re)} }

var rules = []rule{
	r("private key", `-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----`),
	r("AWS access key ID", `\b(?:AKIA|ASIA)[A-Z2-7]{16}\b`),
	r("AWS secret access key", `(?i)aws_?secret_?access_?key["']?\s*[:=]\s*["']?[A-Za-z0-9/+]{40}\b`),
	r("onceenv machine token", `\bonceenv-machine1:[A-Za-z0-9_-]{100,}`),
	r("GitHub token", `\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b`),
	r("GitLab token", `\bglpat-[A-Za-z0-9_-]{20,}`),
	r("Stripe key", `\b[sr]k_(?:live|test)_[A-Za-z0-9]{20,}\b`),
	r("Stripe webhook secret", `\bwhsec_[A-Za-z0-9+/]{24,}`),
	r("Anthropic key", `\bsk-ant-[A-Za-z0-9_-]{24,}`),
	r("OpenAI key", `\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}`),
	r("Slack token", `\bxox[abeoprs]-[A-Za-z0-9-]{10,}`),
	r("Slack webhook", `https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]{16,}`),
	r("Google API key", `\bAIza[A-Za-z0-9_-]{35}`),
	r("Google OAuth secret", `\bGOCSPX-[A-Za-z0-9_-]{28}`),
	r("SendGrid key", `\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`),
	r("Twilio key", `\bSK[0-9a-f]{32}\b`),
	r("Resend key", `\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}`),
	r("npm token", `\bnpm_[A-Za-z0-9]{36}\b`),
	r("PyPI token", `\bpypi-AgE[A-Za-z0-9_-]{50,}`),
	r("Hugging Face token", `\bhf_[A-Za-z0-9]{30,}\b`),
	r("DigitalOcean token", `\bdo[opr]_v1_[a-f0-9]{64}\b`),
	r("Telegram bot token", `\b[0-9]{8,10}:AA[A-Za-z0-9_-]{33}\b`),
	r("age secret key", `\bAGE-SECRET-KEY-(?:PQ-)?1[A-Z0-9]{50,}`),
	r("signed JWT", `\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}`),
}

var (
	urlPass  = regexp.MustCompile(`\b[a-z][a-z0-9+.-]*://[^\s:/@"'<>]+:([^\s/@"'<>]{6,})@`)
	assigned = regexp.MustCompile(`(?i)(?:secret|token|passwd|password|api_?key|access_?key|private_?key|credential)[a-z0-9_-]*["']?\s*(?:[:=]|=>|:=)\s*["']([^"'\s]{16,})["']`)
	envFile  = regexp.MustCompile(`^\.env(?:\..+)?$`)
	envOK    = regexp.MustCompile(`(?i)\.(?:example|sample|template|schema|dist|defaults)$`)
	dummy    = regexp.MustCompile(`(?i)^(?:x+|\*+|\.+|<.*>|\$.*|%.*|\{\{?.*)$|example|placeholder|changeme|your[-_]|dummy|redacted|process\.env|os\.environ`)
)

func entropy(s string) float64 {
	n := map[rune]float64{}
	for _, c := range s {
		n[c]++
	}
	e := 0.0
	for _, c := range n {
		p := c / float64(len(s))
		e -= p * math.Log2(p)
	}
	return e
}

type needle struct {
	name string
	b    []byte
}

// Scanner holds the prepared search values.
type Scanner struct{ needles []needle }

// New prepares a scanner. Known values are also searched in base64 and URL-escaped form.
func New(known []Known) *Scanner {
	s := &Scanner{}
	for _, k := range known {
		if len(k.Value) < MinKnown {
			continue
		}
		seen := map[string]bool{}
		b := []byte(k.Value)
		forms := []string{k.Value, url.QueryEscape(k.Value), strings.ReplaceAll(k.Value, "\n", `\n`)}
		if len(b) >= 12 { // a shorter one gives base64 fragments that match by chance
			n := len(b) / 3 * 3
			forms = append(forms, base64.StdEncoding.EncodeToString(b[:n]), base64.URLEncoding.EncodeToString(b[:n]))
		}
		for _, f := range forms {
			if !seen[f] {
				seen[f] = true
				s.needles = append(s.needles, needle{k.Name, []byte(f)})
			}
		}
	}
	return s
}

// Name reports a problem with the file name alone.
func Name(path string) *Finding {
	b := filepath.Base(path)
	if envFile.MatchString(b) && !envOK.MatchString(b) {
		return &Finding{File: path, What: "a .env file should not be committed (add it to .gitignore, then run: git rm --cached " + b + ")"}
	}
	return nil
}

// Content scans one file.
func (s *Scanner) Content(path string, b []byte) []Finding {
	var out []Finding
	seen := map[string]bool{}
	add := func(line int, what string) {
		k := fmt.Sprint(line, what)
		if !seen[k] {
			seen[k] = true
			out = append(out, Finding{path, line, what})
		}
	}
	lineOf := func(off int) int { return bytes.Count(b[:off], []byte("\n")) + 1 }
	hit := map[int]bool{}
	for _, n := range s.needles {
		for off := 0; ; {
			i := bytes.Index(b[off:], n.b)
			if i < 0 {
				break
			}
			l := lineOf(off + i)
			hit[l] = true
			add(l, "contains the value of "+n.name+" from your vault")
			off += i + len(n.b)
		}
	}
	if bytes.IndexByte(b[:min(len(b), 8000)], 0) >= 0 {
		return out // binary: only the exact values make sense
	}
	for i, line := range bytes.Split(b, []byte("\n")) {
		if len(line) > 1<<20 || bytes.Contains(line, []byte(AllowMark)) || hit[i+1] {
			continue
		}
		found := false
		for _, r := range rules {
			if r.re.Match(line) {
				add(i+1, "looks like a "+r.name)
				found = true
				break
			}
		}
		if found {
			continue
		}
		if m := urlPass.FindSubmatch(line); m != nil && !dummy.Match(m[1]) && !weakPassword(string(m[1])) {
			add(i+1, "has a password inside a URL")
			continue
		}
		if m := assigned.FindSubmatch(line); m != nil && !dummy.Match(m[1]) && entropy(string(m[1])) >= 3.5 {
			add(i+1, "assigns something that looks random to a secret-like name")
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out
}

func weakPassword(s string) bool {
	switch strings.ToLower(s) {
	case "password", "postgres", "secret", "passwd", "123456", "mysecretpassword":
		return true
	}
	return false
}

func git(dir string, args ...string) ([]byte, error) {
	c := exec.Command("git", args...)
	c.Dir = dir
	var e bytes.Buffer
	c.Stderr = &e
	b, err := c.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %s", args[0], strings.TrimSpace(e.String()))
	}
	return b, nil
}

// Staged scans what `git commit` would record: the index, not the working tree.
func (s *Scanner) Staged(dir string) ([]Finding, error) {
	// ACMRT: everything but deletions. -z keeps odd file names intact.
	b, err := git(dir, "diff", "--cached", "--name-only", "--diff-filter=ACMRT", "--no-renames", "-z")
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, name := range strings.Split(strings.TrimRight(string(b), "\x00"), "\x00") {
		if name == "" {
			continue
		}
		if f := Name(name); f != nil {
			out = append(out, *f)
		}
		mode, err := git(dir, "ls-files", "--stage", "-z", "--", ":(top,literal)"+name)
		if err != nil {
			return nil, err
		}
		if bytes.HasPrefix(mode, []byte("160000")) {
			continue // a submodule has no content here
		}
		blob, err := git(dir, "cat-file", "blob", ":"+name)
		if err != nil {
			return nil, err
		}
		out = append(out, s.Content(name, blob)...)
	}
	return out, nil
}

// Tree scans files under the given paths. In a git repo it follows .gitignore.
func (s *Scanner) Tree(paths []string) ([]Finding, error) {
	var out []Finding
	for _, p := range paths {
		var files []string
		if fi, err := os.Stat(p); err != nil {
			return nil, err
		} else if !fi.IsDir() {
			files = []string{p}
		} else if b, err := git(p, "ls-files", "--cached", "--others", "--exclude-standard", "-z"); err == nil {
			for _, f := range strings.Split(strings.TrimRight(string(b), "\x00"), "\x00") {
				if f != "" {
					files = append(files, filepath.Join(p, f))
				}
			}
		} else {
			err := filepath.WalkDir(p, func(f string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules") {
					return filepath.SkipDir
				}
				if d.Type().IsRegular() {
					files = append(files, f)
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
		}
		for _, f := range files {
			fi, err := os.Lstat(f)
			if errors.Is(err, fs.ErrNotExist) || (err == nil && !fi.Mode().IsRegular()) {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			if x := Name(f); x != nil {
				out = append(out, *x)
			}
			out = append(out, s.Content(f, b)...)
		}
	}
	return out, nil
}

const (
	hookBegin = "# >>> onceenv >>>"
	hookEnd   = "# <<< onceenv <<<"
)

func hookPath(dir string) (string, error) {
	b, err := git(dir, "rev-parse", "--git-path", "hooks/pre-commit")
	if err != nil {
		return "", errors.New("this is not a git repository")
	}
	p := strings.TrimSpace(string(b))
	if !filepath.IsAbs(p) {
		p = filepath.Join(dir, p)
	}
	return p, nil
}

func hookBlock(exe string) string {
	q := "'" + strings.ReplaceAll(exe, "'", `'\''`) + "'"
	return hookBegin + `
# Stops a commit that contains a secret. Remove with: onceenv hook uninstall
if command -v onceenv >/dev/null 2>&1; then
  onceenv scan --staged || exit 1
elif [ -x ` + q + ` ]; then
  ` + q + ` scan --staged || exit 1
else
  echo "onceenv is not installed, so this commit was not checked for secrets." >&2
  echo "Install it, or skip this check once with: git commit --no-verify" >&2
  exit 1
fi
` + hookEnd + "\n"
}

func withoutBlock(s string) string {
	i, j := strings.Index(s, hookBegin), strings.Index(s, hookEnd)
	if i < 0 || j < i {
		return s
	}
	return s[:i] + strings.TrimPrefix(s[j+len(hookEnd):], "\n")
}

// InstallHook adds the check to the repo's pre-commit hook and keeps what is there.
func InstallHook(dir, exe string) (string, error) {
	p, err := hookPath(dir)
	if err != nil {
		return "", err
	}
	old := ""
	if b, err := os.ReadFile(p); err == nil {
		old = withoutBlock(string(b))
	}
	first, rest, _ := strings.Cut(old, "\n")
	if old == "" {
		first = "#!/bin/sh"
	} else if !strings.HasPrefix(first, "#!") {
		first, rest = "#!/bin/sh", old
	} else if !regexp.MustCompile(`\b(?:ba|z|da|k)?sh\b`).MatchString(first) {
		return "", fmt.Errorf("%s is not a shell script: add `onceenv scan --staged` to it yourself", p)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return "", err
	}
	// The check goes first: an existing hook may end with exit 0.
	if err := os.WriteFile(p, []byte(first+"\n"+hookBlock(exe)+rest), 0o755); err != nil {
		return "", err
	}
	return p, os.Chmod(p, 0o755)
}

// UninstallHook removes the check, and the file if nothing else is in it.
func UninstallHook(dir string) error {
	p, err := hookPath(dir)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	s := withoutBlock(string(b))
	if strings.TrimSpace(strings.TrimPrefix(s, "#!/bin/sh")) == "" {
		return os.Remove(p)
	}
	return os.WriteFile(p, []byte(s), 0o755)
}
