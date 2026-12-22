// Package tmpl builds a value from others: postgres://${DB_USER}:${DB_PASSWORD|url}@host/db
package tmpl

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// most stops values that are built from values that are built from values, each
// twice as long as the one before. A program's whole environment is smaller.
const most = 4 << 20

var nameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

type part struct{ text, name, filter string }

func parse(s string) ([]part, error) {
	var out []part
	for {
		i := strings.Index(s, "${")
		if i < 0 {
			return append(out, part{text: s}), nil
		}
		j := strings.IndexByte(s[i:], '}')
		if j < 0 {
			return nil, errors.New("the template has ${ without }")
		}
		p := part{text: s[:i]}
		p.name, p.filter, _ = strings.Cut(s[i+2:i+j], "|")
		if !nameRE.MatchString(p.name) {
			return nil, fmt.Errorf("the template has ${%s}, which is not a name", p.name)
		}
		if p.filter != "" && p.filter != "url" {
			return nil, fmt.Errorf("unknown template filter %q: there is only url", p.filter)
		}
		out, s = append(out, p), s[i+j+1:]
	}
}

// Check reports whether s is a template that uses at least one other value.
func Check(s string) error {
	p, err := parse(s)
	if err == nil && len(p) < 2 {
		err = errors.New("this uses no other value: write ${NAME} where one belongs")
	}
	return err
}

// Refs lists the names that s uses. A broken template has none.
func Refs(s string) []string {
	ps, _ := parse(s)
	var out []string
	for _, p := range ps {
		if p.name != "" && !slices.Contains(out, p.name) {
			out = append(out, p.name)
		}
	}
	return out
}

// Build fills s in. ${NAME|url} escapes the value for use inside a URL.
func Build(s string, get func(name string) (string, error)) (string, error) {
	ps, err := parse(s)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	for _, p := range ps {
		sb.WriteString(p.text)
		if p.name == "" {
			continue
		}
		v, err := get(p.name)
		if err != nil {
			return "", err
		}
		if p.filter == "url" {
			v = Escape(v)
		}
		if sb.WriteString(v); sb.Len() > most {
			return "", errors.New("the value would be longer than 4 MB")
		}
	}
	return sb.String(), nil
}

// Escape writes a value so that it can stand in any part of a URL.
func Escape(v string) string { return strings.ReplaceAll(url.QueryEscape(v), "+", "%20") }
