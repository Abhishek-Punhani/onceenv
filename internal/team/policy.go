package team

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"
)

// Roles, from weakest to strongest.
const (
	RoleUse    = "use"    // may send requests through the broker; never receives the value
	RoleView   = "view"   // receives the value
	RoleEdit   = "edit"   // view, and may sign new values
	RoleManage = "manage" // edit, and may change members, policies and brokers
	RoleOwner  = "owner"  // manage, and may change managers and owners; at least one
)

var rank = map[string]int{RoleUse: 1, RoleView: 2, RoleEdit: 3, RoleManage: 4, RoleOwner: 5}

// Grant gives a role over some keys.
type Grant struct {
	Role string   `json:"role"`
	Keys []string `json:"keys,omitempty"` // names or globs such as STRIPE_*; empty means all

	// The rest applies to "use" only, because only the broker can enforce it.
	Expires *time.Time `json:"expires,omitempty"`
	RPM     int        `json:"rpm,omitempty"`
	Methods []string   `json:"methods,omitempty"`
	Paths   []string   `json:"paths,omitempty"`
}

func (g Grant) covers(key string) bool {
	if len(g.Keys) == 0 {
		return true
	}
	for _, k := range g.Keys {
		if ok, _ := path.Match(k, key); ok {
			return true
		}
	}
	return false
}

func (g Grant) check() error {
	r := rank[g.Role]
	if r == 0 {
		return fmt.Errorf("unknown role %q (use, view, edit, manage)", g.Role)
	}
	if r >= rank[RoleManage] && len(g.Keys) > 0 {
		return errors.New("manage covers the whole project and cannot be limited to some keys")
	}
	if g.Role != RoleUse && (g.Expires != nil || g.RPM != 0 || len(g.Methods) > 0 || len(g.Paths) > 0) {
		return errors.New("expiry, rate, method and path limits work only for the use role: " +
			"whoever received a value can keep using it")
	}
	if len(g.Keys) > maxPatterns {
		return fmt.Errorf("a grant can name at most %d keys", maxPatterns)
	}
	for _, k := range g.Keys {
		if len(k) > maxKey {
			return errors.New("a key pattern is too long")
		}
		if _, err := path.Match(k, "X"); err != nil {
			return fmt.Errorf("bad key pattern %q", k)
		}
	}
	return checkRules(g.Methods, g.Paths)
}

// The time to replay a log grows with the length of names and patterns, and with
// how many patterns there are. Without limits, a small file could keep everyone
// who checks it busy for hours.
const (
	maxKey      = 256
	maxPatterns = 500 // in one grant
	maxGrants   = 10  // of one member
)

// Policy says where the broker may send a key, and how.
type Policy struct {
	Kind         string   `json:"kind"`  // "http" or "postgres"
	Hosts        []string `json:"hosts"` // exact host or host:port
	Header       string   `json:"header,omitempty"`
	Format       string   `json:"format,omitempty"` // {} is the value; {basic:USER} is base64(USER:value)
	Methods      []string `json:"methods,omitempty"`
	Paths        []string `json:"paths,omitempty"`
	AllowPrivate bool     `json:"allow_private,omitempty"`
	AllowSuper   bool     `json:"allow_superuser,omitempty"` // postgres only
	Placeholder  string   `json:"placeholder,omitempty"`     // prefix that an SDK's format check wants
	BaseURLEnv   string   `json:"base_url_env,omitempty"`    // variable that points an SDK at the local gateway
	BasePath     string   `json:"base_path,omitempty"`
}

var (
	envName   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	hostName  = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
	tokenRE   = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
	basicForm = regexp.MustCompile(`\{basic:([^{}:]*)\}`)
)

// ValidKey reports whether s can be an environment variable name.
func ValidKey(s string) bool { return len(s) <= maxKey && envName.MatchString(s) }

// Forbidden headers would let a policy break the request framing or routing.
var badHeaders = map[string]bool{"host": true, "content-length": true, "transfer-encoding": true, "connection": true,
	"te": true, "trailer": true, "upgrade": true, "content-encoding": true, "accept-encoding": true, "range": true}

// Check validates a policy.
func (p *Policy) Check() error {
	if len(p.Hosts) == 0 {
		return errors.New("a policy needs at least one host")
	}
	for _, h := range p.Hosts {
		name := h
		if n, port, err := net.SplitHostPort(h); err == nil {
			name = n
			if port == "" || strings.Trim(port, "0123456789") != "" {
				return fmt.Errorf("bad port in host %q", h)
			}
		}
		if net.ParseIP(name) == nil && !hostName.MatchString(name) {
			return fmt.Errorf("bad host %q: use an exact lower-case name, with no wildcard, scheme or path", h)
		}
	}
	switch p.Kind {
	case "http":
		if !tokenRE.MatchString(p.Header) || badHeaders[strings.ToLower(p.Header)] {
			return fmt.Errorf("bad header name %q", p.Header)
		}
		if strings.Count(p.Format, "{}")+len(basicForm.FindAllString(p.Format, -1)) != 1 || strings.ContainsAny(p.Format, "\r\n") {
			return errors.New("format must contain {} or {basic:USER} exactly once")
		}
	case "postgres":
		if p.Header != "" || p.Format != "" || len(p.Methods)+len(p.Paths) > 0 {
			return errors.New("a postgres policy takes only hosts: limit what the database role can do instead")
		}
	default:
		return fmt.Errorf("unknown policy kind %q (http, postgres)", p.Kind)
	}
	if p.BaseURLEnv != "" && !ValidKey(p.BaseURLEnv) {
		return fmt.Errorf("bad variable name %q", p.BaseURLEnv)
	}
	if strings.Trim(p.Placeholder, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") != "" {
		return errors.New("a placeholder prefix may contain only letters, digits, dots, _ and -")
	}
	return checkRules(p.Methods, p.Paths)
}

func checkRules(methods, paths []string) error {
	for _, m := range methods {
		if m == "" || m != strings.ToUpper(m) || !tokenRE.MatchString(m) || m == "TRACE" || m == "CONNECT" {
			return fmt.Errorf("bad method %q", m)
		}
	}
	for _, p := range paths {
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("path rule %q must start with /", p)
		}
	}
	return nil
}

// AllowsHost compares host:port with the list. defaultPort fills in a missing port.
func (p *Policy) AllowsHost(hostport, defaultPort string) bool {
	norm := func(s string) string {
		if h, port, err := net.SplitHostPort(s); err == nil {
			return strings.ToLower(h) + ":" + port
		}
		return strings.ToLower(s) + ":" + defaultPort
	}
	for _, h := range p.Hosts {
		if norm(h) == norm(hostport) {
			return true
		}
	}
	return false
}

// SafePath rejects paths that a server might resolve to somewhere other than
// what the rules were matched against.
func SafePath(escaped string) error {
	if !strings.HasPrefix(escaped, "/") {
		return errors.New("path must start with /")
	}
	low := strings.ToLower(escaped)
	for _, bad := range []string{"%2e", "%2f", "%5c", "%25", "%00", "\\", "//", ";"} {
		if strings.Contains(low, bad) {
			return fmt.Errorf("path contains %q, which a server may rewrite", bad)
		}
	}
	for _, seg := range strings.Split(escaped, "/") {
		if seg == "." || seg == ".." {
			return errors.New("path contains a dot segment")
		}
	}
	return nil
}

// MatchPath matches a decoded path. * stands for one segment; a final ** for the rest.
func MatchPath(rule, escaped string) bool {
	p, err := url.PathUnescape(escaped)
	if err != nil {
		return false
	}
	rs, ps := strings.Split(rule, "/"), strings.Split(p, "/")
	for i, r := range rs {
		if r == "**" && i == len(rs)-1 {
			return len(ps) > i && ps[i] != ""
		}
		if i >= len(ps) {
			return false
		}
		if r == "*" {
			if ps[i] == "" {
				return false
			}
		} else if r != ps[i] {
			return false
		}
	}
	return len(rs) == len(ps)
}

// AllowRequest applies method and path rules. An empty list allows everything.
func AllowRequest(methods, paths []string, method, escaped string) bool {
	ok := len(methods) == 0
	for _, m := range methods {
		ok = ok || m == method
	}
	if !ok {
		return false
	}
	if len(paths) == 0 {
		return true
	}
	for _, r := range paths {
		if MatchPath(r, escaped) {
			return true
		}
	}
	return false
}

// CheckReplace refuses to turn access limited to some keys into access to all of
// them just because the new grant does not mention keys. "*" says it on purpose.
func CheckReplace(old []Grant, next Grant) error {
	if len(next.Keys) > 0 || next.Role == RoleManage {
		return nil
	}
	for _, g := range old {
		if len(g.Keys) > 0 {
			return fmt.Errorf("their access is limited to %s now. Name the keys, or use * to give them all", strings.Join(g.Keys, ", "))
		}
	}
	return nil
}
