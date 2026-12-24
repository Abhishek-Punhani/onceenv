// Package ui serves the local web interface.
//
// Any website the user visits, and any other user of the machine, can reach a
// port on 127.0.0.1. So every API call needs a session token that is kept in the
// page's memory and sent in a header, never in a cookie (cookies are shared by
// all ports of a host). The Host header must be the exact address served, which
// stops DNS rebinding. The one-time login code travels in a URL fragment, which
// browsers do not send to servers, and through a private file, not a command line
// that other users could see in the process list.
package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/app"
	"github.com/Abhishek-Punhani/onceenv/internal/broker"
	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/project"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
	"github.com/Abhishek-Punhani/onceenv/internal/vault"
)

//go:embed static
var static embed.FS

const (
	codeLife = 2 * time.Minute
	idleLife = 30 * time.Minute
)

// Server is the UI's HTTP handler.
type Server struct {
	App  *app.App        // nil until the vault is open
	Here *project.Config // the project onceenv was started in, or nil
	Home string

	ctx      context.Context // ends with the server
	host     string
	mu       sync.Mutex
	code     string
	codeEnds time.Time
	session  string
	last     time.Time
	files    http.Handler
	again    string // lets a second start of the program ask this one for a window
	reopen   func() error

	seq     int           // counts what the page should hear about
	news    chan struct{} // closed at the next one
	waiting int           // pages that are open
	left    time.Time     // when the last one went away
	busy    map[string]bool
	jobs    sync.WaitGroup
	picked  map[string]bool // folders the person chose in the system's own dialog
	choose  func(context.Context) (string, error)
}

func token() string { b := make([]byte, 24); rand.Read(b); return hex.EncodeToString(b) }

// New makes a handler for the given address and returns the one-time login code.
func New(ctx context.Context, home string, a *app.App, here *project.Config, host string) (*Server, string) {
	sub, _ := fs.Sub(static, "static")
	now := time.Now()
	s := &Server{App: a, Here: here, Home: home, ctx: ctx, host: host, last: now, left: now, files: http.FileServerFS(sub),
		again: token(), news: make(chan struct{}), busy: map[string]bool{}, picked: map[string]bool{}, choose: chooseFolder}
	return s, s.newCode()
}

func (s *Server) newCode() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.code, s.codeEnds = token(), time.Now().Add(codeLife)
	return s.code
}

// changed tells the page that there is something new to ask for.
func (s *Server) changed() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	close(s.news)
	s.news = make(chan struct{})
}

// wait answers when something changed, or after a while. The page always has one
// such request open, so it notices when the program stops, and the program
// notices when the window is closed.
func (s *Server) wait(w http.ResponseWriter, r *http.Request, seq int, tok string) {
	s.mu.Lock()
	s.waiting++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.waiting--
		s.left = time.Now()
		s.mu.Unlock()
	}()
	t := time.NewTimer(25 * time.Second)
	defer t.Stop()
	for {
		s.mu.Lock()
		now, news, same := s.seq, s.news, s.session == tok
		s.mu.Unlock()
		if !same {
			http.Error(w, "opened again", http.StatusUnauthorized)
			return
		}
		if now != seq {
			reply(w, map[string]int{"seq": now})
			return
		}
		select {
		case <-news:
		case <-t.C:
			reply(w, map[string]int{"seq": now})
			return
		case <-r.Context().Done():
			return
		}
	}
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	if r.Host != s.host {
		http.Error(w, "wrong host", http.StatusMisdirectedRequest)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.files.ServeHTTP(w, r)
		return
	}
	// Every API call is a same-origin JSON POST. A cross-site page cannot send
	// this content type without a preflight, which is never answered.
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" ||
		r.Header.Get("Origin") != "http://"+s.host || !slices.Contains([]string{"", "same-origin"}, r.Header.Get("Sec-Fetch-Site")) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/api/")
	switch name {
	case "login":
		s.login(w, body)
		return
	case "again":
		s.openAgain(w, body)
		return
	}
	got, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.mu.Lock()
	ok := s.session != "" && subtle.ConstantTimeCompare([]byte(got), []byte(s.session)) == 1
	if ok && name != "wait" { // an open window alone does not keep the program running
		s.last = time.Now()
	}
	open := s.App != nil
	s.mu.Unlock()
	if !ok {
		http.Error(w, "not logged in", http.StatusUnauthorized)
		return
	}
	var q req
	if err := json.Unmarshal(body, &q); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if name == "wait" {
		s.wait(w, r, q.Seq, got)
		return
	}
	fn := api[name]
	if !open {
		fn = closed[name]
	}
	if fn == nil {
		http.NotFound(w, r)
		return
	}
	if open {
		if err := s.App.Store.Reload(); err != nil { // the CLI may have changed something
			fail(w, err)
			return
		}
	}
	out, err := fn(s, &q)
	if err != nil {
		fail(w, err)
		return
	}
	if out == nil {
		out = map[string]bool{"ok": true}
	}
	reply(w, out)
}

func fail(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnprocessableEntity)
	json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

// login exchanges the one-time code for a session token. A wrong guess does not
// use up the code; at 192 bits, guessing is not a concern.
func (s *Server) login(w http.ResponseWriter, body []byte) {
	var q struct{ Code string }
	json.Unmarshal(body, &q)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.code == "" || time.Now().After(s.codeEnds) || subtle.ConstantTimeCompare([]byte(q.Code), []byte(s.code)) != 1 {
		http.Error(w, "this link was already used or has expired", http.StatusUnauthorized)
		return
	}
	s.code, s.session = "", token()
	close(s.news) // an older window hears that it is not the one any more
	s.news = make(chan struct{})
	reply(w, map[string]string{"token": s.session})
}

type req struct {
	Dir         string // which checkout
	Open        bool   // the page shows Dir, and not the list of projects
	Path        string // of a folder inside Dir
	Scope       string // global, project, team
	Service     string
	Key         string
	Value       string
	Note        string
	Public      bool
	Rotated     bool
	Names       []string
	Name        string
	Text        string
	Fingerprint string
	To          string
	Role        string
	Keys        []string
	Methods     []string
	Paths       []string
	Hours       int
	Expires     *time.Time
	RPM         int
	Host        string
	Header      string
	Format      string
	Private     bool
	Kind        string
	Add         bool
	Env         string // of Dir
	Seq         int
	Template    bool // Value is a template
	Version     int
	ID          string // of a replacement
	Action      string
	New         string
	Steps       []vault.Step
	Files       []string
	Delete      bool
	Passphrase  string
}

// project returns the config for q.Dir. Only checkouts this vault already knows
// can be opened, so the page cannot be used to read other files.
func (s *Server) project(q *req) (*project.Config, error) {
	if q.Dir == "" {
		return nil, errors.New("no project selected")
	}
	if !slices.Contains(s.dirs(), q.Dir) {
		return nil, errors.New("unknown project directory")
	}
	c, err := project.Load(filepath.Join(q.Dir, project.ConfigName))
	if err != nil {
		return nil, err
	}
	if q.Env != "" && c.Environments[q.Env].Team == "" {
		return nil, fmt.Errorf("%s has no environment %q", c.Project, q.Env)
	}
	return c.For(q.Env)
}

func (s *Server) dirs() []string {
	out := s.App.Dirs()
	if s.Here != nil {
		out = append(out, s.Here.Root)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (s *Server) projectState(q *req, me *identity.Public) (any, error) {
	c, err := s.project(q)
	if err != nil {
		return nil, err
	}
	base, _, _ := strings.Cut(c.Project, "@")
	envs := slices.Sorted(maps.Keys(c.Environments))
	out := map[string]any{"name": c.Project, "title": base, "dir": c.Root, "env": c.Environment, "envs": append([]string{""}, envs...), "hasTeam": c.Team.ID != "",
		"file": c.TeamFile(), "commit": c.Server.URL == "" || c.Environment == ""}
	t, terr := s.App.Team(c)
	if terr != nil {
		out["teamError"] = terr.Error()
		if errors.Is(terr, project.ErrUntrusted) {
			if raw, err := app.ReadTeam(c); err == nil {
				out["untrustedOwner"] = raw.FounderName()
			}
		}
	}
	s.App.Touch(c.Root)
	scopes := []map[string]any{}
	for _, svc := range c.Scopes() {
		rs, err := project.Resolve(c, s.App.Store.Data(), t, svc)
		if err != nil {
			return nil, err
		}
		rows := []map[string]any{}
		for _, r := range rs {
			m := map[string]any{"name": r.Name, "key": r.VaultKey, "source": r.Source, "optional": r.Optional, "pending": r.Ask, "waits": r.NeedsApproval, "built": r.Built(), "template": r.Template(), "public": r.Public, "own": own(c, svc, &r)}
			if r.Err != nil {
				m["error"] = r.Err.Error()
			}
			rows = append(rows, m)
		}
		scopes = append(scopes, map[string]any{"service": svc, "path": filepath.ToSlash(c.Services[svc].Path), "rows": rows})
	}
	out["scopes"] = scopes
	if t == nil {
		return out, nil
	}
	members := []map[string]any{}
	for _, id := range slices.Sorted(maps.Keys(t.State.Members)) {
		m := t.State.Members[id]
		members = append(members, map[string]any{"name": m.Public.Name, "fingerprint": identity.Fingerprint(id), "grants": m.Grants,
			"me": id == me.ID(), "owner": t.State.IsOwner(id), "machine": m.Machine != nil})
	}
	keys := []map[string]any{}
	for _, k := range slices.Sorted(maps.Keys(t.State.Secrets)) {
		x := t.State.Secrets[k]
		keys = append(keys, map[string]any{"key": k, "version": x.Version, "by": t.State.Name(x.Author), "changed": x.Updated,
			"role": t.State.Role(me.ID(), k), "exposed": x.Exposed, "policy": t.State.Policies[k]})
	}
	tm := map[string]any{"members": members, "keys": keys, "canManage": t.State.CanManage(me.ID()), "owner": t.State.IsOwner(me.ID())}
	if b := t.State.Broker; b != nil {
		tm["broker"] = map[string]string{"addr": b.Addr, "by": t.State.Name(b.Member)}
	}
	out["team"] = tm
	return out, nil
}

// own reports whether a value or its name belongs to this service, and is not
// just inherited from the whole project.
func own(c *project.Config, svc string, r *project.Resolved) bool {
	_, ok := c.Services[svc].Env[r.Name]
	return svc == "" || ok || r.Source == project.SrcService
}

// value is what a program started in that folder would get for one name.
func (s *Server) value(q *req) (any, error) {
	c, err := s.project(q)
	if err != nil {
		return nil, err
	}
	t, err := s.App.Team(c)
	if err != nil {
		return nil, err
	}
	rs, err := project.Resolve(c, s.App.Store.Data(), t, q.Service)
	if err != nil {
		return nil, err
	}
	for _, r := range rs {
		switch {
		case r.Name != q.Key:
			continue
		case r.Err != nil:
			return nil, r.Err
		case r.NeedsApproval:
			return nil, errors.New("allow it first")
		case r.Source == project.SrcBroker:
			return nil, errors.New("you can use this one only through the broker")
		case r.Source == project.SrcMissing:
			return nil, errors.New("it has no value yet")
		}
		return map[string]string{"value": r.Value}, nil
	}
	return nil, errors.New("this project does not ask for it")
}

var api map[string]func(*Server, *req) (any, error)

func init() {
	api = map[string]func(*Server, *req) (any, error){
		"state": (*Server).state,
		"reveal": func(s *Server, q *req) (any, error) {
			v, err := s.read(q)
			return map[string]string{"value": v}, err
		},
		"value": (*Server).value,
		"set":   (*Server).set,
		"remove": func(s *Server, q *req) (any, error) {
			if q.Scope == "team" {
				return nil, s.edit(q, func(t *team.Team, me *identity.Private) error { return t.Delete(me, q.Key) })
			}
			n, err := s.local(q)
			if err != nil {
				return nil, err
			}
			return nil, s.App.Remove(n, q.Service, q.Key)
		},
		"declare": func(s *Server, q *req) (any, error) {
			c, err := s.project(q)
			if err != nil {
				return nil, err
			}
			needs := map[string]project.Need{}
			for _, n := range q.Names {
				if t, ok := project.Templates[n]; ok {
					maps.Copy(needs, t.Env)
				} else {
					needs[n] = project.Need{}
				}
			}
			if _, err := c.Add(q.Service, needs); err != nil {
				return nil, err
			}
			if err := s.App.Approve(c, slices.Sorted(maps.Keys(needs))); err != nil {
				return nil, err
			}
			_, _, err = c.WriteExamples(false)
			return nil, err
		},
		"allow": func(s *Server, q *req) (any, error) {
			c, err := s.project(q)
			if err != nil {
				return nil, err
			}
			return nil, s.App.Approve(c, q.Keys) // exactly the keys the page showed
		},
		"name": func(s *Server, q *req) (any, error) {
			return nil, s.App.Store.Update(func(d *vault.Data) error { d.Identity.Name = strings.TrimSpace(q.Name); return nil })
		},
		"contact-add": func(s *Server, q *req) (any, error) {
			_, err := s.App.AddContact(q.Name, q.Text, q.Fingerprint)
			return nil, err
		},
		"contact-remove": func(s *Server, q *req) (any, error) {
			return nil, s.App.Store.Update(func(d *vault.Data) error { delete(d.Contacts, q.Name); return nil })
		},
		"share": func(s *Server, q *req) (any, error) {
			p, err := s.App.Contact(q.To)
			if err != nil {
				return nil, err
			}
			vals := map[string]string{}
			for _, k := range q.Keys {
				v := s.App.Store.Data().Globals[k]
				if v == nil {
					return nil, fmt.Errorf("%s has no global value", k)
				}
				x, err := project.Build(s.App.Store.Data(), "", "", v)
				if err != nil {
					return nil, err
				}
				vals[k] = x
			}
			t, err := s.App.Share(p, vals)
			return map[string]string{"text": t}, err
		},
		"team-create": func(s *Server, q *req) (any, error) {
			c, err := s.project(q)
			if err == nil {
				_, err = s.App.CreateTeam(c)
			}
			return nil, err
		},
		"team-trust": func(s *Server, q *req) (any, error) {
			c, err := s.project(q)
			if err == nil {
				_, err = s.App.Trust(c, q.Fingerprint)
			}
			return nil, err
		},
		"member-set": func(s *Server, q *req) (any, error) {
			g := team.Grant{Role: q.Role, Keys: q.Keys, RPM: q.RPM, Methods: q.Methods, Paths: q.Paths, Expires: q.Expires}
			if q.Hours > 0 {
				e := time.Now().Add(time.Duration(q.Hours) * time.Hour).UTC().Truncate(time.Second)
				g.Expires = &e
			}
			var lost []string
			err := s.edit(q, func(t *team.Team, me *identity.Private) error {
				var pub *identity.Public
				grants := []team.Grant{g}
				if id, err := app.FindMember(t, q.Name); err == nil {
					pub = t.State.Members[id].Public
					if err := team.CheckReplace(t.State.Members[id].Grants, g); err != nil {
						return err
					}
					if q.Add {
						grants = append(slices.Clone(t.State.Members[id].Grants), g)
					}
				} else if pub, err = s.App.Contact(q.Name); err != nil {
					return err
				}
				var err error
				lost, err = t.SetMember(me, pub, grants)
				return err
			})
			return map[string]any{"exposed": lost}, err
		},
		"member-remove": func(s *Server, q *req) (any, error) {
			var lost []string
			err := s.edit(q, func(t *team.Team, me *identity.Private) error {
				id, err := app.FindMember(t, q.Name)
				if err == nil {
					lost, err = t.RemoveMember(me, id)
				}
				return err
			})
			return map[string]any{"exposed": lost}, err
		},
		"policy-suggest": func(_ *Server, q *req) (any, error) {
			return map[string]any{"policy": project.SuggestPolicy(q.Key)}, nil
		},
		"policy-set": func(s *Server, q *req) (any, error) {
			p := &team.Policy{Kind: q.Kind, Hosts: []string{strings.ToLower(strings.TrimSpace(q.Host))}, AllowPrivate: q.Private}
			if q.Kind == "http" {
				p.Header, p.Format, p.Methods, p.Paths = q.Header, q.Format, q.Methods, q.Paths
				if len(p.Paths) == 0 {
					return nil, errors.New("list the paths people need. To allow every path, enter /**")
				}
				if sg := project.SuggestPolicy(q.Key); sg != nil && slices.Equal(sg.Hosts, p.Hosts) {
					p.Placeholder, p.BaseURLEnv, p.BasePath = sg.Placeholder, sg.BaseURLEnv, sg.BasePath
				}
			}
			return nil, s.edit(q, func(t *team.Team, me *identity.Private) error { return t.SetPolicy(me, q.Key, p) })
		},
		"broker-set": func(s *Server, q *req) (any, error) {
			if err := broker.SplitAddr(q.Host); err != nil {
				return nil, err
			}
			me, err := s.App.Me()
			if err != nil {
				return nil, err
			}
			return nil, s.edit(q, func(t *team.Team, p *identity.Private) error { return t.SetBroker(p, q.Host, me.ID()) })
		},
		"activity": func(s *Server, _ *req) (any, error) {
			b, err := os.ReadFile(s.App.BrokerLog())
			if errors.Is(err, os.ErrNotExist) {
				return []broker.Event{}, nil
			}
			if err != nil {
				return nil, err
			}
			lines := strings.Split(strings.TrimSpace(string(b)), "\n")
			lines = lines[max(0, len(lines)-200):]
			slices.Reverse(lines)
			out := []broker.Event{}
			for _, l := range lines {
				var e broker.Event
				if json.Unmarshal([]byte(l), &e) == nil {
					out = append(out, e)
				}
			}
			return out, nil
		},
	}
	maps.Copy(api, more)
}

func (s *Server) edit(q *req, fn func(*team.Team, *identity.Private) error) error {
	c, err := s.project(q)
	if err != nil {
		return err
	}
	ctx, stop := context.WithTimeout(s.ctx, time.Minute)
	defer stop()
	_, _, err = s.App.Change(ctx, c, false, fn)
	return err
}
