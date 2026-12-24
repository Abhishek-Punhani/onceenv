package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/oidc"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
)

// Server answers requests for the projects in one data directory.
type Server struct {
	cfg    *Config
	store  *store
	nonces *nonces
	oidc   *oidc.Verifier
	log    *accessLog       // what members did, kept
	noise  *accessLog       // what was refused, limited in size
	nobody *identity.Public // checked against when there is no real key to check

	ips, members limiter
	open         gate          // requests and uploads that have not ended, by who causes them
	out          gate          // bytes of large answers that are being sent
	busy         chan struct{} // requests that are being worked on
	uploads      chan struct{} // bodies that are being received
	checks       chan struct{} // pushed files that are being verified

	bell    bell
	ending  chan struct{} // closed at shutdown, for requests that wait
	end     func()
	reports reports
}

type publicKey = identity.Public

// How much of the server one party may hold at the same time. Rates do not limit
// this: a request that never ends counts only once.
const (
	openPerMember  = 16
	openPerProject = 64
	openPerIP      = 64

	uploadsPerMember  = 2
	uploadsPerProject = 4
	uploadsPerIP      = 8

	checksPerProject = 2
)

// New opens the data directory.
func New(c *Config) (*Server, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	st, err := openStore(c.DataDir)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: c, store: st, ips: limiter{m: map[string]*bucket{}}, members: limiter{m: map[string]*bucket{}},
		open: gate{n: map[string]int{}}, out: gate{n: map[string]int{}}, busy: make(chan struct{}, 128), uploads: make(chan struct{}, 32), checks: make(chan struct{}, 4),
		bell: bell{m: map[string]chan struct{}{}}, reports: reports{dir: filepath.Join(c.DataDir, "reports"), m: map[string]map[string]kept{}}}
	s.ending = make(chan struct{})
	s.end = sync.OnceFunc(func() { close(s.ending) })
	if s.nonces, err = openNonces(filepath.Join(c.DataDir, "nonces")); err != nil {
		return nil, err
	}
	if s.oidc, err = oidc.New(c.OIDC); err != nil {
		return nil, err
	}
	if s.log, err = openLog(filepath.Join(c.DataDir, "access.jsonl"), 0); err != nil {
		return nil, err
	}
	if s.noise, err = openLog(filepath.Join(c.DataDir, "refused.jsonl"), maxNoise); err != nil {
		return nil, err
	}
	p, err := identity.Generate("nobody")
	if err != nil {
		return nil, err
	}
	s.nobody, err = p.Public()
	return s, err
}

// Close releases the data directory.
func (s *Server) Close() error {
	return errors.Join(s.log.f.Close(), s.noise.f.Close(), s.nonces.f.Close(), s.store.lock.Unlock())
}

// Event is one line of the access log. It has names and never values.
type Event struct {
	Time    time.Time `json:"time"`
	IP      string    `json:"ip"`
	Op      string    `json:"op"`
	Project string    `json:"project,omitempty"`
	Member  string    `json:"member,omitempty"` // for a refused request: only what the caller claimed
	Name    string    `json:"name,omitempty"`
	Status  int       `json:"status"`
	Reason  string    `json:"reason,omitempty"` // why it was refused; the caller is not told
	Seq     *int      `json:"seq,omitempty"`    // last change in the file that was sent or stored
	Keys    []string  `json:"keys,omitempty"`   // whose ciphertexts a machine received
	Skipped int       `json:"skipped,omitempty"`

	known bool     // Member is proven and not only claimed
	held  []string // places in the gate that this request takes until it ends
}

// hold takes places in the gate until the request, with its answer, has ended.
func (s *Server) hold(e *Event, who string, limit int) error {
	if !s.open.enter(who, limit) {
		return &refusal{429, "too many unfinished requests"}
	}
	e.held = append(e.held, who)
	return nil
}

// maxNoise is the size at which the log of refused requests starts again. One
// older file is kept.
const maxNoise = 8 << 20

// accessLog writes one line for each event. The two logs are separate files, so
// that strangers cannot push out or fill up the record of what members did.
type accessLog struct {
	mu      sync.Mutex
	f       *os.File
	path    string
	max     int64 // 0 means that the operator looks after the size
	size    int64
	second  int64
	lines   int
	skipped int
}

func openLog(path string, limit int64) (*accessLog, error) {
	l := &accessLog{path: path, max: limit}
	return l, l.reopen()
}

func (l *accessLog) reopen() (err error) {
	if l.f, err = os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err != nil {
		return err
	}
	fi, err := l.f.Stat()
	if err == nil {
		l.size = fi.Size()
	}
	return err
}

func (l *accessLog) write(e *Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.max > 0 {
		if now := e.Time.Unix(); now != l.second {
			l.second, l.lines = now, 0
		}
		if l.lines++; l.lines > 20 {
			l.skipped++
			return nil
		}
		if l.size > l.max {
			l.f.Close()
			if err := errors.Join(os.Rename(l.path, l.path+".1"), l.reopen()); err != nil {
				return err
			}
		}
	}
	e.Skipped, l.skipped = l.skipped, 0
	// Part of these comes from the caller, who must not choose how much is written.
	e.Name, e.Reason = clip(e.Name, 100), clip(e.Reason, 200)
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	n, err := l.f.Write(append(b, '\n'))
	l.size += int64(n)
	return err
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "..."
}

// refusal is an answer other than 200. The reason goes only into the log.
type refusal struct {
	status int
	reason string
}

func (r *refusal) Error() string { return r.reason }

func deny(reason string) error { return &refusal{403, reason} }

// Handler returns the HTTP interface.
func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })
	m.HandleFunc("GET /v1/projects/{id}/file", s.handle("get", s.get))
	m.HandleFunc("PUT /v1/projects/{id}/file", s.handle("push", s.push))
	m.HandleFunc("POST /v1/projects", s.handle("create", s.createProject))
	m.HandleFunc("POST /v2/sync", s.poll)
	m.HandleFunc("/", s.handle("unknown", func(http.ResponseWriter, *http.Request, *Event) ([]byte, error) { return nil, deny("no such address") }))
	return m
}

type handler func(http.ResponseWriter, *http.Request, *Event) ([]byte, error)

func (s *Server) handle(op string, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := s.cfg.clientIP(r)
		e := &Event{Time: time.Now().UTC(), IP: ip.String(), Op: op}
		if id := r.PathValue("id"); remote.IsHash(id) {
			e.Project = id
		}
		// This runs after the answer is sent, so an answer that nobody reads counts too.
		defer func() { s.open.leave(e.held) }()
		body, err := s.work(w, r, e, ip, h)
		e.Status = 200
		if err != nil {
			var no *refusal
			if !errors.As(err, &no) {
				no = &refusal{500, err.Error()}
				log.Printf("%s: %v", op, err)
			}
			e.Status, e.Reason = no.status, no.reason
		}
		l := s.noise
		if e.known {
			l = s.log
		}
		if err := l.write(e); err != nil {
			log.Printf("cannot write the access log: %v", err)
			if e.known {
				e.Status = 500 // nobody receives a file without a record of it
			}
		}
		hd := w.Header()
		hd.Set("Cache-Control", "no-store")
		hd.Set("X-Content-Type-Options", "nosniff")
		if e.Status != 200 {
			// The same words for every refusal: a caller cannot find out whether a
			// project or a member is there.
			hd.Set("Content-Type", "text/plain; charset=utf-8")
			hd.Set("Connection", "close")
			if e.Status == 429 || e.Status == 503 {
				hd.Set("Retry-After", "5")
			}
			w.WriteHeader(e.Status)
			fmt.Fprintln(w, http.StatusText(e.Status))
			return
		}
		hd.Set("Content-Type", "application/json")
		hd.Set("Content-Length", strconv.Itoa(len(body)))
		w.Write(body)
	}
}

// work runs h within the limits. A panic ends only this request and gives its
// place back.
func (s *Server) work(w http.ResponseWriter, r *http.Request, e *Event, ip netip.Addr, h handler) (body []byte, err error) {
	defer func() {
		if p := recover(); p != nil {
			body, err = nil, fmt.Errorf("panic: %v\n%s", p, debug.Stack())
		}
	}()
	if !s.allowIP(ip) {
		return nil, &refusal{429, "too many requests from this address"}
	}
	if err := s.holdIP(e, "ip", ip, openPerIP); err != nil {
		return nil, err
	}
	select {
	case s.busy <- struct{}{}:
		defer func() { <-s.busy }()
	default:
		return nil, &refusal{503, "too many requests at once"}
	}
	return h(w, r, e)
}

// member authenticates a request about an existing project. The body is not
// read before this has succeeded.
func (s *Server) member(r *http.Request, e *Event) (*team.Team, *team.Member, *remote.Signed, error) {
	q, err := remote.ReadSigned(r, s.cfg.PublicURL)
	if err != nil {
		return nil, nil, nil, deny(err.Error())
	}
	t, m, err := s.authenticate(r.Context(), e, credential{id: q.ID, time: q.Time, nonce: q.Nonce, oidc: q.OIDC, verify: q.Verify})
	if err != nil {
		return nil, nil, nil, err
	}
	if err := errors.Join(s.hold(e, "member "+q.ID, openPerMember), s.hold(e, "project "+e.Project, openPerProject)); err != nil {
		return nil, nil, nil, err
	}
	return t, m, q, nil
}

// credential is what a caller shows, however it arrived.
type credential struct {
	id     string
	time   time.Time
	nonce  string
	oidc   string
	verify func(*publicKey) error
}

// authenticate checks a caller against the members of e.Project.
func (s *Server) authenticate(ctx context.Context, e *Event, q credential) (*team.Team, *team.Member, error) {
	e.Member = q.id
	if time.Since(q.time).Abs() > remote.Window {
		return nil, nil, deny("the request's time is too far off")
	}
	t, err := s.store.get(e.Project)
	if err != nil && !errors.Is(err, errNoProject) {
		return nil, nil, err
	}
	var m *team.Member
	pub, why := s.nobody, "no such project"
	if t != nil {
		why = "not a member"
		if m = t.State.Members[q.id]; m != nil {
			pub = m.Public
		}
	}
	// Check a signature in any case, so that the answer takes about as long.
	if err := q.verify(pub); err != nil && m != nil {
		return nil, nil, deny(err.Error())
	}
	if m == nil {
		return nil, nil, deny(why)
	}
	if !s.members.allow(e.Project+q.id, s.cfg.limits(e.Project).RequestsPerMin) {
		return nil, nil, &refusal{429, "too many requests from this member"}
	}
	if !s.nonces.use(q.id, q.nonce, q.time) {
		return nil, nil, deny("replayed request")
	}
	if m.Machine != nil && m.Machine.OIDC != nil {
		o := m.Machine.OIDC
		if err := s.oidc.Verify(ctx, q.oidc, oidc.Want{Issuer: o.Issuer, Audience: o.Audience, Subject: o.Subject}); err != nil {
			return nil, nil, deny("workload identity: " + err.Error())
		}
	}
	e.Name, e.known = m.Public.Name, true
	return t, m, nil
}

func (s *Server) get(_ http.ResponseWriter, r *http.Request, e *Event) ([]byte, error) {
	t, m, q, err := s.member(r, e)
	if err != nil {
		return nil, err
	}
	seq, _ := t.Head()
	e.Seq = &seq
	if m.Machine == nil {
		return t.LiveBytes(), nil // what a person also gets from the git repo
	}
	for k := range t.State.Secrets {
		if t.State.CanRead(q.ID, k) {
			e.Keys = append(e.Keys, k)
		}
	}
	slices.Sort(e.Keys)
	return t.BytesFor(q.ID), nil
}

// file receives and verifies a pushed file. The caller is authenticated, but may
// still be hostile: receiving takes as long as they like, so it must not take a
// place that others need.
func (s *Server) file(w http.ResponseWriter, r *http.Request, e *Event, q *remote.Signed, l Limits) (*team.Team, int64, error) {
	project := e.Project
	if project == "" {
		project = "new " + q.ID
	}
	ip, _ := netip.ParseAddr(e.IP)
	for who, limit := range map[string]int{"upload " + q.ID: uploadsPerMember, "upload " + project: uploadsPerProject} {
		if err := s.hold(e, who, limit); err != nil {
			return nil, 0, err
		}
	}
	if err := s.holdIP(e, "upload ip", ip, uploadsPerIP); err != nil {
		return nil, 0, err
	}
	select {
	case s.uploads <- struct{}{}:
		defer func() { <-s.uploads }()
	default:
		return nil, 0, &refusal{503, "too many uploads at once"}
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, l.FileBytes+l.reserve()))
	var big *http.MaxBytesError
	if errors.As(err, &big) {
		return nil, 0, &refusal{413, "the file is too large"}
	}
	if err != nil {
		return nil, 0, &refusal{400, "the body was cut off"}
	}
	if remote.BodyHash(b) != q.Body {
		return nil, 0, deny("the body is not the one that was signed")
	}
	if err := s.hold(e, "check "+project, checksPerProject); err != nil {
		return nil, 0, err
	}
	select {
	case s.checks <- struct{}{}:
		defer func() { <-s.checks }()
	case <-r.Context().Done():
		return nil, 0, &refusal{503, "gave up waiting"}
	}
	t, err := team.Load(b)
	if err != nil {
		return nil, 0, &refusal{400, "invalid file: " + err.Error()}
	}
	return t, int64(len(b)), nil
}

// reserve is room above FileBytes that only removals may use.
func (l Limits) reserve() int64 { return int64(l.People+l.Machines) * 64 << 10 }

// fit checks a file against the limits. The log only grows, so a member could
// fill it up on purpose. Taking access away must work even then: it is allowed
// over the limit, and there are only as many removals as members. stored is the
// number of log entries that the server already has.
func (l Limits) fit(t *team.Team, size int64, stored int) error {
	machines := 0
	for _, m := range t.State.Members {
		if m.Machine != nil {
			machines++
		}
	}
	log := t.Entries()
	if size <= l.FileBytes && len(log) <= l.Changes && len(t.State.Secrets) <= l.Secrets && machines <= l.Machines && len(t.State.Members)-machines <= l.People {
		return nil
	}
	if stored > 0 && stored < len(log) && !slices.ContainsFunc(log[stored:], func(e team.Entry) bool { return e.Op != "member.remove" }) {
		return nil
	}
	return &refusal{413, "over a limit of this project"}
}

func (s *Server) push(w http.ResponseWriter, r *http.Request, e *Event) ([]byte, error) {
	cur, m, q, err := s.member(r, e)
	if err != nil {
		return nil, err
	}
	if m.Machine != nil {
		return nil, deny("a machine cannot push")
	}
	l := s.cfg.limits(e.Project)
	t, size, err := s.file(w, r, e, q, l)
	if err != nil {
		return nil, err
	}
	if err := l.fit(t, size, len(cur.Entries())); err != nil {
		return nil, err
	}
	if t.ID() != e.Project {
		return nil, deny("the file is another project")
	}
	b, err := s.saved(t, e, s.store.extend(t))
	if err == nil {
		s.bell.ring(t.ID())
	}
	return b, err
}

func (s *Server) saved(t *team.Team, e *Event, err error) ([]byte, error) {
	switch {
	case errors.Is(err, errNotExtension):
		return nil, &refusal{409, err.Error()}
	case errors.Is(err, errFull):
		return nil, &refusal{413, err.Error()}
	case err != nil:
		return nil, err
	}
	seq, h := t.Head()
	e.Seq = &seq
	return fmt.Appendf(nil, "{\"seq\":%d,\"head\":%q}\n", seq, h), nil
}

// createProject stores a new project for its owner. The server does not know the
// owner yet, so the request brings the public key, and the ID is its hash. Without
// that key the signature could only be checked after receiving the whole body.
func (s *Server) createProject(w http.ResponseWriter, r *http.Request, e *Event) ([]byte, error) {
	q, err := remote.ReadSigned(r, s.cfg.PublicURL)
	if err != nil {
		return nil, deny(err.Error())
	}
	e.Member = q.ID
	if time.Since(q.Time).Abs() > remote.Window {
		return nil, deny("the request's time is too far off")
	}
	owner, err := remote.CreatorKey(r)
	if err != nil || owner.ID() != q.ID {
		return nil, deny("the public key is missing or is not the one of this ID")
	}
	if err := q.Verify(owner); err != nil {
		return nil, deny(err.Error())
	}
	if !s.cfg.mayCreate(q.ID) {
		return nil, deny("may not create projects")
	}
	if !s.members.allow("create"+q.ID, s.cfg.Limits.RequestsPerMin) {
		return nil, &refusal{429, "too many requests from this member"}
	}
	if !s.nonces.use(q.ID, q.Nonce, q.Time) {
		return nil, deny("replayed request")
	}
	e.Name, e.known = owner.Name, true
	t, size, err := s.file(w, r, e, q, s.cfg.Limits)
	if err != nil {
		return nil, err
	}
	if t.State.Founder != q.ID {
		return nil, deny("only the owner can create a project")
	}
	e.Project = t.ID()
	if err := s.cfg.Limits.fit(t, size, 0); err != nil {
		return nil, err
	}
	return s.saved(t, e, s.store.add(t, s.cfg.Limits))
}

// Serve runs until ctx ends.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	ln = s.limited(ln)
	h := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10,
		ErrorLog: log.New(io.Discard, "", 0)}
	if s.cfg.TLSCert != "" {
		k := &keyPair{cert: s.cfg.TLSCert, key: s.cfg.TLSKey}
		if _, err := k.get(nil); err != nil {
			return err
		}
		h.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: k.get}
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		s.end()
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		h.Shutdown(c)
	})
	defer func() {
		if !stop() { // a push that has begun gets its answer
			<-done
		}
	}()
	var err error
	if h.TLSConfig != nil {
		err = h.ServeTLS(ln, "", "")
	} else {
		err = h.Serve(ln)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// keyPair reads the certificate again when the file changes, so a renewal needs
// no restart.
type keyPair struct {
	cert, key string
	mu        sync.Mutex
	cur       *tls.Certificate
	mod       time.Time
	looked    time.Time
}

func (k *keyPair) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.cur != nil && time.Since(k.looked) < time.Minute {
		return k.cur, nil
	}
	k.looked = time.Now()
	fi, err := os.Stat(k.cert)
	if err == nil && (k.cur == nil || !fi.ModTime().Equal(k.mod)) {
		var c tls.Certificate
		if c, err = tls.LoadX509KeyPair(k.cert, k.key); err == nil {
			k.cur, k.mod = &c, fi.ModTime()
		}
	}
	if k.cur != nil { // a half-finished renewal must not stop the server
		return k.cur, nil
	}
	return nil, err
}
