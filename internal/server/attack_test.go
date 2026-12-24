package server

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
)

// These tests attack the server. Each one was written against the first draft,
// where it succeeded, unless its comment says otherwise.

// person adds a member to the fixture's project.
func (f *fixture) person(name, role string) who {
	f.t.Helper()
	w := mk(f.t, name)
	_, err := f.team.SetMember(f.owner.Private, w.pub, []team.Grant{{Role: role}})
	ok(f.t, err)
	return w
}

func (f *fixture) path() string { return "/v1/projects/" + f.team.ID() + "/file" }

// raw opens a connection and sends the head of a request, and then nothing.
func (f *fixture) raw(r *http.Request, length int) net.Conn {
	f.t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(f.url, "http://"))
	ok(f.t, err)
	f.t.Cleanup(func() { c.Close() })
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n", r.Method, r.URL.EscapedPath(), length)
	r.Header.Write(&b)
	b.WriteString("\r\n")
	_, err = c.Write(b.Bytes())
	ok(f.t, err)
	return c
}

func (f *fixture) signed(w who, method, path string, body []byte) *http.Request {
	f.t.Helper()
	r, err := http.NewRequest(method, f.url+path, nil)
	ok(f.t, err)
	ok(f.t, remote.Sign(r, f.url, w.Private, w.id, body, ""))
	return r
}

func (f *fixture) disk() (n int64) {
	filepath.WalkDir(f.dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if i, err := d.Info(); err == nil {
				n += i.Size()
			}
		}
		return nil
	})
	return n
}

// An editor fills the project's log up to its limit. The owner must still be
// able to throw the editor out.
func TestFullProjectCanStillRemovePeople(t *testing.T) {
	for _, name := range []string{"changes", "bytes"} {
		t.Run(name, func(t *testing.T) {
			f := start(t, func(c *Config) { c.Limits.Changes = 10 })
			sam := f.person("Sam", team.RoleEdit)
			api, tk := f.machine("api", nil, "DB_URL")
			f.create()
			var err error
			for i := 0; err == nil && i < 50; i++ {
				next := copyOf(t, f.team)
				ok(t, next.Put(sam.Private, "DB_URL", fmt.Sprint("FAKE-", i), false))
				if err = f.push(sam, next); err == nil {
					f.team = next
				}
			}
			if err == nil {
				t.Fatal("the limit was never reached")
			}
			if name == "bytes" { // the worst case: not one byte is left
				f.s.cfg.Limits.Changes, f.s.cfg.Limits.FileBytes = 600, int64(len(f.team.LiveBytes()))
			}
			// Hiding another change behind a removal must not get past the limit.
			both := copyOf(t, f.team)
			_, err = both.RemoveMember(f.owner.Private, sam.id)
			ok(t, err)
			ok(t, both.Put(f.owner.Private, "DB_URL", "FAKE-x", false))
			if f.push(f.owner, both) == nil {
				t.Error("a removal carried another change over the limit")
			}
			for _, w := range []who{sam, api} {
				_, err = f.team.RemoveMember(f.owner.Private, w.id)
				ok(t, err)
				if err := f.push(f.owner, f.team); err != nil {
					t.Fatalf("%s cannot be removed: %v", w.Name, err)
				}
				_, err = f.client(w).Get(t.Context(), f.team.ID())
				is(t, err, remote.ErrDenied)
			}
			_, err = remote.Fetch(t.Context(), tk, remote.Options{})
			is(t, err, remote.ErrDenied)
		})
	}
}

// Somebody who only knows an owner's public ID, which every member does, starts
// uploads and never finishes them.
func TestUnfinishedUploadsFromAStranger(t *testing.T) {
	f := start(t, nil)
	f.create()
	liar := mk(t, "liar")
	for range 140 {
		r := f.signed(liar, "POST", "/v1/projects", nil)
		r.Header.Set("Onceenv-Id", f.owner.id)
		f.raw(r, 1000)
	}
	f.stillWorks()
}

// The same from a real member with the weakest role.
func TestUnfinishedUploadsFromAMember(t *testing.T) {
	f := start(t, func(c *Config) { c.Limits.RequestsPerMin = 200 })
	uma := f.person("Uma", team.RoleUse)
	f.create()
	for range 140 {
		f.raw(f.signed(uma, "PUT", f.path(), nil), 1000)
	}
	f.stillWorks()
}

// stillWorks checks that the owner can read and push.
func (f *fixture) stillWorks() {
	f.t.Helper()
	time.Sleep(200 * time.Millisecond)
	ctx, stop := context.WithTimeout(f.t.Context(), 5*time.Second)
	defer stop()
	if _, err := f.client(f.owner).Get(ctx, f.team.ID()); err != nil {
		f.t.Errorf("reading does not work any more: %v", err)
	}
	ok(f.t, f.team.Put(f.owner.Private, "DB_URL", "FAKE-new", false))
	if err := f.client(f.owner).Put(ctx, f.team.ID(), f.team.LiveBytes()); err != nil {
		f.t.Errorf("pushing does not work any more: %v", err)
	}
}

// A member asks for a large file many times and never reads the answers.
func TestUnreadAnswersDoNotFillMemory(t *testing.T) {
	f := start(t, nil)
	uma := f.person("Uma", team.RoleUse)
	ok(t, f.team.Put(f.owner.Private, "BIG", strings.Repeat("FAKE", 550_000), false))
	f.create()
	heap := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapInuse >> 20
	}
	before := heap()
	refused := 0
	var conns []net.Conn
	for range 55 {
		c := f.raw(f.signed(uma, "GET", f.path(), nil), 0)
		c.(*net.TCPConn).SetReadBuffer(4096)
		conns = append(conns, c)
	}
	time.Sleep(2 * time.Second)
	grown := int64(heap()) - int64(before)
	for _, c := range conns {
		c.SetReadDeadline(time.Now().Add(time.Second))
		if l, _ := bufio.NewReaderSize(c, 64).ReadString('\n'); strings.Contains(l, "429") {
			refused++
		}
	}
	t.Logf("55 unread answers: %d MB more memory, %d refused", grown, refused)
	if grown > 90 {
		t.Errorf("one member made the server keep %d MB", grown)
	}
}

// Error texts end up in the log, and part of them comes from the caller.
func TestLogLinesAreShort(t *testing.T) {
	f := start(t, nil)
	uma := f.person("Uma", team.RoleUse)
	f.create()
	before := f.disk()
	evil := []byte(`{"format":"` + strings.Repeat(`\u0001`, 200_000) + `"}`)
	f.send(uma, "PUT", f.path(), evil, nil)
	f.send(f.owner, "POST", "/v1/projects", evil, nil)
	if n := f.disk() - before; n > 5000 {
		t.Errorf("two refused requests wrote %d bytes to the disk", n)
	}
}

// A member whose name is empty must not count as a stranger, whose lines the log
// may leave out.
func TestNamelessMemberIsLogged(t *testing.T) {
	f := start(t, nil)
	ghost := f.person("", team.RoleView)
	f.create()
	for range 40 { // use up what the log takes from strangers in this second
		http.Get(f.url + "/nothing")
	}
	n := 0
	for range 10 {
		if _, err := f.client(ghost).Get(t.Context(), f.team.ID()); err == nil {
			n++
		}
	}
	if got := strings.Count(f.log(), `"member":"`+ghost.id+`"`); got != n {
		t.Errorf("%d reads, but %d lines in the log", n, got)
	}
}

// Comparing a long pattern with a long name takes time that grows with both.
func TestSlowPatterns(t *testing.T) {
	f := start(t, nil)
	mia := mk(t, "Mia")
	const n = 60_000
	var next *team.Team
	done := make(chan time.Duration, 1)
	go func() {
		defer close(done)
		if f.team.Put(f.owner.Private, strings.Repeat("A", n), "FAKE", false) != nil {
			return
		}
		if _, err := f.team.SetMember(f.owner.Private, mia.pub, []team.Grant{{Role: team.RoleView, Keys: []string{"*" + strings.Repeat("A", n/2) + "B"}}}); err != nil {
			return
		}
		next = f.team
		at := time.Now()
		team.Load(next.Bytes())
		done <- time.Since(at)
	}()
	if d, slow := <-done; slow {
		t.Errorf("a file of %d KB takes %s to check", len(next.Bytes())>>10, d)
	}
}

// Behind a proxy that is not listed, all callers look like one.
func TestProxyMustBeListed(t *testing.T) {
	c := &Config{PublicURL: "https://s.example", DataDir: "x", Listen: "0.0.0.0:80", BehindProxy: true}
	if c.check() == nil {
		t.Error("accepted behind_proxy without trusted_proxies: one stranger can use up everybody's requests")
	}
}

// Not an attack that worked, but a limit to know: workload identity is checked
// by the server only. The same ciphertext is in the git repo.
func TestWorkloadIdentityIsOnlyTheServersCheck(t *testing.T) {
	f := start(t, nil)
	api, _ := f.machine("api", &team.OIDC{Issuer: "https://issuer.example", Audience: "a", Subject: "s"}, "DB_URL")
	f.create()
	_, err := f.client(api).Get(t.Context(), f.team.ID())
	is(t, err, remote.ErrDenied)
	fromGit := copyOf(t, f.team)
	v, err := fromGit.Read(api.Private, "DB_URL")
	ok(t, err)
	if v != dbValue {
		t.Error("this limit is gone: update THREAT_MODEL.md")
	}
}

// The remaining tests reach inside the server, for things that are hard to cause
// from outside.

// A flood of new addresses must not make each request go through the whole table.
func TestManyAddressesStayCheap(t *testing.T) {
	l := limiter{m: map[string]*bucket{}}
	for i := range maxBuckets {
		l.allow(fmt.Sprint(i), 10)
	}
	at := time.Now()
	const n = 5000
	for i := range n {
		l.allow(fmt.Sprint("new", i), 10)
	}
	each := time.Since(at) / n
	t.Logf("%s for each new address when the table is full", each)
	if each > 200*time.Microsecond {
		t.Errorf("a new address costs %s", each)
	}
	if len(l.m) > maxBuckets {
		t.Errorf("%d addresses are remembered", len(l.m))
	}
}

func TestPanicGivesItsPlaceBack(t *testing.T) {
	f := start(t, nil)
	f.create()
	log.SetOutput(io.Discard) // 138 stack traces
	defer log.SetOutput(os.Stderr)
	bug := f.s.handle("bug", func(http.ResponseWriter, *http.Request, *Event) ([]byte, error) { panic("a bug") })
	for i := range cap(f.s.busy) + 10 {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = fmt.Sprintf("192.0.2.%d:1", i)
		bug(w, r)
		if w.Code != 500 || strings.Contains(w.Body.String(), "a bug") {
			t.Fatalf("status %d, %q", w.Code, w.Body)
		}
	}
	f.stillWorks()
	if len(f.s.open.n) != 0 {
		t.Errorf("places were not given back: %v", f.s.open.n)
	}
}

func TestStrangersCannotFillTheDiskOrTheRecord(t *testing.T) {
	f := start(t, nil)
	f.create()
	f.s.noise.max = 2000
	e := Event{IP: "192.0.2.1", Op: "get", Reason: strings.Repeat("x", 500)}
	for i := range 2000 { // 100 seconds of the most that the log takes
		e.Time = time.Unix(int64(i/20), 0)
		ok(t, f.s.noise.write(&e))
	}
	var n int64
	for _, p := range []string{"refused.jsonl", "refused.jsonl.1"} {
		fi, err := os.Stat(filepath.Join(f.dir, p))
		ok(t, err)
		n += fi.Size()
	}
	if n > 6000 {
		t.Errorf("refused requests take %d bytes", n)
	}
	b, err := os.ReadFile(filepath.Join(f.dir, "access.jsonl"))
	ok(t, err)
	if !strings.Contains(string(b), `"op":"create"`) {
		t.Error("the record of what a member did is gone")
	}
}

func TestNoRecordNoFile(t *testing.T) {
	f := start(t, nil)
	f.create()
	f.s.log.f.Close()
	if _, err := f.client(f.owner).Get(t.Context(), f.team.ID()); err == nil {
		t.Error("a file was given out that is not in the log")
	}
	ok(t, f.s.log.reopen())
	_, err := f.client(f.owner).Get(t.Context(), f.team.ID())
	ok(t, err)
}

// A full disk or a crash can leave half a line. The next one must survive.
func TestHalfALineInTheNonceFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "nonces")
	n, err := openNonces(p)
	ok(t, err)
	_, err = fmt.Fprintf(n.f, "\n%d memb", time.Now().Unix())
	ok(t, err)
	if !n.use("member", "abc", time.Now()) {
		t.Fatal("refused a new nonce")
	}
	n.f.Close()
	n, err = openNonces(p)
	ok(t, err)
	defer n.f.Close()
	if n.use("member", "abc", time.Now()) {
		t.Error("a request can be replayed after the restart")
	}
}

// TestChildServer is not a test: TestKilledServer starts it as a process of its own.
func TestChildServer(t *testing.T) {
	path := os.Getenv("ONCEENV_TEST_CHILD")
	if path == "" {
		t.Skip("only for TestKilledServer")
	}
	c, err := LoadConfig(path)
	ok(t, err)
	s, err := New(c)
	ok(t, err)
	ln, err := net.Listen("tcp", c.Listen)
	ok(t, err)
	ok(t, s.Serve(context.Background(), ln))
}

// The server is killed again and again while two owners push. Every push that
// was confirmed must be there afterwards, and no accepted request may work twice.
func TestKilledServer(t *testing.T) {
	dir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	ok(t, err)
	addr := ln.Addr().String()
	ln.Close()
	f := &fixture{t: t, url: "http://" + addr, dir: filepath.Join(dir, "data")}
	owners := []who{mk(t, "Asha"), mk(t, "Bo")}
	conf := filepath.Join(dir, "server.toml")
	ok(t, os.WriteFile(conf, fmt.Appendf(nil, "listen=%q\npublic_url=%q\ndata_dir=%q\nowners=[%q,%q]\n[limits]\nrequests_per_minute=100000\nip_requests_per_minute=1000000\nchanges=100000\n",
		addr, f.url, f.dir, identity.Fingerprint(owners[0].id), identity.Fingerprint(owners[1].id)), 0o600))
	var child *exec.Cmd
	run := func() {
		child = exec.Command(os.Args[0], "-test.run=^TestChildServer$")
		child.Env = append(os.Environ(), "ONCEENV_TEST_CHILD="+conf)
		ok(t, child.Start())
		for range 200 {
			if r, err := http.Get(f.url + "/healthz"); err == nil {
				r.Body.Close()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("the server does not start")
	}
	run()
	defer func() { child.Process.Kill(); child.Wait() }()

	stop := make(chan struct{})
	last := make([]*team.Team, 2) // the newest file that the server confirmed
	pushes := make([]int, 2)
	var wg sync.WaitGroup
	for i, o := range owners {
		tm, err := team.Create("shop", o.Private)
		ok(t, err)
		ok(t, f.client(o).Create(t.Context(), tm.Bytes()))
		last[i] = tm
		wg.Go(func() {
			next := tm
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				default:
				}
				if n%2 == 0 { // otherwise send the same file again, as after a lost answer
					c, err := team.Load(next.Bytes())
					if err != nil || c.Put(o.Private, "K", fmt.Sprint("FAKE-", n), false) != nil {
						t.Error("the test could not make a change")
						return
					}
					next = c
				}
				if err := f.client(o).Put(context.Background(), next.ID(), next.LiveBytes()); err == nil {
					last[i] = next
					pushes[i]++
				} else if !errors.Is(err, remote.ErrUnreachable) {
					t.Errorf("unexpected answer: %v", err)
					return
				} else {
					time.Sleep(20 * time.Millisecond)
				}
			}
		})
	}
	const kills = 15
	for i := range kills {
		time.Sleep(time.Duration(100+i*17) * time.Millisecond)
		ok(t, child.Process.Kill())
		child.Wait()
		run()
	}
	close(stop)
	wg.Wait()
	used := f.signed(owners[0], "GET", "/v1/projects/"+last[0].ID()+"/file", nil)
	ask := func(want int) {
		t.Helper()
		res, err := http.DefaultClient.Do(used.Clone(t.Context()))
		ok(t, err)
		res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("status %d, want %d", res.StatusCode, want)
		}
	}
	ask(200)
	child.Process.Kill()
	child.Wait()
	run()
	ask(403)
	for i, o := range owners {
		raw, err := f.client(o).Get(t.Context(), last[i].ID())
		ok(t, err)
		got, err := team.Load(raw)
		ok(t, err)
		if !got.Contains(last[i].Head()) {
			t.Errorf("%s: a confirmed change is lost", o.Name)
		}
		if pushes[i] < 10 {
			t.Errorf("%s: only %d pushes were confirmed, so this proves little", o.Name, pushes[i])
		}
	}
	t.Logf("%d kills, %v confirmed pushes", kills+1, pushes)
}

// FuzzRequest changes a signed request. Only the unchanged one may be accepted.
func FuzzRequest(f *testing.F) {
	dir := f.TempDir()
	o := mk(f, "Asha")
	const url = "https://s.example"
	s, err := New(&Config{PublicURL: url, DataDir: dir, Owners: []string{identity.Fingerprint(o.id)},
		Limits: Limits{RequestsPerMin: 1 << 30, IPRequestsPerMin: 1 << 30}})
	ok(f, err)
	tm, err := team.Create("shop", o.Private)
	ok(f, err)
	ok(f, s.store.add(tm, s.cfg.Limits))
	path := "/v1/projects/" + tm.ID() + "/file"
	h := s.Handler()
	names := []string{"Onceenv-Id", "Onceenv-Time", "Onceenv-Nonce", "Onceenv-Body", "Onceenv-Signature", "Onceenv-Oidc", "Onceenv-Key"}
	f.Add(uint8(0), "GET", path, "x", []byte(nil))
	f.Add(uint8(1), "PUT", path, "-1", tm.Bytes())
	f.Add(uint8(4), "POST", "/v1/projects", "AAAA", []byte("{}"))
	f.Add(uint8(6), "GET", "/v1/projects/../x", "onceenv-id1:e30", []byte(nil))
	f.Fuzz(func(t *testing.T, which uint8, method, p, value string, body []byte) {
		r := httptest.NewRequest("GET", path, bytes.NewReader(body))
		r.URL.Path, r.Method = p, method
		signed := r.Clone(t.Context())
		signed.Method, signed.URL.Path = "GET", path
		ok(t, remote.Sign(signed, url, o.Private, o.id, nil, ""))
		r.Header = signed.Header
		n := names[int(which)%len(names)]
		// The key is only read when a project is created, and is not signed.
		same := method == "GET" && p == path && (r.Header.Get(n) == value || n == "Onceenv-Key")
		r.Header.Set(n, value)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if p != "/healthz" && w.Code == 200 && !same {
			t.Fatalf("accepted %s %q with %s: %q", method, p, n, value)
		}
		if w.Code >= 500 {
			t.Fatalf("status %d", w.Code)
		}
	})
}

// A connection costs memory and a file handle before it sends a single byte.
func TestIdleConnections(t *testing.T) {
	ln, err := net.Listen("tcp", ":0") // 127.0.0.1 and ::1, so that there are two addresses
	ok(t, err)
	_, port, err := net.SplitHostPort(ln.Addr().String())
	ok(t, err)
	s, err := New(&Config{PublicURL: "http://localhost:" + port, DataDir: t.TempDir()})
	ok(t, err)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { done <- s.Serve(ctx, ln) }()
	var conns []net.Conn
	for range 300 {
		c, err := net.Dial("tcp", "127.0.0.1:"+port)
		ok(t, err)
		conns = append(conns, c)
	}
	time.Sleep(200 * time.Millisecond)
	open := 0
	for _, c := range conns {
		c.SetReadDeadline(time.Now().Add(time.Millisecond))
		if _, err := c.Read(make([]byte, 1)); errors.Is(err, os.ErrDeadlineExceeded) {
			open++
		}
	}
	t.Logf("%d of 300 idle connections from one address stay open", open)
	if open > connsPerIP {
		t.Errorf("one address holds %d connections", open)
	}
	visit := func(host string) error {
		c := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
		r, err := c.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
		if err == nil {
			r.Body.Close()
		}
		return err
	}
	if err := visit("::1"); err != nil {
		t.Errorf("another address is shut out: %v", err)
	}
	for _, c := range conns {
		c.Close()
	}
	time.Sleep(200 * time.Millisecond)
	if err := visit("127.0.0.1"); err != nil {
		t.Errorf("the address stays shut out: %v", err)
	}
	stop()
	ok(t, <-done)
	ok(t, s.Close())
}
