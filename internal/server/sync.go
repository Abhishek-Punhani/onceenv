package server

import (
	"bufio"
	"context"
	"crypto/tls"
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
	"sync"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/fsx"
	"github.com/Abhishek-Punhani/onceenv/internal/pb"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/proto"
)

// This file serves clusters, and people who watch them. gRPC, the wire protocol
// and HTTPS differ only in how they carry the messages of hub.proto: every check
// is in greet, changes and report, which all three use.

const (
	sessionsPerMember  = 4
	sessionsPerProject = 600
	sessionsPerIP      = 128
	sessionsAll        = 2000

	// Before the Hello is accepted. These are apart from the sessions, so that
	// strangers cannot take the places of clusters.
	hellosPerIP = 64
	hellosAll   = 2048

	// Bytes of answers that are being sent. Small ones do not count.
	outSmall      = 64 << 10
	outPerProject = 16 << 20
	outPerIP      = 64 << 20

	helloWithin = 10 * time.Second
	sendWithin  = 30 * time.Second
	sessionLife = time.Hour // then the client says hello again, with a fresh workload identity
	maxWait     = 25
)

// session is a client whose Hello was accepted.
type session struct {
	project, member string
	via, ip         string
	have            int
	hash            string
	reports         bool // wants to see the clusters' reports
	seen            map[string]int64
	sent            func() // to call when the last answer is sent
}

// greet authenticates a Hello.
func (s *Server) greet(ctx context.Context, h *pb.Hello, via string, e *Event) (*session, error) {
	st, err := remote.ReadHello(h, s.cfg.PublicURL, via)
	if err != nil {
		return nil, deny(err.Error())
	}
	e.Project = st.Project
	_, m, err := s.authenticate(ctx, e, credential{id: st.Member, time: time.Unix(st.Time, 0), nonce: st.Nonce, oidc: h.OidcToken,
		verify: func(p *publicKey) error { return remote.VerifyHello(h, p) }})
	if err != nil {
		return nil, err
	}
	if st.WantReports && m.Machine != nil {
		return nil, deny("a machine asked for reports")
	}
	return &session{project: st.Project, member: st.Member, via: via, ip: e.IP, have: int(st.Have), hash: st.HaveHash,
		reports: st.WantReports, seen: map[string]int64{}, sent: func() {}}, nil
}

// reserve counts an answer until it is sent. A client that does not read makes the
// hub keep the whole answer, and one project can have hundreds of clients.
func (s *Server) reserve(c *session, size int) error {
	if size <= outSmall {
		return nil
	}
	ip, _ := netip.ParseAddr(c.ip)
	limits := map[string]int{"project " + c.project: max(outPerProject, 2*int(s.cfg.limits(c.project).FileBytes))}
	for _, g := range groups(ip) {
		limits["ip "+g.name] = g.times * outPerIP
	}
	var took []string
	c.sent = sync.OnceFunc(func() {
		for _, w := range took {
			s.out.sub(w, size)
		}
	})
	for who, limit := range limits {
		if !s.out.add(who, size, limit) {
			c.sent()
			return &refusal{429, "too many answers that are not read yet"}
		}
		took = append(took, who)
	}
	return nil
}

// changes returns what the client does not have yet, or nil if that is nothing.
// After sending it, call c.sent.
func (s *Server) changes(c *session) (*pb.Changes, error) {
	t, err := s.store.get(c.project)
	if err != nil {
		return nil, err
	}
	m := t.State.Members[c.member] // may have been removed since the Hello
	if m == nil {
		return nil, deny("no longer a member")
	}
	if c.have >= 0 && !t.Contains(c.have, c.hash) {
		return nil, &refusal{409, "the client has an entry that is not in the stored log"}
	}
	seq, h := t.Head()
	var reports []*pb.Report
	if c.reports {
		reports = s.reports.since(c.project, t, c.seen)
	}
	if seq == c.have && len(reports) == 0 {
		return nil, nil
	}
	add := t.Since(c.have)
	blobs := t.BlobsFor(c.member)
	if c.have >= 0 {
		// Who may read a value changes only together with its ciphertext, so the
		// new entries name every ciphertext that is new to this member.
		fresh := map[string][]byte{}
		for _, e := range t.Entries()[c.have+1:] {
			for _, sum := range e.Sealed {
				if b, ok := blobs[sum]; ok {
					fresh[sum] = b
				}
			}
		}
		blobs = fresh
	}
	ch := remote.ChangesOf(add, blobs, seq, h)
	ch.Reports = reports
	if err := s.reserve(c, proto.Size(ch)); err != nil {
		return nil, err
	}
	if len(add) > 0 {
		e := &Event{Time: time.Now().UTC(), IP: c.ip, Op: "sync " + c.via, Project: c.project, Member: c.member, Name: m.Public.Name, Status: 200, Seq: &seq}
		for k, x := range t.State.Secrets {
			if blobs[x.Sealed] != nil {
				e.Keys = append(e.Keys, k)
			}
		}
		slices.Sort(e.Keys)
		if err := s.log.write(e); err != nil { // nobody receives anything without a record of it
			c.sent()
			return nil, fmt.Errorf("cannot write the access log: %w", err)
		}
	}
	c.have, c.hash = seq, h
	return ch, nil
}

// report stores what an agent says about its cluster. The agent signs it, so the
// hub only passes it on.
func (s *Server) report(c *session, r *pb.Report) error {
	t, err := s.store.get(c.project)
	if err != nil {
		return err
	}
	m := t.State.Members[c.member]
	if m == nil || m.Machine == nil || m.Machine.Cluster == nil {
		return deny("only clusters send reports")
	}
	st, err := remote.ReadReport(r, c.project, m.Public)
	if err != nil || st.Member != c.member {
		return deny("bad report")
	}
	if !s.members.allow("report"+c.project+c.member, s.cfg.limits(c.project).RequestsPerMin) {
		return &refusal{429, "too many reports"}
	}
	if time.UnixMilli(st.Time).After(time.Now().Add(remote.Window)) {
		return nil // its clock was wrong. If this were kept, it would hide all later reports
	}
	if err := s.reports.put(c.project, c.member, r, st.Time); err != nil {
		return err
	}
	s.bell.ring(c.project)
	return nil
}

// bell wakes the sessions of a project.
type bell struct {
	mu sync.Mutex
	m  map[string]chan struct{}
}

// wait returns a channel that is closed at the next ring. Get it before looking at
// the state, or a change in between is missed.
func (b *bell) wait(project string) <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m[project] == nil {
		b.m[project] = make(chan struct{})
	}
	return b.m[project]
}

func (b *bell) ring(project string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if c := b.m[project]; c != nil {
		close(c)
		delete(b.m, project)
	}
}

// reports keeps the last report of each cluster, in memory and on disk.
type reports struct {
	dir string
	mu  sync.Mutex
	m   map[string]map[string]kept
}

type kept struct {
	r    *pb.Report
	time int64
}

// maxReports is the most that the reports of one project may take together. The
// largest one goes first, so that a cluster cannot push out the others.
const maxReports = 8 << 20

func (x *reports) drop(project, member string) {
	delete(x.m[project], member)
	os.Remove(filepath.Join(x.dir, project, member))
}

func (x *reports) load(project string) map[string]kept {
	if m := x.m[project]; m != nil {
		return m
	}
	m := map[string]kept{}
	x.m[project] = m
	es, _ := os.ReadDir(filepath.Join(x.dir, project))
	for _, e := range es {
		b, err := os.ReadFile(filepath.Join(x.dir, project, e.Name()))
		r, st := &pb.Report{}, &pb.ReportStatement{}
		if err == nil && proto.Unmarshal(b, r) == nil && proto.Unmarshal(r.Statement, st) == nil && r.Member == e.Name() {
			m[r.Member] = kept{r, st.Time}
		}
	}
	return m
}

func (x *reports) put(project, member string, r *pb.Report, at int64) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	m := x.load(project)
	if at <= m[member].time {
		return nil // an old one again
	}
	b, err := proto.Marshal(r)
	if err != nil {
		return err
	}
	dir := filepath.Join(x.dir, project)
	if err := errors.Join(os.MkdirAll(dir, 0o700), fsx.WriteAtomic(filepath.Join(dir, member), b, 0o600)); err != nil {
		return err
	}
	m[member] = kept{r, at}
	for {
		total, most, largest := 0, 0, ""
		for id, k := range m {
			n := proto.Size(k.r)
			total += n
			if n > most {
				most, largest = n, id
			}
		}
		if total <= maxReports {
			return nil
		}
		x.drop(project, largest)
	}
}

// since returns the reports of present members that are newer than in seen, and
// updates seen.
func (x *reports) since(project string, t *team.Team, seen map[string]int64) []*pb.Report {
	x.mu.Lock()
	defer x.mu.Unlock()
	var out []*pb.Report
	for id, k := range x.load(project) {
		if t.State.Members[id] == nil {
			x.drop(project, id)
			continue
		}
		if k.time > seen[id] {
			seen[id] = k.time
			out = append(out, k.r)
		}
	}
	return out
}

func codeOf(err error) pb.Error_Code {
	var no *refusal
	if errors.As(err, &no) {
		switch no.status {
		case 400:
			return pb.Error_CODE_INVALID
		case 403:
			return pb.Error_CODE_REFUSED
		case 409:
			return pb.Error_CODE_HISTORY
		}
	}
	return pb.Error_CODE_BUSY
}

// begin applies the limits that hold before anything is known about the caller.
func (s *Server) begin(e *Event, ip netip.Addr) error {
	if !s.allowIP(ip) {
		return &refusal{429, "too many requests from this address"}
	}
	if err := s.holdIP(e, "hello ip", ip, hellosPerIP); err != nil { // first, so that a refused address takes nothing from others
		return err
	}
	return s.hold(e, "hello", hellosAll)
}

// admit replaces the places of a stranger by those of a member.
func (s *Server) admit(e *Event, c *session) error {
	hello := e.held
	e.held = nil
	defer func() { s.open.leave(hello) }()
	ip, _ := netip.ParseAddr(e.IP)
	return errors.Join(s.hold(e, "session", sessionsAll), s.holdIP(e, "session ip", ip, sessionsPerIP),
		s.hold(e, "session "+c.project+c.member, sessionsPerMember), s.hold(e, "session project "+c.project, sessionsPerProject))
}

func (s *Server) refused(e *Event, err error) {
	var no *refusal
	if !errors.As(err, &no) {
		no = &refusal{500, err.Error()}
		log.Printf("%s: %v", e.Op, err)
	}
	e.Status, e.Reason = no.status, no.reason
	l := s.noise
	if e.known {
		l = s.log
	}
	if err := l.write(e); err != nil {
		log.Printf("cannot write the access log: %v", err)
	}
}

// pipe is one open stream.
type pipe interface {
	Send(*pb.ServerMessage) error
	Recv() (*pb.ClientMessage, error)
}

// serve runs one stream until it ends. The caller must then close the stream, so
// that a Send or Recv that still waits returns.
func (s *Server) serve(ctx context.Context, ip netip.Addr, via string, p pipe) {
	e := &Event{Time: time.Now().UTC(), IP: ip.String(), Op: "hello " + via}
	defer func() { s.open.leave(e.held) }()
	err := s.talk(ctx, ip, via, p, e)
	if err == nil || errors.Is(err, errGone) {
		return
	}
	s.refused(e, err)
	s.sendTo(p, &pb.ServerMessage{Kind: &pb.ServerMessage_Error{Error: &pb.Error{Code: codeOf(err)}}})
}

// errGone is the end of a stream that nobody needs to hear about.
var errGone = errors.New("gone")

func (s *Server) sendTo(p pipe, m *pb.ServerMessage) error {
	done := make(chan error, 1)
	go func() { done <- p.Send(m) }()
	select {
	case err := <-done:
		if err != nil {
			return errGone
		}
		return nil
	case <-time.After(sendWithin): // a client that does not read
		return errGone
	}
}

func (s *Server) talk(ctx context.Context, ip netip.Addr, via string, p pipe, e *Event) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v\n%s", r, debug.Stack())
		}
	}()
	if err := s.begin(e, ip); err != nil {
		return err
	}
	type got struct {
		m   *pb.ClientMessage
		err error
	}
	in, quit := make(chan got), make(chan struct{})
	defer close(quit)
	go func() {
		for {
			m, err := p.Recv()
			select {
			case in <- got{m, err}:
			case <-quit:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	gone := func(err error) error {
		if errors.Is(err, remote.ErrFrame) {
			return &refusal{400, err.Error()}
		}
		return errGone
	}

	var c *session
	select {
	case g := <-in:
		if g.err != nil {
			return gone(g.err)
		}
		if g.m.GetHello() == nil {
			return &refusal{400, "the first message is not a hello"}
		}
		if c, err = s.greet(ctx, g.m.GetHello(), via, e); err != nil {
			return err
		}
	case <-time.After(helloWithin):
		return &refusal{400, "no hello"}
	case <-ctx.Done():
		return errGone
	}
	if err := s.admit(e, c); err != nil {
		return err
	}

	life := time.NewTimer(sessionLife)
	defer life.Stop()
	silent := time.NewTimer(remote.Silent)
	defer silent.Stop()
	ping := time.NewTicker(remote.PingEvery)
	defer ping.Stop()
	for {
		ring := s.bell.wait(c.project)
		ch, err := s.changes(c)
		if err != nil {
			return err
		}
		if ch != nil {
			err := s.sendTo(p, &pb.ServerMessage{Kind: &pb.ServerMessage_Changes{Changes: ch}})
			c.sent()
			if err != nil {
				return err
			}
		}
	wait:
		for {
			select {
			case <-ring:
				break wait
			case g := <-in:
				if g.err != nil {
					return gone(g.err)
				}
				silent.Reset(remote.Silent)
				switch k := g.m.Kind.(type) {
				case *pb.ClientMessage_Ping:
				case *pb.ClientMessage_Report:
					if err := s.report(c, k.Report); err != nil {
						return err
					}
				default:
					return &refusal{400, "a message that is not allowed here"}
				}
			case <-ping.C:
				if err := s.sendTo(p, &pb.ServerMessage{Kind: &pb.ServerMessage_Ping{Ping: &pb.Ping{}}}); err != nil {
					return err
				}
			case <-silent.C:
				return errGone
			case <-life.C:
				return errGone
			case <-ctx.Done():
				return errGone
			}
		}
	}
}

// poll is the same over HTTPS: one question, and an answer that waits for news.
func (s *Server) poll(w http.ResponseWriter, r *http.Request) {
	ip := s.cfg.clientIP(r)
	e := &Event{Time: time.Now().UTC(), IP: ip.String(), Op: "hello https"}
	defer func() { s.open.leave(e.held) }()
	ch, sent, err := s.answer(w, r, ip, e)
	defer sent()
	hd := w.Header()
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	var b []byte
	if err == nil {
		b, err = proto.Marshal(ch)
	}
	if err != nil {
		s.refused(e, err)
		hd.Set("Content-Type", "text/plain; charset=utf-8")
		hd.Set("Connection", "close")
		if e.Status == 429 || e.Status == 503 {
			hd.Set("Retry-After", "5")
		}
		w.WriteHeader(e.Status)
		fmt.Fprintln(w, http.StatusText(e.Status))
		return
	}
	hd.Set("Content-Type", "application/x-protobuf")
	hd.Set("Content-Length", strconv.Itoa(len(b)))
	w.Write(b)
}

func (s *Server) answer(w http.ResponseWriter, r *http.Request, ip netip.Addr, e *Event) (ch *pb.Changes, sent func(), err error) {
	sent = func() {}
	defer func() {
		if p := recover(); p != nil {
			ch, err = nil, fmt.Errorf("panic: %v\n%s", p, debug.Stack())
		}
	}()
	if err := s.begin(e, ip); err != nil {
		return nil, sent, err
	}
	in := bufio.NewReader(http.MaxBytesReader(w, r.Body, remote.MaxHello+remote.MaxReport))
	h, err := remote.ReadPollHello(in)
	if err != nil {
		return nil, sent, &refusal{400, "not a poll"}
	}
	c, err := s.greet(r.Context(), h, remote.HTTPS, e)
	if err != nil {
		return nil, sent, err
	}
	if err := s.admit(e, c); err != nil {
		return nil, sent, err
	}
	b, err := io.ReadAll(in) // only now: a stranger sends no more than a Hello
	if err != nil {
		return nil, sent, &refusal{400, "the body is too large or was cut off"}
	}
	q := &pb.Poll{}
	if proto.Unmarshal(b, q) != nil || q.Hello != nil {
		return nil, sent, &refusal{400, "not a poll"}
	}
	for _, x := range q.Reports {
		if err := s.report(c, x); err != nil {
			return nil, sent, err
		}
	}
	if q.SeenReports != nil {
		c.seen = q.SeenReports // there is no session that remembers it
	}
	stop := time.NewTimer(time.Duration(min(q.WaitSeconds, maxWait)) * time.Second)
	defer stop.Stop()
	for {
		ring := s.bell.wait(c.project)
		ch, err := s.changes(c)
		if err != nil || ch != nil {
			return ch, c.sent, err
		}
		select {
		case <-ring:
		case <-stop.C:
			return &pb.Changes{Head: int64(c.have), HeadHash: c.hash}, sent, nil
		case <-r.Context().Done():
			return nil, sent, &refusal{503, "gave up waiting"}
		case <-s.ending:
			return nil, sent, &refusal{503, "stopping"}
		}
	}
}

// --- gRPC

type grpcHub struct {
	pb.UnimplementedHubServer
	s *Server
}

func (g grpcHub) Sync(st grpc.BidiStreamingServer[pb.ClientMessage, pb.ServerMessage]) error {
	var ip netip.Addr
	if p, ok := peer.FromContext(st.Context()); ok {
		ip = addrOf(p.Addr)
	}
	g.s.serve(st.Context(), ip, remote.GRPC, st)
	return nil
}

func addrOf(a net.Addr) netip.Addr {
	ap, _ := netip.ParseAddrPort(a.String())
	return ap.Addr().Unmap().WithZone("")
}

// ServeGRPC runs until ctx ends.
func (s *Server) ServeGRPC(ctx context.Context, ln net.Listener) error {
	cfg, err := s.hybridTLS()
	if err != nil {
		return err
	}
	g := grpc.NewServer(grpc.Creds(credentials.NewTLS(cfg)),
		grpc.MaxRecvMsgSize(remote.MaxHello+remote.MaxReport), grpc.MaxSendMsgSize(remote.MaxFile),
		grpc.WaitForHandlers(true),
		grpc.MaxConcurrentStreams(sessionsPerMember), grpc.ConnectionTimeout(helloWithin), grpc.MaxHeaderListSize(8<<10),
		grpc.KeepaliveParams(keepalive.ServerParameters{MaxConnectionIdle: time.Minute, Time: time.Minute, Timeout: 20 * time.Second}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 20 * time.Second}))
	pb.RegisterHubServer(g, grpcHub{s: s})
	stop := context.AfterFunc(ctx, g.Stop)
	defer stop()
	if err := g.Serve(s.limited(ln)); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

// --- The wire protocol

type wirePipe struct {
	c       net.Conn
	r       *bufio.Reader
	greeted bool
}

func (p *wirePipe) Recv() (*pb.ClientMessage, error) {
	if !p.greeted {
		p.greeted = true
		return remote.ReadFirst(p.r)
	}
	return remote.ReadClient(p.r)
}

func (p *wirePipe) Send(m *pb.ServerMessage) error {
	p.c.SetWriteDeadline(time.Now().Add(sendWithin))
	return remote.WriteServer(p.c, m)
}

// ServeWire runs until ctx ends.
func (s *Server) ServeWire(ctx context.Context, ln net.Listener) error {
	cfg, err := s.hybridTLS()
	if err != nil {
		return err
	}
	cfg.NextProtos = []string{remote.ALPN}
	ln = s.limited(ln)
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			time.Sleep(50 * time.Millisecond) // out of files, for example
			continue
		}
		wg.Go(func() {
			defer c.Close()
			unhook := context.AfterFunc(ctx, func() { c.Close() })
			defer unhook()
			t := tls.Server(c, cfg)
			hctx, cancel := context.WithTimeout(ctx, helloWithin)
			defer cancel()
			if t.HandshakeContext(hctx) != nil || t.ConnectionState().NegotiatedProtocol != remote.ALPN {
				return
			}
			s.serve(ctx, addrOf(c.RemoteAddr()), remote.Wire, &wirePipe{c: t, r: bufio.NewReader(t)})
		})
	}
}

// hybridTLS is for the two listeners that only our own programs use.
func (s *Server) hybridTLS() (*tls.Config, error) {
	k := &keyPair{cert: s.cfg.TLSCert, key: s.cfg.TLSKey}
	if _, err := k.get(nil); err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: k.get, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}, nil
}

func (s *Server) limited(ln net.Listener) net.Listener {
	return &limitListener{Listener: ln, open: gate{n: map[string]int{}}, trusted: s.cfg.trusted}
}
