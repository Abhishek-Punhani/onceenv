package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/pb"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
)

// hub is a server that listens in all three ways, as in production.
type hub struct {
	*fixture
	ca      []byte
	connect map[string]string
	stop    func()
}

var ways = []string{remote.HTTPS, remote.GRPC, remote.Wire}

func certificate(t testing.TB, dir string) (cert, key string, ca []byte) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ok(t, err)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, k.Public(), k)
	ok(t, err)
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	ok(t, err)
	ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	cert, key = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	ok(t, os.WriteFile(cert, ca, 0o600))
	ok(t, os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600))
	return cert, key, ca
}

func startHub(t *testing.T, change func(*Config)) *hub {
	f := &fixture{t: t, dir: t.TempDir(), owner: mk(t, "Asha")}
	h := &hub{fixture: f, connect: map[string]string{}}
	cert, key, ca := certificate(t, t.TempDir())
	h.ca = ca
	listen := func() net.Listener {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		ok(t, err)
		return l
	}
	a, b, c := listen(), listen(), listen()
	f.url = "https://" + a.Addr().String()
	h.connect = map[string]string{remote.HTTPS: "", remote.GRPC: "grpc://" + b.Addr().String(), remote.Wire: "wire://" + c.Addr().String()}
	cfg := &Config{PublicURL: f.url, DataDir: f.dir, TLSCert: cert, TLSKey: key, Owners: []string{identity.Fingerprint(f.owner.id)},
		GRPCListen: b.Addr().String(), WireListen: c.Addr().String(), Limits: Limits{RequestsPerMin: 6000, IPRequestsPerMin: 60000}}
	if change != nil {
		change(cfg)
	}
	var err error
	f.s, err = New(cfg)
	ok(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for l, run := range map[net.Listener]func(context.Context, net.Listener) error{a: f.s.Serve, b: f.s.ServeGRPC, c: f.s.ServeWire} {
		wg.Go(func() {
			if err := run(ctx, l); err != nil {
				t.Error(err)
			}
		})
	}
	h.stop = sync.OnceFunc(func() { cancel(); wg.Wait(); f.s.Close() })
	t.Cleanup(h.stop)
	f.team, err = team.Create("shop", f.owner.Private)
	ok(t, err)
	ok(t, f.team.Put(f.owner.Private, "DB_URL", dbValue, false))
	ok(t, f.team.Put(f.owner.Private, "STRIPE", stripeValue, false))
	return h
}

func (h *hub) cluster(name string, keys ...string) who {
	w := mk(h.t, name)
	ok(h.t, h.team.AddCluster(h.owner.Private, w.pub, []string{"shop"}))
	d := map[string]string{}
	for _, k := range keys {
		d[k] = k
	}
	_, err := h.team.SetTarget(h.owner.Private, &team.Target{Name: name, Cluster: w.id, Namespace: "shop", Secret: name, Data: d})
	ok(h.t, err)
	return w
}

// put stores the team as its owner, without the network.
func (h *hub) put() {
	h.t.Helper()
	n := copyOf(h.t, h.team)
	err := h.s.store.extend(n)
	if errors.Is(err, errNoProject) {
		err = h.s.store.add(n, h.s.cfg.Limits)
	}
	ok(h.t, err)
	h.s.bell.ring(n.ID())
}

func (h *hub) as(w who, via string) *remote.Hub {
	return &remote.Hub{Server: h.url, Connect: h.connect[via], CA: h.ca, Key: w.Private}
}

func (h *hub) nothing() remote.Have { return remote.Have{Project: h.team.ID(), Seq: -1} }

func soon(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	return c
}

// each runs a test for every way to connect, side by side.
func each(t *testing.T, change func(*Config), fn func(t *testing.T, h *hub, via string)) {
	for _, via := range ways {
		t.Run(via, func(t *testing.T) {
			t.Parallel()
			fn(t, startHub(t, change), via)
		})
	}
}

func recv(t *testing.T, c remote.Conn) *pb.Changes {
	t.Helper()
	ch, err := c.Recv(soon(t))
	ok(t, err)
	return ch
}

func TestSync(t *testing.T) {
	each(t, nil, func(t *testing.T, h *hub, via string) {
		eu := h.cluster("eu", "DB_URL")
		h.put()
		c, err := h.as(eu, via).Open(soon(t), h.nothing())
		ok(t, err)
		defer c.Close()
		first := recv(t, c)
		mine, err := remote.Apply(nil, first, eu.id)
		ok(t, err)
		if v, err := mine.Read(eu.Private, "DB_URL"); err != nil || v != dbValue {
			t.Fatal(v, err)
		}
		if len(first.Blobs) != 1 {
			t.Errorf("%d ciphertexts, want only its own", len(first.Blobs))
		}

		// Only what is new travels, at once, and with nothing about other keys.
		ok(t, h.team.Put(h.owner.Private, "DB_URL", "FAKE-new-value", false))
		ok(t, h.team.Put(h.owner.Private, "STRIPE", "FAKE-new-stripe", false))
		began := time.Now()
		h.put()
		ch := recv(t, c)
		if d := time.Since(began); d > 2*time.Second {
			t.Errorf("the change took %s", d)
		}
		if len(ch.Entries) != 2 || len(ch.Blobs) != 1 {
			t.Errorf("%d entries, %d ciphertexts", len(ch.Entries), len(ch.Blobs))
		}
		mine, err = remote.Apply(mine, ch, eu.id)
		ok(t, err)
		if v, _ := mine.Read(eu.Private, "DB_URL"); v != "FAKE-new-value" {
			t.Error("old value")
		}

		// A Recv that is given up loses nothing.
		short, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		if _, err := c.Recv(short); !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, remote.ErrUnreachable) {
			t.Error(err)
		}
		cancel()
		ok(t, h.team.Put(h.owner.Private, "DB_URL", "FAKE-third", false))
		h.put()
		_, err = remote.Apply(mine, recv(t, c), eu.id)
		ok(t, err)

		log := h.log()
		if !strings.Contains(log, `"op":"sync `+via+`"`) || !strings.Contains(log, `"keys":["DB_URL"]`) || strings.Contains(log, "FAKE") {
			t.Error("the access log is wrong:", log)
		}
	})
}

func TestSyncContinuesAfterAPause(t *testing.T) {
	each(t, nil, func(t *testing.T, h *hub, via string) {
		eu := h.cluster("eu", "DB_URL")
		h.put()
		have := h.nothing()
		have.Seq, have.Hash = h.team.Head()
		ok(t, h.team.Put(h.owner.Private, "DB_URL", "FAKE-while-away", false))
		h.put()
		c, err := h.as(eu, via).Open(soon(t), have)
		ok(t, err)
		defer c.Close()
		if ch := recv(t, c); len(ch.Entries) != 1 || len(ch.Blobs) != 1 {
			t.Errorf("%d entries, %d ciphertexts", len(ch.Entries), len(ch.Blobs))
		}
	})
}

func TestReports(t *testing.T) {
	each(t, nil, func(t *testing.T, h *hub, via string) {
		eu, us := h.cluster("eu", "DB_URL"), h.cluster("us", "DB_URL")
		h.put()
		have := h.nothing()
		have.Reports = true
		w, err := h.as(h.owner, via).Open(soon(t), have)
		ok(t, err)
		defer w.Close()
		if ch := recv(t, w); len(ch.Reports) != 0 {
			t.Error("a report out of nowhere")
		}
		send := func(from who, at int64, detail string) error {
			c, err := h.as(from, via).Open(soon(t), h.nothing())
			ok(t, err)
			defer c.Close()
			recv(t, c)
			r, err := remote.SignReport(from.Private, &pb.ReportStatement{Project: h.team.ID(), Time: at,
				Targets: []*pb.TargetStatus{{Name: "eu", State: pb.TargetStatus_STATE_APPLIED, Detail: detail}}})
			ok(t, err)
			ok(t, c.Report(soon(t), r))
			d, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()
			_, err = c.Recv(d) // HTTPS sends the report now
			return err
		}
		send(eu, 1000, "first")
		ch := recv(t, w)
		if len(ch.Reports) != 1 {
			t.Fatalf("%d reports", len(ch.Reports))
		}
		st, err := remote.ReadReport(ch.Reports[0], h.team.ID(), eu.pub)
		ok(t, err)
		if st.Targets[0].Detail != "first" {
			t.Error(st)
		}
		if _, err := remote.ReadReport(ch.Reports[0], h.team.ID(), us.pub); err == nil {
			t.Error("a report counts for another cluster")
		}
		send(eu, 500, "older") // a replay does not replace the newer one
		send(us, 1000, "us")
		if ch := recv(t, w); len(ch.Reports) != 1 || ch.Reports[0].Member != us.id {
			t.Errorf("%v", ch.Reports)
		}
		// A person cannot pose as a cluster.
		if err := send(h.owner, 2000, "x"); !errors.Is(err, remote.ErrDenied) {
			t.Errorf("a person sent a report: %v", err)
		}
		// After a restart of the hub the reports are still there.
		x := &reports{dir: filepath.Join(h.dir, "reports"), m: map[string]map[string]kept{}}
		if n := len(x.since(h.team.ID(), h.team, map[string]int64{})); n != 2 {
			t.Errorf("%d reports on disk", n)
		}
	})
}

func TestWhoIsRefused(t *testing.T) {
	each(t, nil, func(t *testing.T, h *hub, via string) {
		eu := h.cluster("eu", "DB_URL")
		stranger := mk(t, "stranger")
		h.put()
		try := func(x *remote.Hub, have remote.Have) error {
			c, err := x.Open(soon(t), have)
			if err != nil {
				return err
			}
			defer c.Close()
			_, err = c.Recv(soon(t))
			return err
		}
		ok(t, try(h.as(eu, via), h.nothing()))
		is(t, try(h.as(stranger, via), h.nothing()), remote.ErrDenied)
		other := h.nothing()
		other.Project = strings.Repeat("ab", 32)
		is(t, try(h.as(eu, via), other), remote.ErrDenied) // the same answer: nobody learns which projects exist
		nosy := h.nothing()
		nosy.Reports = true
		is(t, try(h.as(eu, via), nosy), remote.ErrDenied)
		wrong := h.nothing()
		wrong.Seq, wrong.Hash = 1, strings.Repeat("ab", 32)
		is(t, try(h.as(eu, via), wrong), remote.ErrBehind)
		ahead := h.nothing()
		ahead.Seq, ahead.Hash = 999, strings.Repeat("ab", 32)
		is(t, try(h.as(eu, via), ahead), remote.ErrBehind)

		// Signed for another hub: a hostile hub cannot pass a hello on to this one.
		if via != remote.HTTPS {
			x := h.as(eu, via)
			x.Server = "https://other.example.com"
			is(t, try(x, h.nothing()), remote.ErrDenied)
		}
		// A false hub: another certificate for the same address.
		_, _, evil := certificate(t, t.TempDir())
		x := h.as(eu, via)
		x.CA = evil
		if err := try(x, h.nothing()); !errors.Is(err, remote.ErrUnreachable) || !strings.Contains(err.Error(), "certificate") {
			t.Errorf("a false hub: %v", err)
		}
	})
}

func TestRemovedWhileConnected(t *testing.T) {
	each(t, nil, func(t *testing.T, h *hub, via string) {
		eu := h.cluster("eu", "DB_URL")
		h.put()
		c, err := h.as(eu, via).Open(soon(t), h.nothing())
		ok(t, err)
		defer c.Close()
		recv(t, c)
		_, err = h.team.RemoveMember(h.owner.Private, eu.id)
		ok(t, err)
		ok(t, h.team.Put(h.owner.Private, "DB_URL", "FAKE-after-removal", false))
		h.put()
		ch, err := c.Recv(soon(t))
		is(t, err, remote.ErrDenied)
		if ch != nil {
			t.Error("a removed cluster got something")
		}
	})
}

// raw lets a test send any message in any way.
type raw struct {
	send func(*pb.ClientMessage) error
	recv func() (*pb.ServerMessage, error)
}

func (h *hub) raw(t *testing.T, via string) raw {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(h.ca)
	cfg := &tls.Config{RootCAs: pool, NextProtos: []string{remote.ALPN}}
	switch via {
	case remote.Wire:
		c, err := tls.Dial("tcp", strings.TrimPrefix(h.connect[via], "wire://"), cfg)
		ok(t, err)
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(20 * time.Second))
		r := bufio.NewReader(c)
		return raw{func(m *pb.ClientMessage) error { return remote.WriteClient(c, m) }, func() (*pb.ServerMessage, error) { return remote.ReadServer(r) }}
	case remote.GRPC:
		cc, err := grpc.NewClient(strings.TrimPrefix(h.connect[via], "grpc://"), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: pool})))
		ok(t, err)
		t.Cleanup(func() { cc.Close() })
		st, err := pb.NewHubClient(cc).Sync(soon(t))
		ok(t, err)
		return raw{st.Send, st.Recv}
	}
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	in := make(chan *pb.ServerMessage, 1)
	return raw{func(m *pb.ClientMessage) error {
		p := &pb.Poll{Hello: m.GetHello()}
		if r := m.GetReport(); r != nil {
			p.Reports = append(p.Reports, r)
		}
		b, _ := proto.Marshal(p)
		res, err := hc.Post(h.url+"/v2/sync", "application/x-protobuf", bytes.NewReader(b))
		if err != nil {
			return err
		}
		defer res.Body.Close()
		code := map[int]pb.Error_Code{400: pb.Error_CODE_INVALID, 403: pb.Error_CODE_REFUSED, 409: pb.Error_CODE_HISTORY, 429: pb.Error_CODE_BUSY, 503: pb.Error_CODE_BUSY}[res.StatusCode]
		out := &pb.ServerMessage{Kind: &pb.ServerMessage_Error{Error: &pb.Error{Code: code}}}
		if res.StatusCode == 200 {
			ch := &pb.Changes{}
			body, _ := io.ReadAll(res.Body)
			if err := proto.Unmarshal(body, ch); err != nil {
				return err
			}
			out.Kind = &pb.ServerMessage_Changes{Changes: ch}
		}
		in <- out
		return nil
	}, func() (*pb.ServerMessage, error) { return <-in, nil }}
}

func hello(w who, server, via, project string, at time.Time, change func(*pb.HelloStatement)) *pb.ClientMessage {
	s := &pb.HelloStatement{Version: 1, Server: server, Transport: via, Project: project, Member: w.id, Time: at.Unix(),
		Nonce: fmt.Sprintf("%032x", rand.Text()[:16]), Have: -1, OidcSha256: emptyHash}
	if change != nil {
		change(s)
	}
	b, _ := proto.Marshal(s)
	sig, _ := w.Sign("hub-hello", b)
	return &pb.ClientMessage{Kind: &pb.ClientMessage_Hello{Hello: &pb.Hello{Statement: b, Signature: &pb.Signature{Ed25519: sig.Ed, Mldsa65: sig.PQ}}}}
}

var emptyHash = []byte("\xe3\xb0\xc4\x42\x98\xfc\x1c\x14\x9a\xfb\xf4\xc8\x99\x6f\xb9\x24\x27\xae\x41\xe4\x64\x9b\x93\x4c\xa4\x95\x99\x1b\x78\x52\xb8\x55")

func TestHelloAttacks(t *testing.T) {
	each(t, nil, func(t *testing.T, h *hub, via string) {
		eu := h.cluster("eu", "DB_URL")
		h.put()
		id := h.team.ID()
		answer := func(m *pb.ClientMessage) *pb.ServerMessage {
			t.Helper()
			r := h.raw(t, via)
			ok(t, r.send(m))
			a, err := r.recv()
			ok(t, err)
			return a
		}
		good := hello(eu, h.url, via, id, time.Now(), nil)
		if answer(good).GetChanges() == nil {
			t.Fatal("the good hello was refused, so the cases below prove nothing")
		}
		other := map[string]string{remote.HTTPS: remote.GRPC, remote.GRPC: remote.Wire, remote.Wire: remote.HTTPS}[via]
		changed := proto.Clone(hello(eu, h.url, via, id, time.Now(), nil)).(*pb.ClientMessage)
		changed.GetHello().Statement = append(changed.GetHello().Statement, 0x50, 1) // asks for reports, after signing
		half := proto.Clone(hello(eu, h.url, via, id, time.Now(), nil)).(*pb.ClientMessage)
		half.GetHello().Signature.Mldsa65 = nil
		for name, m := range map[string]*pb.ClientMessage{
			"replay":                       good,
			"other transport":              hello(eu, h.url, other, id, time.Now(), nil),
			"other server":                 hello(eu, "https://other.example.com", via, id, time.Now(), nil),
			"old":                          hello(eu, h.url, via, id, time.Now().Add(-3*time.Minute), nil),
			"from the future":              hello(eu, h.url, via, id, time.Now().Add(3*time.Minute), nil),
			"changed after signing":        changed,
			"without the lattice part":     half,
			"someone else's name":          hello(eu, h.url, via, id, time.Now(), func(s *pb.HelloStatement) { s.Member = h.owner.id }),
			"a path as project":            hello(eu, h.url, via, id, time.Now(), func(s *pb.HelloStatement) { s.Project = "../../etc/passwd" }),
			"a nonce that breaks the file": hello(eu, h.url, via, id, time.Now(), func(s *pb.HelloStatement) { s.Nonce = "\n1 x                            " }),
			"an unknown version":           hello(eu, h.url, via, id, time.Now(), func(s *pb.HelloStatement) { s.Version = 2 }),
		} {
			a := answer(m)
			if a.GetError().GetCode() != pb.Error_CODE_REFUSED {
				t.Errorf("%s: %v", name, a)
			}
		}
		// No hello at all.
		a := answer(&pb.ClientMessage{Kind: &pb.ClientMessage_Report{Report: &pb.Report{}}})
		if a.GetError().GetCode() != pb.Error_CODE_INVALID {
			t.Errorf("a report before hello: %v", a)
		}
	})
}

// A member who opens more and more connections must not take the hub from others.
func TestSessionsAreLimited(t *testing.T) {
	each(t, nil, func(t *testing.T, h *hub, via string) {
		eu, us := h.cluster("eu", "DB_URL"), h.cluster("us", "DB_URL")
		h.put()
		var refused atomic.Int32
		var wg sync.WaitGroup
		hold, cancel := context.WithCancel(t.Context())
		for range 3 * sessionsPerMember {
			wg.Go(func() {
				c, err := h.as(eu, via).Open(hold, h.nothing())
				if err == nil {
					defer c.Close()
					if _, err = c.Recv(hold); err == nil {
						_, err = c.Recv(hold)
					}
				}
				if err != nil && hold.Err() == nil {
					refused.Add(1)
				}
			})
		}
		for end := time.Now().Add(20 * time.Second); refused.Load() < sessionsPerMember && time.Now().Before(end); {
			time.Sleep(50 * time.Millisecond) // a slow computer needs a while to connect them all
		}
		if n := refused.Load(); n < sessionsPerMember {
			t.Errorf("only %d of %d were refused", n, 3*sessionsPerMember)
		}
		c, err := h.as(us, via).Open(soon(t), h.nothing())
		ok(t, err)
		recv(t, c)
		c.Close()
		cancel()
		wg.Wait()
		// The places come back.
		deadline := time.Now().Add(5 * time.Second)
		for {
			h.s.open.mu.Lock()
			n := len(h.s.open.n)
			h.s.open.mu.Unlock()
			if n == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d places are still taken", n)
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
}

func TestWireReader(t *testing.T) {
	h := startHub(t, nil)
	eu := h.cluster("eu", "DB_URL")
	h.put()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(h.ca)
	addr := strings.TrimPrefix(h.connect[remote.Wire], "wire://")
	head := func(n uint32, kind byte) []byte { return append(binary.BigEndian.AppendUint32(nil, n), kind) }
	for name, c := range map[string]struct {
		send []byte
		want pb.Error_Code
	}{
		"4 GB announced":       {head(1<<32-1, 1), pb.Error_CODE_INVALID},
		"unknown type":         {head(0, 99), pb.Error_CODE_INVALID},
		"a server's message":   {head(10, 2), pb.Error_CODE_INVALID},
		"a ping with content":  {head(1, 4), pb.Error_CODE_INVALID},
		"noise in the content": {append(head(8, 1), "\xff\xff\xff\xff\xff\xff\xff\xff"...), pb.Error_CODE_INVALID},
		"an empty hello":       {head(0, 1), pb.Error_CODE_REFUSED},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, NextProtos: []string{remote.ALPN}})
			ok(t, err)
			defer x.Close()
			x.SetDeadline(time.Now().Add(5 * time.Second))
			x.Write(c.send)
			m, err := remote.ReadServer(bufio.NewReader(x))
			ok(t, err)
			if m.GetError().GetCode() != c.want {
				t.Errorf("%v", m)
			}
			if _, err := x.Read(make([]byte, 1)); err == nil {
				t.Error("still open")
			}
		})
	}
	// Someone who connects and says nothing, or one byte at a time.
	t.Run("silent and slow", func(t *testing.T) {
		t.Parallel()
		both := func(slow bool) {
			x, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, NextProtos: []string{remote.ALPN}})
			ok(t, err)
			defer x.Close()
			if slow {
				go func() {
					for _, b := range append(head(60000, 1), make([]byte, 100)...) {
						x.Write([]byte{b})
						time.Sleep(200 * time.Millisecond)
					}
				}()
			}
			began := time.Now()
			x.SetReadDeadline(began.Add(helloWithin + 5*time.Second))
			io.Copy(io.Discard, x)
			if d := time.Since(began); d > helloWithin+3*time.Second {
				t.Errorf("slow=%v: held for %s", slow, d)
			}
		}
		var wg sync.WaitGroup
		wg.Go(func() { both(false) })
		wg.Go(func() { both(true) })
		wg.Wait()
	})
	// Without ML-KEM, or as another protocol, there is no connection.
	if x, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, NextProtos: []string{remote.ALPN}, CurvePreferences: []tls.CurveID{tls.X25519}}); err == nil {
		x.Close()
		t.Error("connected without ML-KEM")
	}
	if x, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, NextProtos: []string{"h2"}}); err == nil {
		x.Close()
		t.Error("spoke another protocol")
	}
	_ = eu
}

// The hub must survive messages that are too large, over gRPC as well.
func TestLargeReport(t *testing.T) {
	each(t, nil, func(t *testing.T, h *hub, via string) {
		eu := h.cluster("eu", "DB_URL")
		h.put()
		c, err := h.as(eu, via).Open(soon(t), h.nothing())
		ok(t, err)
		defer c.Close()
		recv(t, c)
		r, err := remote.SignReport(eu.Private, &pb.ReportStatement{Project: h.team.ID(), Time: 1,
			Targets: []*pb.TargetStatus{{Detail: strings.Repeat("x", 2*remote.MaxReport)}}})
		ok(t, err)
		c.Report(soon(t), r)
		if _, err := c.Recv(soon(t)); err == nil {
			t.Error("accepted")
		}
		if es, _ := os.ReadDir(filepath.Join(h.dir, "reports", h.team.ID())); len(es) != 0 {
			t.Error("stored")
		}
		again, err := h.as(eu, via).Open(soon(t), h.nothing())
		ok(t, err)
		defer again.Close()
		recv(t, again)
	})
}

// A hub that stops ends its long polls at once, and lets a push finish.
func TestStopsCleanly(t *testing.T) {
	h := startHub(t, nil)
	eu := h.cluster("eu", "DB_URL")
	h.put()
	c, err := h.as(eu, remote.HTTPS).Open(soon(t), h.nothing())
	ok(t, err)
	recv(t, c)
	waiting := make(chan error, 1)
	go func() { _, err := c.Recv(soon(t)); waiting <- err }()
	time.Sleep(200 * time.Millisecond)
	began := time.Now()
	h.stop()
	if d := time.Since(began); d > 3*time.Second {
		t.Errorf("stopping took %s", d)
	}
	if err := <-waiting; !errors.Is(err, remote.ErrUnreachable) {
		t.Errorf("want something to try again, got %v", err)
	}
}
