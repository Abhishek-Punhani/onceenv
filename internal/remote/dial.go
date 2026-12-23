package remote

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/pb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
)

func tlsConfig(ca []byte) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS13}
	if ca == nil {
		f := os.Getenv(EnvCAFile)
		if f == "" {
			return c, nil
		}
		var err error
		if ca, err = os.ReadFile(f); err != nil {
			return nil, err
		}
	}
	c.RootCAs = x509.NewCertPool()
	if !c.RootCAs.AppendCertsFromPEM(ca) {
		return nil, errors.New("the hub's CA holds no certificate")
	}
	return c, nil
}

// transport returns an HTTP transport for a server address.
func transport(server string, ca []byte, answerWithin time.Duration) (*http.Transport, error) {
	c, err := tlsConfig(ca)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	t := &http.Transport{Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 5 * time.Second,
		ResponseHeaderTimeout: answerWithin, ForceAttemptHTTP2: true, DisableKeepAlives: true, TLSClientConfig: c}
	if strings.HasPrefix(server, "http://") {
		// "localhost" is only a name. Check where it leads before sending anything.
		t.Proxy = nil
		d.Control = func(_, addr string, _ syscall.RawConn) error {
			if h, _, err := net.SplitHostPort(addr); err != nil || !net.ParseIP(h).IsLoopback() {
				return errors.New("plain http works only for this computer")
			}
			return nil
		}
	}
	t.DialContext = d.DialContext
	return t, nil
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// hybridTLS is for our own two transports: both ends are ours, so there is no
// need to allow a key exchange without ML-KEM.
func hybridTLS(ca []byte) (*tls.Config, error) {
	c, err := tlsConfig(ca)
	if err == nil {
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	return c, err
}

func down(err error) error { return fmt.Errorf("%w: %v", ErrUnreachable, err) }

// --- HTTPS: ask, and the hub waits before it answers "nothing new".

const waitSeconds = 20

type pollConn struct {
	hub     *Hub
	have    Have
	http    *http.Client
	reports []*pb.Report
	asked   bool
	seen    map[string]int64
	due     time.Time // see pace
}

func (h *Hub) openHTTPS(have Have) (Conn, error) {
	t, err := transport(h.Server, h.CA, (waitSeconds+15)*time.Second)
	if err != nil {
		return nil, err
	}
	return &pollConn{hub: h, have: have, seen: map[string]int64{}, http: &http.Client{Transport: t, CheckRedirect: noRedirect}}, nil
}

func (c *pollConn) Report(_ context.Context, r *pb.Report) error {
	c.reports = append(c.reports, r)
	return nil
}

func (c *pollConn) Close() error { return nil }

func (c *pollConn) Recv(ctx context.Context) (*pb.Changes, error) {
	for {
		ch, err := c.poll(ctx)
		if err != nil {
			return nil, err
		}
		c.reports = nil
		first := !c.asked
		c.asked = true
		if first || len(ch.Entries) > 0 || len(ch.Reports) > 0 {
			c.have.Seq, c.have.Hash = int(ch.Head), ch.HeadHash
			for _, r := range ch.Reports { // only a hint for the hub: the caller verifies them
				st := &pb.ReportStatement{}
				if proto.Unmarshal(r.Statement, st) == nil {
					c.seen[r.Member] = st.Time
				}
			}
			return ch, nil
		}
	}
}

// pace allows a few quick questions and then one a second, or a hub that always
// answers at once would keep this program, and what it does with answers, busy.
func (c *pollConn) pace(ctx context.Context) error {
	now := time.Now()
	if early := now.Add(-5 * time.Second); c.due.Before(early) {
		c.due = early
	}
	due := c.due.Add(time.Second)
	select {
	case <-time.After(due.Sub(now)):
		c.due = due // only now: a question that is given up before it is sent costs nothing
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *pollConn) poll(ctx context.Context) (*pb.Changes, error) {
	if err := c.pace(ctx); err != nil {
		return nil, err
	}
	hello, err := c.hub.hello(ctx, HTTPS, c.have)
	if err != nil {
		return nil, err
	}
	p := &pb.Poll{Hello: hello, Reports: c.reports, SeenReports: c.seen}
	if c.asked {
		p.WaitSeconds = waitSeconds
	}
	b, err := packPoll(p)
	if err != nil {
		return nil, err
	}
	r, err := http.NewRequestWithContext(ctx, "POST", c.hub.Server+"/v2/sync", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/x-protobuf")
	res, err := c.http.Do(r)
	if err != nil {
		return nil, down(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		if res.StatusCode == 409 {
			return nil, ErrBehind
		}
		_, err := statusError(res, c.hub.Server)
		return nil, err
	}
	b, err = io.ReadAll(io.LimitReader(res.Body, MaxFile+1))
	if err != nil {
		return nil, down(err)
	}
	if len(b) > MaxFile {
		return nil, errors.New("the server's answer is too large")
	}
	ch := &pb.Changes{}
	return ch, decode(b, ch)
}

// --- gRPC and the wire protocol: one stream that stays open.

// pipe is what the two have in common.
type pipe interface {
	Send(*pb.ClientMessage) error
	Recv() (*pb.ServerMessage, error)
}

type streamConn struct {
	pipe  pipe
	close func()
	in    chan *pb.Changes
	done  chan struct{} // closed when the reader stops, after err is set
	err   error
	send  sync.Mutex
}

func newStream(p pipe, closeAll func()) *streamConn {
	c := &streamConn{pipe: p, close: sync.OnceFunc(closeAll), in: make(chan *pb.Changes), done: make(chan struct{})}
	quit := make(chan struct{})
	inner := c.close
	c.close = sync.OnceFunc(func() { close(quit); inner() })
	go func() {
		defer close(c.done)
		silent := time.AfterFunc(Silent, c.close)
		defer silent.Stop()
		for {
			m, err := p.Recv()
			if err != nil {
				c.err = down(err)
				if errors.Is(err, ErrFrame) {
					c.err = err
				}
				return
			}
			silent.Reset(Silent)
			switch k := m.Kind.(type) {
			case *pb.ServerMessage_Changes:
				silent.Stop() // the caller may take its time with this one
				select {
				case c.in <- k.Changes:
				case <-quit:
					c.err = down(net.ErrClosed)
					return
				}
				silent.Reset(Silent)
			case *pb.ServerMessage_Ping:
				if err := c.write(&pb.ClientMessage{Kind: &pb.ClientMessage_Ping{Ping: &pb.Ping{}}}); err != nil {
					c.err = down(err)
					return
				}
			case *pb.ServerMessage_Error:
				c.err = fromError(k.Error)
				return
			}
		}
	}()
	return c
}

func (c *streamConn) write(m *pb.ClientMessage) error {
	c.send.Lock()
	defer c.send.Unlock()
	return c.pipe.Send(m)
}

func (c *streamConn) Recv(ctx context.Context) (*pb.Changes, error) {
	select {
	case ch := <-c.in:
		return ch, nil
	case <-c.done:
		return nil, c.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *streamConn) Report(_ context.Context, r *pb.Report) error {
	if err := c.write(&pb.ClientMessage{Kind: &pb.ClientMessage_Report{Report: r}}); err != nil {
		return down(err)
	}
	return nil
}

func (c *streamConn) Close() error { c.close(); <-c.done; return nil }

func (h *Hub) openGRPC(ctx context.Context, addr string, have Have) (Conn, error) {
	cfg, err := hybridTLS(h.CA)
	if err != nil {
		return nil, err
	}
	hello, err := h.hello(ctx, GRPC, have)
	if err != nil {
		return nil, err
	}
	cc, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)), grpc.WithDisableServiceConfig(),
		grpc.WithConnectParams(grpc.ConnectParams{MinConnectTimeout: 10 * time.Second, Backoff: backoff.DefaultConfig}),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(MaxFile)))
	if err != nil {
		return nil, err
	}
	// The stream outlives ctx, which is only for connecting.
	sctx, cancel := context.WithCancel(context.Background())
	stop := context.AfterFunc(ctx, cancel)
	st, err := pb.NewHubClient(cc).Sync(sctx)
	if err == nil {
		err = st.Send(&pb.ClientMessage{Kind: &pb.ClientMessage_Hello{Hello: hello}})
	}
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		cancel()
		cc.Close()
		return nil, down(err)
	}
	return newStream(st, func() { cancel(); cc.Close() }), nil
}

type wirePipe struct {
	c net.Conn
	r *bufio.Reader
}

func (p *wirePipe) Recv() (*pb.ServerMessage, error) { return ReadServer(p.r) }

func (p *wirePipe) Send(m *pb.ClientMessage) error {
	p.c.SetWriteDeadline(time.Now().Add(30 * time.Second))
	return WriteClient(p.c, m)
}

func (h *Hub) openWire(ctx context.Context, addr string, have Have) (Conn, error) {
	cfg, err := hybridTLS(h.CA)
	if err != nil {
		return nil, err
	}
	cfg.NextProtos = []string{ALPN}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := (&tls.Dialer{Config: cfg}).DialContext(dctx, "tcp", addr)
	if err != nil {
		return nil, down(err)
	}
	hello, err := h.hello(ctx, Wire, have) // after connecting, so that its time is fresh
	if err == nil && c.(*tls.Conn).ConnectionState().NegotiatedProtocol != ALPN {
		err = fmt.Errorf("%s does not speak the onceenv protocol", addr)
	}
	p := &wirePipe{c, bufio.NewReader(c)}
	if err == nil {
		if err = p.Send(&pb.ClientMessage{Kind: &pb.ClientMessage_Hello{Hello: hello}}); err != nil {
			err = down(err)
		}
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return newStream(p, func() { c.Close() }), nil
}
