package server

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/pb"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
	"google.golang.org/protobuf/proto"
)

// Attacks on the part that serves clusters, from the review of 25 December 2026.

// Clusters of one project ask for everything and do not read the answer.
func TestUnreadSyncsDoNotFillMemory(t *testing.T) {
	h := startHub(t, nil)
	ok(t, h.team.Put(h.owner.Private, "BIG", strings.Repeat("FAKE", 550_000), false))
	var cs []who
	for i := range 10 {
		cs = append(cs, h.cluster(fmt.Sprint("c", i), "BIG"))
	}
	h.put()
	heap := func() int64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return int64(m.HeapInuse >> 20)
	}
	before := heap()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(h.ca)
	for i := range 4 * len(cs) {
		c, err := net.Dial("tcp", strings.TrimPrefix(h.connect[remote.Wire], "wire://"))
		ok(t, err)
		defer c.Close()
		c.(*net.TCPConn).SetReadBuffer(4096)
		x := tls.Client(c, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", NextProtos: []string{remote.ALPN}})
		ok(t, remote.WriteClient(x, hello(cs[i%len(cs)], h.url, remote.Wire, h.team.ID(), time.Now(), nil)))
	}
	time.Sleep(2 * time.Second)
	grown := heap() - before
	t.Logf("40 unread answers: %d MB more memory", grown)
	if grown > 40 {
		t.Errorf("one project made the hub keep %d MB", grown)
	}
}

// Whoever has one IPv6 line has thousands of /64 networks.
func TestOneIPv6CustomerCannotTakeAllPlaces(t *testing.T) {
	h := startHub(t, nil)
	n := 0
	for i := range 200 {
		ip := netip.MustParseAddr(fmt.Sprintf("2001:db8:1:%x::1", i))
		for range sessionsPerIP {
			e := &Event{}
			if h.s.begin(e, ip) == nil {
				n++
			} else {
				h.s.open.leave(e.held) // as every caller does
			}
		}
	}
	t.Logf("one customer holds %d places", n)
	for _, a := range []string{"192.0.2.1", "2001:db8:2::1"} {
		if err := h.s.begin(&Event{}, netip.MustParseAddr(a)); err != nil {
			t.Errorf("a cluster at %s: %v", a, err)
		}
	}
}

// Nobody may send more than a Hello before it is accepted.
func TestStrangersSendOnlyAHello(t *testing.T) {
	h := startHub(t, nil)
	h.put()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(h.ca)
	t.Run("wire", func(t *testing.T) {
		x, err := tls.Dial("tcp", strings.TrimPrefix(h.connect[remote.Wire], "wire://"), &tls.Config{RootCAs: pool, NextProtos: []string{remote.ALPN}})
		ok(t, err)
		defer x.Close()
		x.SetDeadline(time.Now().Add(3 * time.Second))
		x.Write(append(binary.BigEndian.AppendUint32(nil, 400_000), 3))
		m, err := remote.ReadServer(bufio.NewReader(x))
		if err != nil || m.GetError().GetCode() != pb.Error_CODE_INVALID {
			t.Errorf("the hub waits for a stranger's 400 KB: %v %v", m, err)
		}
	})
	t.Run("https", func(t *testing.T) {
		x, err := tls.Dial("tcp", strings.TrimPrefix(h.url, "https://"), &tls.Config{RootCAs: pool})
		ok(t, err)
		defer x.Close()
		x.SetDeadline(time.Now().Add(3 * time.Second))
		b, err := proto.Marshal(&pb.Poll{Hello: hello(mk(t, "Eve"), h.url, remote.HTTPS, h.team.ID(), time.Now(), nil).GetHello()})
		ok(t, err)
		fmt.Fprintf(x, "POST /v2/sync HTTP/1.1\r\nHost: x\r\nContent-Length: 500000\r\n\r\n%s", b)
		l, err := bufio.NewReader(x).ReadString('\n')
		if !strings.Contains(l, "403") {
			t.Errorf("the hub waits for a stranger's 500 KB: %q %v", l, err)
		}
	})
}

// A report from the future must not hide all later ones.
func TestReportFromTheFuture(t *testing.T) {
	h := startHub(t, nil)
	eu := h.cluster("eu", "DB_URL")
	h.put()
	c := &session{project: h.team.ID(), member: eu.id}
	send := func(at time.Time) {
		r, err := remote.SignReport(eu.Private, &pb.ReportStatement{Project: h.team.ID(), Time: at.UnixMilli()})
		ok(t, err)
		ok(t, h.s.report(c, r))
	}
	send(time.Now().Add(365 * 24 * time.Hour))
	now := time.Now()
	send(now)
	got := h.s.reports.since(h.team.ID(), h.team, map[string]int64{})
	if len(got) != 1 {
		t.Fatalf("%d reports", len(got))
	}
	st, err := remote.ReadReport(got[0], h.team.ID(), eu.pub)
	ok(t, err)
	if st.Time != now.UnixMilli() {
		t.Error("the report from the future is still shown")
	}
}

// Reports stay in memory, and all go into one answer to a person.
func TestReportsOfOneProjectAreBounded(t *testing.T) {
	x := reports{dir: t.TempDir(), m: map[string]map[string]kept{}}
	id := func() string { b := make([]byte, 32); rand.Read(b); return hex.EncodeToString(b) }
	p, small := id(), id()
	ok(t, x.put(p, small, &pb.Report{Member: small, Statement: make([]byte, 100)}, 1))
	for range 100 {
		m := id()
		ok(t, x.put(p, m, &pb.Report{Member: m, Statement: make([]byte, 500_000)}, 1))
	}
	n := 0
	for _, k := range x.load(p) {
		n += proto.Size(k.r)
	}
	t.Logf("%d MB of reports", n>>20)
	if n > remote.MaxFile/2 {
		t.Error("too much for one answer")
	}
	if x.load(p)[small].r == nil {
		t.Error("large reports pushed out a small one")
	}
}

// A key that is deleted and made again starts at version 1 again. A program that
// follows changes must still get the new value.
func TestFollowSeesAKeyMadeAgain(t *testing.T) {
	h := startHub(t, nil)
	_, tk := h.machine("api", nil, "DB_URL")
	h.put()
	t.Setenv(remote.EnvCAFile, h.s.cfg.TLSCert)
	got := make(chan string, 4)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	go remote.Follow(ctx, tk, remote.Options{}, func(r *remote.Result) error {
		v, err := r.Values()
		got <- v["DB_URL"]
		return err
	})
	if v := <-got; v != dbValue {
		t.Fatal(v)
	}
	ok(t, h.team.Delete(h.owner.Private, "DB_URL"))
	ok(t, h.team.Put(h.owner.Private, "DB_URL", "FAKE-made-again", false))
	h.put()
	select {
	case v := <-got:
		if v != "FAKE-made-again" {
			t.Error(v)
		}
	case <-time.After(3 * time.Second):
		t.Error("the program keeps the deleted value")
	}
}
