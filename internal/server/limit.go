package server

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/fsx"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
)

// limiter is a set of token buckets.
type limiter struct {
	mu sync.Mutex
	m  map[string]*bucket
}

type bucket struct {
	left float64
	at   time.Time
}

const maxBuckets = 100_000

func (l *limiter) allow(who string, perMin int) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.m[who]
	if b == nil {
		if len(l.m) >= maxBuckets {
			for k, o := range l.m { // forget the idle ones, or any if none is
				if now.Sub(o.at) > time.Minute {
					delete(l.m, k)
				}
			}
			if len(l.m) >= maxBuckets*9/10 {
				for k := range l.m { // a tenth at once, or every new address would cost a full pass
					if len(l.m) < maxBuckets*9/10 {
						break
					}
					delete(l.m, k)
				}
			}
		}
		b = &bucket{left: float64(perMin), at: now}
		l.m[who] = b
	}
	b.left = min(float64(perMin), b.left+now.Sub(b.at).Minutes()*float64(perMin))
	b.at = now
	if b.left < 1 {
		return false
	}
	b.left--
	return true
}

// gate counts what is going on right now, by name.
type gate struct { // of things, or of bytes
	mu sync.Mutex
	n  map[string]int
}

func (g *gate) enter(who string, limit int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.n[who] >= limit {
		return false
	}
	g.n[who]++
	return true
}

// add takes amount of a limit. One that is larger than the whole limit passes when
// nothing else is there.
func (g *gate) add(who string, amount, limit int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if n := g.n[who]; n > 0 && n+amount > limit {
		return false
	}
	g.n[who] += amount
	return true
}

func (g *gate) sub(who string, amount int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.n[who] -= amount; g.n[who] <= 0 {
		delete(g.n, who)
	}
}

func (g *gate) leave(who []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, w := range who {
		if g.n[w]--; g.n[w] <= 0 {
			delete(g.n, w)
		}
	}
}

const (
	connsPerIP = 128
	connsAll   = 4096
)

// limitListener limits open connections, which cost something before the first
// request. A listed proxy brings the connections of many people, so only the
// total applies to it.
type limitListener struct {
	net.Listener
	open    gate
	trusted func(netip.Addr) bool
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if !l.open.enter("all", connsAll) {
			c.Close()
			continue
		}
		held := []string{"all"}
		if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil && !l.trusted(ap.Addr().Unmap()) {
			full := false
			for _, g := range groups(ap.Addr().Unmap().WithZone("")) {
				if full = !l.open.enter(g.name, g.times*connsPerIP); full {
					break
				}
				held = append(held, g.name)
			}
			if full {
				l.open.leave(held)
				c.Close()
				continue
			}
		}
		return &limitedConn{Conn: c, leave: sync.OnceFunc(func() { l.open.leave(held) })}, nil
	}
}

type limitedConn struct {
	net.Conn
	leave func()
}

func (c *limitedConn) Close() error {
	defer c.leave()
	return c.Conn.Close()
}

// nonces remembers every accepted request until its time is too old anyway. The
// file keeps that memory over a restart.
type nonces struct {
	mu    sync.Mutex
	path  string
	f     *os.File
	seen  map[string]int64 // member and nonce -> request time
	clean time.Time        // of the last compact
}

func openNonces(path string) (*nonces, error) {
	n := &nonces{path: path, seen: map[string]int64{}}
	if f, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var t int64
			var k string
			if c, _ := fmt.Sscan(sc.Text(), &t, &k); c == 2 {
				n.seen[k] = t
			}
		}
		f.Close()
	}
	return n, n.compact()
}

func (n *nonces) compact() error {
	var sb strings.Builder
	old := time.Now().Add(-2 * remote.Window).Unix()
	for k, t := range n.seen {
		if t < old {
			delete(n.seen, k)
		} else {
			fmt.Fprintf(&sb, "%d %s\n", t, k)
		}
	}
	if n.f != nil {
		n.f.Close()
	}
	err := fsx.WriteAtomic(n.path, []byte(sb.String()), 0o600)
	if err != nil {
		return err
	}
	if n.f, err = os.OpenFile(n.path, os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		n.clean = time.Now()
	}
	return err
}

// use records a nonce, and reports false if it was used before or cannot be
// recorded.
func (n *nonces) use(id, nonce string, t time.Time) bool {
	k := id + ":" + nonce
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.seen[k]; ok {
		return false
	}
	if time.Since(n.clean) > 2*remote.Window && n.compact() != nil {
		return false
	}
	if len(n.seen) >= 1_000_000 {
		return false
	}
	// The line break comes first, so that half a line from a full disk or a crash
	// cannot spoil the line after it.
	if _, err := fmt.Fprintf(n.f, "\n%d %s\n", t.Unix(), k); err != nil {
		return false
	}
	n.seen[k] = t.Unix()
	return true
}

func (c *Config) trusted(a netip.Addr) bool {
	return slices.ContainsFunc(c.proxies, func(p netip.Prefix) bool { return p.Contains(a) })
}

// clientIP returns the address to count requests by. X-Forwarded-For is read
// from the right, and only past proxies that the operator listed: the client
// writes the left side itself.
func (c *Config) clientIP(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	ip := ap.Addr().Unmap()
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && c.trusted(ip); i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		ip = a.Unmap()
	}
	return ip.WithZone("")
}

// addrGroup is a set of addresses that one customer can have. It gets times the
// limit of a single address.
type addrGroup struct {
	name  string
	times int
}

// groups returns what an address counts for. With IPv6 a line gets at least a /64,
// and often a /48, which has 65536 of them.
func groups(ip netip.Addr) []addrGroup {
	if !ip.Is6() {
		return []addrGroup{{ip.String(), 1}}
	}
	line, _ := ip.Prefix(64)
	site, _ := ip.Prefix(48)
	return []addrGroup{{line.String(), 1}, {site.String(), 2}}
}

func (s *Server) allowIP(ip netip.Addr) bool {
	for _, g := range groups(ip) {
		if !s.ips.allow(g.name, g.times*s.cfg.Limits.IPRequestsPerMin) {
			return false
		}
	}
	return true
}

func (s *Server) holdIP(e *Event, what string, ip netip.Addr, limit int) error {
	for _, g := range groups(ip) {
		if err := s.hold(e, what+" "+g.name, g.times*limit); err != nil {
			return err
		}
	}
	return nil
}
