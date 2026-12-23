// Package netguard refuses connections to addresses a remote party must not reach
// through us: cloud metadata always, private networks unless allowed.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

var special = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
		"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16", "fec0::/10",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// metadata services hand out cloud credentials, so no policy can allow them.
func isMetadata(a netip.Addr) bool {
	return a.IsLinkLocalUnicast() || a == netip.MustParseAddr("fd00:ec2::254") || a == netip.MustParseAddr("100.100.100.200")
}

// CheckAddr reports whether an address may be connected to.
func CheckAddr(a netip.Addr, allowPrivate bool) error {
	a = a.Unmap()
	if isMetadata(a) || a.IsMulticast() || a.IsUnspecified() {
		return fmt.Errorf("refusing to connect to %s", a)
	}
	if allowPrivate {
		return nil
	}
	bad := a.IsLoopback() || a.IsPrivate()
	for _, p := range special {
		bad = bad || p.Contains(a)
	}
	if bad {
		return fmt.Errorf("refusing to connect to the non-public address %s", a)
	}
	return nil
}

// Dial returns a dial function that checks the address the kernel is about to connect to. Checking
// there, after DNS, means a name that changes between lookup and connect
// (DNS rebinding) gains nothing.
func Dial(allowPrivate bool) func(context.Context, string, string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 15 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return errors.New("refusing to connect to an unparsable address")
		}
		return CheckAddr(ap.Addr(), allowPrivate)
	}}
	return d.DialContext
}
