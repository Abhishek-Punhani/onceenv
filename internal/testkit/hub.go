// Package testkit has a real hub and a small Kubernetes API for tests.
package testkit

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
	"github.com/Abhishek-Punhani/onceenv/internal/server"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
)

// Ways are the three connections.
var Ways = []string{remote.HTTPS, remote.GRPC, remote.Wire}

// Hub is a onceenv-server that listens in all three ways.
type Hub struct {
	URL     string
	CA      []byte
	CAFile  string
	Dir     string
	Connect map[string]string

	t     testing.TB
	cfg   *server.Config
	addrs [3]string
	stop  func()
}

func ok(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Start runs a hub where the given fingerprint may create projects.
func Start(t testing.TB, owner string) *Hub {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ok(t, err)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, k.Public(), k)
	ok(t, err)
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	ok(t, err)
	d := t.TempDir()
	h := &Hub{t: t, Dir: t.TempDir(), CAFile: filepath.Join(d, "tls.crt"), CA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
	key := filepath.Join(d, "tls.key")
	ok(t, os.WriteFile(h.CAFile, h.CA, 0o600))
	ok(t, os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600))
	for i := range h.addrs {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		ok(t, err)
		h.addrs[i] = l.Addr().String()
		l.Close()
	}
	h.URL = "https://" + h.addrs[0]
	h.Connect = map[string]string{remote.HTTPS: "https", remote.GRPC: "grpc://" + h.addrs[1], remote.Wire: "wire://" + h.addrs[2]}
	h.cfg = &server.Config{PublicURL: h.URL, DataDir: h.Dir, TLSCert: h.CAFile, TLSKey: key, Owners: []string{owner}, GRPCListen: h.addrs[1], WireListen: h.addrs[2],
		Limits: server.Limits{RequestsPerMin: 6000, IPRequestsPerMin: 60000}}
	h.Up()
	t.Cleanup(func() { h.Down() })
	return h
}

// Up starts it, or starts it again with the same data.
func (h *Hub) Up() {
	h.t.Helper()
	s, err := server.New(h.cfg)
	ok(h.t, err)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for i, run := range []func(context.Context, net.Listener) error{s.Serve, s.ServeGRPC, s.ServeWire} {
		var l net.Listener
		for range 50 {
			if l, err = net.Listen("tcp", h.addrs[i]); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		ok(h.t, err)
		wg.Go(func() {
			if err := run(ctx, l); err != nil {
				h.t.Error(err)
			}
		})
	}
	h.stop = sync.OnceFunc(func() { cancel(); wg.Wait(); s.Close() })
}

// Down stops it.
func (h *Hub) Down() { h.stop() }

// Push stores a team's file, as its owner would.
func (h *Hub) Push(t testing.TB, by *identity.Private, tm *team.Team, create bool) {
	t.Helper()
	c := &remote.Client{Server: h.URL, Key: by, CA: h.CA}
	if create {
		ok(t, c.Create(t.Context(), tm.Bytes()))
		return
	}
	ok(t, c.Put(t.Context(), tm.ID(), tm.Bytes()))
}
