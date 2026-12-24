// Command onceenv-server stores signed, encrypted team files for deployed apps.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/Abhishek-Punhani/onceenv/internal/server"
)

// Version is set at release time with -ldflags.
var Version = "dev"

func main() {
	path := flag.String("config", "/etc/onceenv-server.toml", "configuration file")
	check := flag.Bool("check", false, "check the configuration and stop")
	version := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *version {
		fmt.Println("onceenv-server", Version)
		return
	}
	c, err := server.LoadConfig(*path)
	if err != nil {
		log.Fatalf("%s: %v", *path, err)
	}
	if *check {
		fmt.Println("ok")
		return
	}
	s, err := server.New(c)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	serve := []struct {
		name, addr string
		run        func(context.Context, net.Listener) error
	}{{"https", c.Listen, s.Serve}, {"grpc", c.GRPCListen, s.ServeGRPC}, {"wire", c.WireListen, s.ServeWire}}
	ended := make(chan error, len(serve))
	running := 0
	for _, x := range serve {
		if x.addr == "" {
			continue
		}
		ln, err := net.Listen("tcp", x.addr)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("onceenv-server %s: %s on %s for %s", Version, x.name, ln.Addr(), c.PublicURL)
		running++
		go func() {
			err := x.run(ctx, ln)
			if err != nil {
				err = fmt.Errorf("%s: %w", x.name, err)
			}
			ended <- err
		}()
	}
	failed := false
	for range running {
		if err := <-ended; err != nil { // one that stopped is easier to notice if all stop
			log.Print(err)
			failed = true
		}
		stop()
	}
	if err := s.Close(); err != nil {
		log.Print(err)
	}
	if failed {
		os.Exit(1)
	}
}
