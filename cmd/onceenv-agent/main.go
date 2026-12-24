// Command onceenv-agent keeps the Kubernetes Secrets of one cluster in step with
// a onceenv hub. Install it with `onceenv cluster add`.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Abhishek-Punhani/onceenv/internal/agent"
)

// Version is set at release time with -ldflags.
var Version = "dev"

func main() {
	version := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *version {
		fmt.Println("onceenv-agent", Version)
		return
	}
	k, err := agent.InCluster()
	if err != nil {
		log.Fatal(err)
	}
	ns := os.Getenv("POD_NAMESPACE")
	if ns == "" {
		b, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
		if err != nil {
			log.Fatal(err)
		}
		ns = strings.TrimSpace(string(b))
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	a := &agent.Agent{Kube: k, Namespace: ns, Version: Version, Log: log.New(os.Stderr, "", log.LstdFlags|log.LUTC)}
	log.Printf("onceenv-agent %s", Version)
	if err := a.Run(ctx); err != nil {
		log.Fatal(err)
	}
}
