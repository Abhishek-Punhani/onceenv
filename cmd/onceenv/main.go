// Command onceenv is a local-first secrets manager for developers.
package main

import (
	"os"

	"github.com/Abhishek-Punhani/onceenv/internal/cli"
)

func main() { os.Exit(cli.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }
