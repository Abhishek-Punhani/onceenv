package cli

import (
	"os"
	"os/exec"
	"syscall"
)

var forwarded = []os.Signal{os.Interrupt}

func replaceProcess(x *ctx, bin string, argv, env []string) error { return spawn(x, bin, argv, env) }

func exitCode(e *exec.ExitError) int { return e.ExitCode() }

func ownSession() *syscall.SysProcAttr { return nil }
