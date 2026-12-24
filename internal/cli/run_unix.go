//go:build !windows

package cli

import (
	"os"
	"os/exec"
	"syscall"
)

var forwarded = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2}

// replaceProcess turns this process into the command, so signals, job control
// and exit codes work as if onceenv were not there, and no copy of the vault
// stays in memory next to the child.
func replaceProcess(x *ctx, bin string, argv, env []string) error {
	if _, ok := x.out.(*os.File); !ok { // called from a test
		return spawn(x, bin, argv, env)
	}
	return syscall.Exec(bin, argv, env)
}

func exitCode(e *exec.ExitError) int {
	if ws, ok := e.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return e.ExitCode()
}

func ownSession() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }
