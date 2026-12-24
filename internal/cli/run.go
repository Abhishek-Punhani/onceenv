package cli

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"

	"github.com/Abhishek-Punhani/onceenv/internal/app"
	"github.com/Abhishek-Punhani/onceenv/internal/project"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
)

// stripped lists variables that must not reach a child process.
func stripped(name string) bool {
	switch strings.ToUpper(name) { // Windows ignores case
	case "ONCEENV_PASSPHRASE", "ONCEENV_PASSPHRASE_FILE", remote.EnvToken, remote.EnvTokenFile, remote.EnvOIDCFile, remote.EnvCAFile, remote.EnvConnect:
		return true
	}
	return false
}

func childEnv(add ...map[string]string) []string {
	set := map[string]string{}
	for _, m := range add {
		for k, v := range m {
			set[k] = v
		}
	}
	var out []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if _, ok := set[k]; !ok && !stripped(k) {
			out = append(out, kv)
		}
	}
	for k, v := range set {
		out = append(out, k+"="+v)
	}
	return out
}

// values resolves a scope for use, and asks for what has not been allowed yet.
func (x *ctx) values(c *project.Config, svc string) (*app.Env, *team.Team, error) {
	t, err := x.app.Team(c)
	if err != nil {
		return nil, nil, err
	}
	e, err := x.app.Resolve(c, t, svc)
	if err != nil {
		return nil, nil, err
	}
	if len(e.Pending) > 0 {
		if !isTTY(x.in) {
			return nil, nil, fmt.Errorf("%s asks for %s, which you have not allowed for this directory. Check that you trust its code, then run: onceenv allow",
				c.Root, strings.Join(e.Pending, ", "))
		}
		if err := cmdAllow(x, nil); err != nil {
			return nil, nil, err
		}
		if e, err = x.app.Resolve(c, t, svc); err != nil {
			return nil, nil, err
		}
	}
	if len(e.Missing) > 0 {
		if t != nil {
			for _, k := range e.Missing {
				if _, ok := t.State.Secrets[k]; ok {
					return nil, nil, fmt.Errorf("no value for %s. The team has one, but your role does not include it: ask the owner for access, or set your own with: onceenv set %s", k, k)
				}
			}
		}
		return nil, nil, fmt.Errorf("no value for %s. Set it with: onceenv set %s   (add --project to set it for %s only)",
			strings.Join(e.Missing, ", "), e.Missing[0], c.Project)
	}
	if len(e.Errs) > 0 {
		return nil, nil, errors.Join(e.Errs...)
	}
	return e, t, nil
}

func cmdRun(x *ctx, args []string) error {
	var svc string
	var fromServer bool
	var r remoteFlags
	pos, err := x.flags("run", args, func(f *flag.FlagSet) {
		f.StringVar(&svc, "service", "", "run as one service")
		f.BoolVar(&fromServer, "remote", false, "take the values from the server, with the machine token in "+remote.EnvTokenFile+" or "+remote.EnvToken)
		r.add(f)
	})
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errUsage
	}
	if fromServer {
		bin, err := exec.LookPath(pos[0]) // before asking the server for anything
		if err != nil {
			return err
		}
		r.service = svc
		v, err := x.remoteEnv(&r)
		if err != nil {
			return err
		}
		return replaceProcess(x, bin, pos, childEnv(v))
	}
	c, err := x.both()
	if err != nil {
		return err
	}
	svc = service(c, svc)
	e, t, err := x.values(c, svc)
	if err != nil {
		return err
	}
	bin, err := exec.LookPath(pos[0])
	if err != nil {
		return err
	}
	x.app.Touch(c.Root)
	if len(e.Broker) == 0 {
		return replaceProcess(x, bin, pos, childEnv(e.Vars))
	}
	ag, benv, err := x.app.StartAgent(t, e.Broker)
	if err != nil {
		return err
	}
	defer ag.Stop()
	fmt.Fprintf(x.err, "onceenv: %s will be used through the broker at %s (you do not receive the value)\n", strings.Join(e.Broker, ", "), ag.Broker.Addr)
	return spawn(x, bin, pos, childEnv(e.Vars, benv))
}

// spawn runs the child and passes signals on. onceenv stays alive to serve the
// broker's local side.
func spawn(x *ctx, bin string, argv, env []string) error {
	cmd := exec.Command(bin, argv[1:]...)
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = env, x.in, x.out, x.err
	sig := make(chan os.Signal, 8)
	signal.Notify(sig, forwarded...)
	defer signal.Stop(sig)
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		for {
			select {
			case s := <-sig:
				// Ctrl-C in a terminal reaches the whole group, so the child has it already.
				if s != os.Interrupt || !isTTY(x.in) {
					cmd.Process.Signal(s)
				}
			case <-done:
				return
			}
		}
	}()
	err := cmd.Wait()
	close(done)
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return exitError(exitCode(ee))
	}
	return err
}
