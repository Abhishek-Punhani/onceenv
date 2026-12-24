package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"

	"github.com/Abhishek-Punhani/onceenv/internal/app"
	"github.com/Abhishek-Punhani/onceenv/internal/desktop"
	"github.com/Abhishek-Punhani/onceenv/internal/ui"
	"github.com/Abhishek-Punhani/onceenv/internal/vault"
)

func cmdUI(x *ctx, args []string) error {
	var noOpen bool
	if _, err := x.flags("ui", args, func(f *flag.FlagSet) {
		f.BoolVar(&noOpen, "no-open", false, "print the address and do not open a browser")
	}); err != nil {
		return err
	}
	h, err := app.Home()
	if err != nil {
		return err
	}
	if err := x.open(); err != nil && !errors.Is(err, vault.ErrNoVault) && !errors.Is(err, vault.ErrLocked) {
		return err // in those two cases, the page asks
	}
	c, _ := x.config() // the UI also works outside a project
	stop, cancel := signal.NotifyContext(context.Background(), forwarded...)
	defer cancel()
	show := ui.ShowTab
	if noOpen {
		show = ui.ShowNothing
	}
	return ui.Serve(stop, ui.Options{Home: h, App: x.app, Here: c, Show: show, Say: func(s string) { fmt.Fprintln(x.err, s) }})
}

func cmdApp(x *ctx, args []string) error {
	var detach bool
	pos, err := x.flags("app", args, func(f *flag.FlagSet) {
		f.BoolVar(&detach, "detach", false, "return at once (the icon uses this)")
	})
	if err != nil {
		return err
	}
	h, err := app.Home()
	if err != nil {
		return err
	}
	switch {
	case len(pos) == 0 && detach:
		bin, err := os.Executable()
		if err != nil {
			return err
		}
		c := exec.Command(bin, "app")
		c.SysProcAttr = ownSession()
		c.Dir, _ = os.UserHomeDir()
		return c.Start()
	case len(pos) == 0:
		stop, cancel := signal.NotifyContext(context.Background(), forwarded...)
		defer cancel()
		// The vault is opened by the page, because there may be no terminal to ask in.
		return ui.Serve(stop, ui.Options{Home: h, Show: ui.ShowWindow, Say: func(s string) { fmt.Fprintln(x.err, s) }})
	case len(pos) == 1 && pos[0] == "install":
		p, err := desktop.Install(h)
		if err != nil {
			return err
		}
		fmt.Fprintf(x.out, "Added onceenv to your apps: %s\n", p)
		return nil
	case len(pos) == 1 && pos[0] == "uninstall":
		if err := desktop.Uninstall(); err != nil {
			return err
		}
		fmt.Fprintln(x.out, "Removed the icon. Your vault is still there.")
		return nil
	}
	return errUsage
}
