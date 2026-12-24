package ui

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/app"
	"github.com/Abhishek-Punhani/onceenv/internal/fsx"
	"github.com/Abhishek-Punhani/onceenv/internal/project"
)

// How to show the UI.
const (
	ShowNothing = iota // print the link
	ShowTab            // in the usual browser
	ShowWindow         // in a window of its own, and stop when that is closed
)

// Options for Serve.
type Options struct {
	Home string
	App  *app.App // nil: the page asks for what it takes to open the vault
	Here *project.Config
	Show int
	Say  func(string)
}

const closeAfter = 40 * time.Second // without a page. A reload takes much less

// Serve runs the UI until ctx ends, nobody used it for a while, or its window is
// closed.
func Serve(ctx context.Context, o Options) error {
	if o.Show == ShowWindow && askRunning(ctx, o.Home) == nil {
		return nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(o.Home, 0o700); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s, code := New(ctx, o.Home, o.App, o.Here, ln.Addr().String())
	show := func(code string) error { return s.show(code, o.Show == ShowWindow) }
	if o.Show != ShowNothing {
		if err := show(code); err != nil {
			o.Show = ShowNothing
		} else {
			o.Say("Opening the UI. If nothing appears, use this link once, within two minutes:")
		}
	}
	if o.Show == ShowNothing {
		o.Say("Open this link once, within two minutes:")
	}
	o.Say("  http://" + s.host + "/#" + code + "\nStop with Ctrl-C.")
	if o.Show == ShowWindow {
		s.reopen = func() error { return show(s.newCode()) }
		b, _ := json.Marshal(running{s.host, s.again})
		if err := fsx.WriteAtomic(runningFile(o.Home), b, 0o600); err != nil {
			return err
		}
		defer func() { // unless another one has taken over
			if x, err := os.ReadFile(runningFile(o.Home)); err == nil && bytes.Equal(x, b) {
				os.Remove(runningFile(o.Home))
			}
		}()
	}
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				srv.Close()
				return
			case <-t.C:
				s.mu.Lock()
				free := len(s.busy) == 0
				idle := free && time.Since(s.last) > idleLife
				gone := free && o.Show == ShowWindow && s.waiting == 0 && time.Since(s.left) > closeAfter
				s.mu.Unlock()
				if idle {
					o.Say("Closed the UI after 30 minutes without use.")
				}
				if idle || gone {
					srv.Close()
					return
				}
			}
		}
	}()
	err = srv.Serve(ln)
	cancel()
	s.jobs.Wait() // a replacement stops at the next safe point
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

type running struct{ Host, Again string }

func runningFile(home string) string { return filepath.Join(home, "window.json") }

// askRunning lets the program that already runs open a window.
func askRunning(ctx context.Context, home string) error {
	b, err := os.ReadFile(runningFile(home))
	if err != nil {
		return err
	}
	var x running
	if err := json.Unmarshal(b, &x); err != nil {
		return err
	}
	if h, _, err := net.SplitHostPort(x.Host); err != nil || h != "127.0.0.1" {
		return errors.New("not an address of this computer")
	}
	ctx, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	body, _ := json.Marshal(map[string]string{"Code": x.Again})
	r, err := http.NewRequestWithContext(ctx, "POST", "http://"+x.Host+"/api/again", bytes.NewReader(body))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://"+x.Host)
	// Not the default client: it would send this through a proxy.
	resp, err := (&http.Client{Transport: &http.Transport{}}).Do(r)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}
	return nil
}

// openAgain is for a second start of the program by the same user, who can read
// the file with the word for it.
func (s *Server) openAgain(w http.ResponseWriter, body []byte) {
	var q struct{ Code string }
	json.Unmarshal(body, &q)
	if s.reopen == nil || subtle.ConstantTimeCompare([]byte(q.Code), []byte(s.again)) != 1 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := s.reopen(); err != nil {
		fail(w, err)
		return
	}
	reply(w, map[string]bool{"ok": true})
}

// show opens the page. The code goes through a private file, because other users
// can see command lines.
func (s *Server) show(code string, window bool) error {
	f := filepath.Join(s.Home, "open-ui.html")
	page := `<!doctype html><meta charset="utf-8"><title>onceenv</title><meta http-equiv="refresh" content="0;url=http://` + s.host + "/#" + code + `">`
	os.Remove(f)
	if err := os.WriteFile(f, []byte(page), 0o600); err != nil {
		return err
	}
	time.AfterFunc(codeLife, func() { os.Remove(f) })
	if window {
		if b := chromium(); b != "" {
			c := exec.Command(b, windowArgs(s.Home, f)...)
			if err := c.Start(); err == nil {
				go c.Wait()
				return nil
			}
		}
	}
	return openPage(f)
}

// openPage opens a file or an address in the person's usual browser.
func openPage(p string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", p).Start()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", p).Start()
	}
	return exec.Command("xdg-open", p).Start()
}

// windowArgs give the window a browser profile of its own, so no extension of the
// usual one can read the page.
func windowArgs(home, file string) []string {
	u := (&url.URL{Scheme: "file", Path: filepath.ToSlash(file)}).String()
	return []string{"--app=" + u, "--user-data-dir=" + filepath.Join(home, "window"), "--class=onceenv", "--window-size=1180,820",
		"--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-sync", "--disable-background-networking", "--password-store=basic", "--use-mock-keychain"}
}

// chromium finds a browser that can show a page in a window of its own.
func chromium() string {
	if runtime.GOOS == "darwin" {
		h, _ := os.UserHomeDir()
		for _, n := range []string{"Google Chrome", "Chromium", "Microsoft Edge", "Brave Browser"} {
			for _, d := range []string{"/Applications", filepath.Join(h, "Applications")} {
				if p := filepath.Join(d, n+".app", "Contents", "MacOS", n); isFile(p) {
					return p
				}
			}
		}
		return ""
	}
	for _, n := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "brave-browser", "chrome", "msedge"} {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	return ""
}

func isFile(p string) bool { i, err := os.Stat(p); return err == nil && i.Mode().IsRegular() }

var errNoDialog = errors.New("this computer has no folder dialog that onceenv can use")

// chooseFolder shows the system's folder dialog. It returns "" if the person
// cancels.
func chooseFolder(ctx context.Context) (string, error) {
	const title = "Choose your project's folder"
	var c *exec.Cmd
	if runtime.GOOS == "darwin" {
		c = exec.CommandContext(ctx, "/usr/bin/osascript", "-e", "activate", "-e", `POSIX path of (choose folder with prompt "`+title+`")`)
	} else if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return "", errNoDialog
	} else if p, err := exec.LookPath("zenity"); err == nil {
		c = exec.CommandContext(ctx, p, "--file-selection", "--directory", "--title="+title)
	} else if p, err := exec.LookPath("kdialog"); err == nil {
		c = exec.CommandContext(ctx, p, "--getexistingdirectory", ".", "--title", title)
	} else {
		return "", errNoDialog
	}
	b, err := c.Output()
	if x := (*exec.ExitError)(nil); errors.As(err, &x) {
		if runtime.GOOS == "darwin" && !strings.Contains(string(x.Stderr), "-128") {
			return "", errNoDialog
		}
		return "", nil
	}
	if err != nil {
		return "", errNoDialog
	}
	dir := strings.TrimRight(string(b), "\r\n")
	if len(dir) > 1 {
		dir = strings.TrimRight(dir, "/")
	}
	if dir == "" {
		return "", fmt.Errorf("the dialog gave no folder")
	}
	return dir, nil
}
