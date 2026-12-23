package remote

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/fsx"
	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
)

// Options control Fetch.
type Options struct {
	Timeout  time.Duration // for all attempts together; 0 means 30 seconds
	CacheDir string        // "" keeps nothing on disk
	CacheAge time.Duration // how old a cached copy may be when the server is unreachable
	Warn     func(string)
	Connect  string // instead of what the token says; see ParseConnect
}

func (o *Options) hub(tk *Token) *Hub {
	c := tk.Connect
	if o.Connect != "" {
		c = o.Connect
	}
	return &Hub{Server: tk.Server, Connect: c, Key: tk.Key, OIDC: tk.OIDC}
}

// Result is a verified file, seen as one machine.
type Result struct {
	Team   *team.Team
	Key    *identity.Private
	ID     string
	Cached time.Duration // age of the cached copy, or 0 if it came from the server
}

// Fetch gets the machine's secrets. Nothing the server says is believed unless
// the team's own signatures support it.
func Fetch(ctx context.Context, tk *Token, o Options) (*Result, error) {
	if o.Timeout <= 0 {
		o.Timeout = 30 * time.Second
	}
	warn := func(f string, a ...any) {
		if o.Warn != nil {
			o.Warn(fmt.Sprintf(f, a...))
		}
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	pub, err := tk.Key.Public()
	if err != nil {
		return nil, err
	}
	r := &Result{Key: tk.Key, ID: pub.ID()}
	var old *team.Team
	var at time.Time
	if o.CacheDir != "" {
		if old, at, err = readCache(o.CacheDir, tk, pub); err != nil && !errors.Is(err, os.ErrNotExist) {
			warn("the cached copy was ignored: %v", err)
		}
	}
	h := o.hub(tk)
	via, _, err := ParseConnect(h.Connect)
	if err != nil {
		return nil, err
	}
	var raw []byte
	if via == HTTPS {
		raw, err = (&Client{Server: tk.Server, Key: tk.Key, OIDC: tk.OIDC}).Get(ctx, tk.Project)
	} else if r.Team, err = getSync(ctx, h, tk, r.ID); err == nil {
		raw = r.Team.Bytes()
	}
	if errors.Is(err, ErrUnreachable) && old != nil {
		// Only an unreachable server leads here. A refusal must not, or removing
		// a machine would have no effect until its cache ran out.
		if age := time.Since(at); age >= 0 && age <= o.CacheAge {
			warn("%v. Using the copy from %s ago", err, age.Round(time.Second))
			r.Team, r.Cached = old, max(age, 1)
			return r, nil
		}
		return nil, fmt.Errorf("%w. The cached copy is older than %s", err, o.CacheAge)
	}
	if err != nil {
		return nil, err
	}
	if via == HTTPS {
		r.Team, err = check(raw, tk, r.ID)
	} else {
		err = pinned(r.Team, tk, r.ID)
	}
	if err != nil {
		return nil, rejectedAnswer(err)
	}
	if old != nil {
		if seq, h := old.Head(); !r.Team.Contains(seq, h) {
			return nil, errors.New("the server's answer was rejected: it is older than one this machine has already seen")
		}
	}
	if o.CacheDir != "" {
		if err := writeCache(o.CacheDir, tk, raw); err != nil {
			warn("could not write the cache: %v", err)
		}
	}
	return r, nil
}

// check verifies a file against what the token pins.
func check(raw []byte, tk *Token, id string) (*team.Team, error) {
	t, err := team.LoadFor(raw, id)
	if err != nil {
		return nil, err
	}
	return t, pinned(t, tk, id)
}

func pinned(t *team.Team, tk *Token, id string) error {
	if t.ID() != tk.Project {
		return errors.New("it is a different project")
	}
	if !t.Contains(tk.Seq, tk.Head) {
		return errors.New("it is older than this token, or a different history")
	}
	if m := t.State.Members[id]; m == nil || m.Machine == nil {
		return errors.New("this machine is no longer a member")
	}
	return nil
}

// Keys lists the keys the machine was given.
func (r *Result) Keys() []string {
	var out []string
	for _, g := range r.Team.State.Members[r.ID].Grants {
		out = append(out, g.Keys...)
	}
	return out
}

// Values decrypts every key the machine was given. A missing one is an error, so
// that a program does not start half configured.
func (r *Result) Values() (map[string]string, error) {
	out := map[string]string{}
	for _, k := range r.Keys() {
		v, err := r.Team.Read(r.Key, k)
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

// The cache is the server's answer as it came, so its values are encrypted to
// the machine's key. The machine signs the time, so nobody without the token can
// make an old copy look new.
type cached struct {
	Time int64        `json:"time"`
	File []byte       `json:"file"`
	Sig  identity.Sig `json:"sig"`
}

const cacheContext = "remote-cache"

func cachePath(dir string, tk *Token, id string) string {
	return filepath.Join(dir, "onceenv-"+tk.Project[:16]+"-"+id[:16]+".json")
}

func (c *cached) message() []byte { return fmt.Appendf(nil, "%d\n%s", c.Time, BodyHash(c.File)) }

func writeCache(dir string, tk *Token, raw []byte) error {
	pub, err := tk.Key.Public()
	if err != nil {
		return err
	}
	c := cached{Time: time.Now().Unix(), File: raw}
	if c.Sig, err = tk.Key.Sign(cacheContext, c.message()); err != nil {
		return err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return fsx.WriteAtomic(cachePath(dir, tk, pub.ID()), b, 0o600)
}

func readCache(dir string, tk *Token, pub *identity.Public) (*team.Team, time.Time, error) {
	b, err := os.ReadFile(cachePath(dir, tk, pub.ID()))
	if err != nil {
		return nil, time.Time{}, err
	}
	var c cached
	if json.Unmarshal(b, &c) != nil || pub.Verify(cacheContext, c.message(), c.Sig) != nil {
		return nil, time.Time{}, errors.New("it was damaged or changed")
	}
	t, err := check(c.File, tk, pub.ID())
	return t, time.Unix(c.Time, 0), err
}
