package remote

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/team"
)

// getSync is the first exchange with a hub over gRPC or the wire protocol.
func getSync(ctx context.Context, h *Hub, tk *Token, id string) (*team.Team, error) {
	wait := 300 * time.Millisecond
	for i := 1; ; i++ {
		t, err := func() (*team.Team, error) {
			c, err := h.Open(ctx, Have{Project: tk.Project, Seq: -1})
			if err != nil {
				return nil, err
			}
			defer c.Close()
			ch, err := c.Recv(ctx)
			if err != nil {
				return nil, err
			}
			t, err := Apply(nil, ch, id)
			if err != nil {
				return nil, rejectedAnswer(err)
			}
			return t, nil
		}()
		if err != nil && ctx.Err() != nil {
			err = down(ctx.Err())
		}
		if err == nil || !errors.Is(err, ErrUnreachable) || i == 4 {
			return t, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(wait/2 + rand.N(wait)):
		}
		wait *= 3
	}
}

func rejectedAnswer(err error) error { return fmt.Errorf("the server's answer was rejected: %w", err) }

// Follow is Fetch, and then calls fn again after every change that concerns this
// machine, until ctx ends or fn returns an error. While the hub cannot be reached,
// the last values stay in use. A refusal ends it.
func Follow(ctx context.Context, tk *Token, o Options, fn func(*Result) error) error {
	r, err := Fetch(ctx, tk, o)
	if err != nil {
		return err
	}
	if err := fn(r); err != nil {
		return err
	}
	h := o.hub(tk)
	wait := time.Second
	for ctx.Err() == nil {
		err := follow(ctx, h, tk, o, r, &wait, fn)
		if err == nil || !errors.Is(err, ErrUnreachable) {
			if ctx.Err() != nil {
				break
			}
			return err
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait/2 + rand.N(wait)):
		}
		wait = min(2*wait, time.Minute)
	}
	return ctx.Err()
}

func follow(ctx context.Context, h *Hub, tk *Token, o Options, r *Result, wait *time.Duration, fn func(*Result) error) error {
	seq, head := r.Team.Head()
	octx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	c, err := h.Open(octx, Have{Project: tk.Project, Seq: seq, Hash: head})
	if err != nil {
		return err
	}
	defer c.Close()
	for {
		ch, err := c.Recv(ctx)
		if err != nil {
			return err
		}
		*wait = time.Second
		if len(ch.Entries) == 0 {
			continue
		}
		t, err := Apply(r.Team, ch, r.ID)
		if err == nil {
			err = pinned(t, tk, r.ID)
		}
		if err != nil {
			return rejectedAnswer(err)
		}
		changed := !same(r, t)
		r.Team, r.Cached = t, 0
		if o.CacheDir != "" {
			if err := writeCache(o.CacheDir, tk, t.Bytes()); err != nil && o.Warn != nil {
				o.Warn("could not write the cache: " + err.Error())
			}
		}
		if changed {
			if err := fn(r); err != nil {
				return err
			}
		}
	}
}

// same reports whether next gives this machine the same values. Versions alone do
// not tell: a key that is deleted and made again starts at 1.
func same(r *Result, next *team.Team) bool {
	n := &Result{Team: next, ID: r.ID}
	a, b := r.Versions(), n.Versions()
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
		if x, y := r.Team.State.Secrets[k], next.State.Secrets[k]; x != nil && y != nil && x.Commit != y.Commit {
			return false
		}
	}
	return true
}

// Versions returns the version of every key the machine was given.
func (r *Result) Versions() map[string]uint32 {
	out := map[string]uint32{}
	for _, k := range r.Keys() {
		if s := r.Team.State.Secrets[k]; s != nil {
			out[k] = uint32(s.Version)
		} else {
			out[k] = 0
		}
	}
	return out
}
