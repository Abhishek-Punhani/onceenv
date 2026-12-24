package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Abhishek-Punhani/onceenv/internal/fsx"
	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/project"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
	"github.com/gofrs/flock"
)

func (a *App) client(c *project.Config) (*remote.Client, error) {
	if c.Server.URL == "" {
		return nil, errors.New("this project has no server yet: run `onceenv server set https://...`")
	}
	u, err := remote.ServerURL(c.Server.URL)
	if err != nil {
		return nil, err
	}
	return &remote.Client{Server: u, Key: a.Store.Data().Identity}, nil
}

func (a *App) lockTeam() (func(), error) {
	l := flock.New(filepath.Join(a.Home, ".team.lock"))
	return func() { l.Unlock() }, l.Lock()
}

// Push sends the local team file to the server.
func (a *App) Push(ctx context.Context, c *project.Config, create bool) (*team.Team, error) {
	cl, err := a.client(c)
	if err != nil {
		return nil, err
	}
	t, err := a.Team(c)
	if err != nil {
		return nil, err
	}
	if t == nil {
		return nil, ErrNoTeam
	}
	if create {
		return t, cl.Create(ctx, t.LiveBytes())
	}
	return t, cl.Put(ctx, t.ID(), t.LiveBytes())
}

// Pulled says what Pull did.
type Pulled struct {
	New      bool // there was no local file: the user still has to confirm the owner
	Ahead    bool // the local file has changes that the server does not
	Replayed team.Replayed
	Team     *team.Team
}

// Pull brings the server's changes into the local team file. If both sides
// changed, it does nothing unless merge is set.
func (a *App) Pull(ctx context.Context, c *project.Config, merge bool) (*Pulled, error) {
	cl, err := a.client(c)
	if err != nil {
		return nil, err
	}
	if c.Team.ID == "" {
		return nil, ErrNoTeam
	}
	raw, err := cl.Get(ctx, c.Team.ID)
	if err != nil {
		return nil, err
	}
	theirs, err := team.Load(raw)
	if err != nil {
		return nil, fmt.Errorf("the server's answer was rejected: %w", err)
	}
	if theirs.ID() != c.Team.ID {
		return nil, errors.New("the server's answer was rejected: it is a different project")
	}
	unlock, err := a.lockTeam()
	if err != nil {
		return nil, err
	}
	defer unlock()
	mineRaw, err := os.ReadFile(teamPath(c))
	if errors.Is(err, os.ErrNotExist) {
		if pin := a.Store.Data().Teams[theirs.ID()]; pin != nil && !theirs.Contains(pin.Seq, pin.Hash) {
			return nil, team.ErrDiverged
		}
		return &Pulled{New: true, Team: theirs}, fsx.WriteAtomic(teamPath(c), theirs.LiveBytes(), 0o644)
	}
	if err != nil {
		return nil, err
	}
	mine, err := a.Team(c)
	if err != nil {
		return nil, err
	}
	if seq, h := theirs.Head(); mine.Contains(seq, h) {
		n, _ := mine.Head()
		return &Pulled{Ahead: n > seq, Team: mine}, nil
	}
	if seq, h := mine.Head(); theirs.Contains(seq, h) {
		return &Pulled{Team: theirs}, a.saveTeam(c, theirs)
	}
	if !merge {
		return nil, errors.New("you and someone else both changed the team. To keep their changes and sign your own values again on top, run: onceenv server pull --merge")
	}
	if err := fsx.WriteAtomic(teamPath(c), theirs.LiveBytes(), 0o644); err != nil {
		return nil, err
	}
	r, err := a.MergeTeam(c, mineRaw)
	if err != nil {
		return nil, errors.Join(err, fsx.WriteAtomic(teamPath(c), mineRaw, 0o644))
	}
	t, err := a.Team(c)
	return &Pulled{Ahead: len(r.Applied) > 0, Replayed: r, Team: t}, err
}

// EditOnServer makes a change, sends it to the server, and only then saves it
// here. If the server does not take it, nothing has changed.
func (a *App) EditOnServer(ctx context.Context, c *project.Config, fn func(*team.Team, *identity.Private) error) (*team.Team, error) {
	cl, err := a.client(c)
	if err != nil {
		return nil, err
	}
	unlock, err := a.lockTeam()
	if err != nil {
		return nil, err
	}
	defer unlock()
	t, err := a.Team(c)
	if err != nil {
		return nil, err
	}
	if t == nil {
		return nil, ErrNoTeam
	}
	if err := fn(t, a.Store.Data().Identity); err != nil {
		return nil, err
	}
	if err := cl.Put(ctx, t.ID(), t.LiveBytes()); err != nil {
		return nil, fmt.Errorf("nothing was changed here: %w", err)
	}
	return t, a.saveTeam(c, t)
}
