package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Abhishek-Punhani/onceenv/internal/fsx"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
	"github.com/gofrs/flock"
)

var errNoProject = errors.New("no such project")

const maxLoaded = 128 << 20 // bytes of files kept in memory

// store keeps one file per project. A project's file is replaced as a whole, so
// a crash leaves the old one or the new one.
type store struct {
	dir   string
	lock  *flock.Flock
	locks [64]sync.Mutex // by project

	mu     sync.Mutex
	loaded map[string]loaded
	total  int
	create sync.Mutex
}

type loaded struct {
	t    *team.Team // verified, and never changed after that
	size int
}

func openStore(dir string) (*store, error) {
	for _, d := range []string{"projects", "owners"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			return nil, err
		}
	}
	// Two servers on one directory would not see each other's nonces and writes.
	l := flock.New(filepath.Join(dir, ".lock"))
	if ok, err := l.TryLock(); err != nil {
		return nil, err
	} else if !ok {
		return nil, errors.New("another onceenv-server uses this data_dir")
	}
	return &store{dir: dir, lock: l, loaded: map[string]loaded{}}, nil
}

func (s *store) path(id string) string { return filepath.Join(s.dir, "projects", id+".json") }

func (s *store) project(id string) *sync.Mutex {
	n := strings.IndexByte("0123456789abcdef", id[0])*4 + strings.IndexByte("0123456789abcdef", id[1])/4
	return &s.locks[n]
}

func (s *store) get(id string) (*team.Team, error) {
	if !remote.IsHash(id) {
		return nil, errNoProject
	}
	m := s.project(id)
	m.Lock()
	defer m.Unlock()
	return s.read(id)
}

// read needs the project's lock.
func (s *store) read(id string) (*team.Team, error) {
	s.mu.Lock()
	t := s.loaded[id].t
	s.mu.Unlock()
	if t != nil {
		return t, nil
	}
	b, err := os.ReadFile(s.path(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNoProject
	}
	if err != nil {
		return nil, err
	}
	if t, err = team.Load(b); err != nil {
		return nil, fmt.Errorf("stored file: %w", err)
	}
	if t.ID() != id {
		return nil, errors.New("stored file is another project")
	}
	s.keep(t, len(b))
	return t, nil
}

func (s *store) keep(t *team.Team, size int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total += size - s.loaded[t.ID()].size
	s.loaded[t.ID()] = loaded{t, size}
	for k, l := range s.loaded { // any one will do: it is read again when needed
		if s.total <= maxLoaded {
			break
		}
		delete(s.loaded, k)
		s.total -= l.size
	}
}

var errNotExtension = errors.New("not an extension of the stored log")

// extend replaces the stored file if next contains all of its log.
func (s *store) extend(next *team.Team) error {
	m := s.project(next.ID())
	m.Lock()
	defer m.Unlock()
	cur, err := s.read(next.ID())
	if err != nil {
		return err
	}
	seq, h := cur.Head()
	if !next.Contains(seq, h) {
		return errNotExtension
	}
	if n, _ := next.Head(); n == seq {
		return nil // the same log names the same ciphertexts
	}
	next.KeepOld(cur)
	return s.write(next)
}

func (s *store) write(t *team.Team) error {
	b := t.LiveBytes()
	if err := fsx.WriteAtomic(s.path(t.ID()), b, 0o600); err != nil {
		return err
	}
	s.keep(t, len(b))
	return nil
}

var errFull = errors.New("no room for another project")

// add stores a new project. Sending the same one again is not an error.
func (s *store) add(t *team.Team, l Limits) error {
	s.create.Lock()
	defer s.create.Unlock()
	m := s.project(t.ID())
	m.Lock()
	defer m.Unlock()
	if cur, err := s.read(t.ID()); err == nil {
		a, ha := cur.Head()
		if b, hb := t.Head(); a == b && ha == hb {
			return nil
		}
		return errNotExtension
	} else if !errors.Is(err, errNoProject) {
		return err
	}
	all, err := os.ReadDir(filepath.Join(s.dir, "projects"))
	if err != nil {
		return err
	}
	own := filepath.Join(s.dir, "owners", t.State.Founder)
	if err := os.MkdirAll(own, 0o700); err != nil {
		return err
	}
	mine, err := os.ReadDir(own)
	if err != nil {
		return err
	}
	n := 0
	for _, e := range mine { // a deleted project, or a crash, can leave a marker behind
		if _, err := os.Stat(s.path(e.Name())); err == nil {
			n++
		}
	}
	if len(all) >= l.Projects || n >= l.ProjectsPerOwner {
		return errFull
	}
	if err := os.WriteFile(filepath.Join(own, t.ID()), nil, 0o600); err != nil {
		return err
	}
	return s.write(t)
}
