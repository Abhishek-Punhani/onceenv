// Package vault stores the user's secrets in one encrypted local file.
//
// File format (text, three lines):
//
//	onceenv-vault/1
//	{header JSON}
//	base64(nonce || XChaCha20-Poly1305 ciphertext)
//
// The first two lines are authenticated as additional data, so changing the
// sequence number, the vault ID or the key mode makes decryption fail.
package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/fsx"
	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/gofrs/flock"
	"golang.org/x/crypto/chacha20poly1305"
)

const magic = "onceenv-vault/1"

// Secret is one stored value.
type Secret struct {
	Value   string    `json:"value"`
	Public  bool      `json:"public,omitempty"` // not sensitive: shown in lists, ignored by the leak scan
	Note    string    `json:"note,omitempty"`
	Updated time.Time `json:"updated"`
	// Built says that Value is a template: it is filled in from other values each
	// time a project asks for it, with that project's own parts.
	Built bool  `json:"built,omitempty"`
	Old   []Old `json:"old,omitempty"` // earlier values, newest first, for undo
}

// Old is an earlier value.
type Old struct {
	Value string    `json:"value"`
	Built bool      `json:"built,omitempty"`
	Set   time.Time `json:"set"`
}

const keepOld = 5

// Put stores n under key and keeps what it replaces.
func Put(m map[string]*Secret, key string, n *Secret) {
	if o := m[key]; o != nil {
		n.Old = o.Old
		if o.Value != n.Value || o.Built != n.Built {
			n.Old = append([]Old{{o.Value, o.Built, o.Updated}}, o.Old[:min(len(o.Old), keepOld-1)]...)
		}
	}
	m[key] = n
}

// Project is what the vault remembers about one project name.
type Project struct {
	// Overrides maps a scope ("" for the whole project, or a service name) to values.
	Overrides map[string]map[string]*Secret `json:"overrides,omitempty"`
	// Approved maps a checkout directory to the vault keys the user let it read.
	Approved map[string][]string `json:"approved,omitempty"`
	TeamID   string              `json:"team_id,omitempty"`
}

// Pin is the last state of a team log that this machine accepted.
type Pin struct {
	Name    string `json:"name"`
	OwnerID string `json:"owner_id"`
	Seq     int    `json:"seq"`
	Hash    string `json:"hash"`
}

// Data is the decrypted vault.
type Data struct {
	Globals  map[string]*Secret  `json:"globals"`
	Projects map[string]*Project `json:"projects"`
	Identity *identity.Private   `json:"identity"`
	Contacts map[string]string   `json:"contacts"` // name -> verified public identity
	Teams    map[string]*Pin     `json:"teams"`    // team ID -> pin
	// Rotations are replacements that are not finished, by ID. They hold the old
	// and the new value until then, so that a crash loses neither.
	Rotations map[string]*Rotation `json:"rotations,omitempty"`
	// Backup is when the last backup was written, or zero.
	Backup time.Time `json:"backup,omitzero"`
}

// Rotation is one value on its way to every place that uses it.
type Rotation struct {
	Key     string    `json:"key"`
	Started time.Time `json:"started"`
	Old     string    `json:"old"`
	New     string    `json:"new"`
	Undone  bool      `json:"undone,omitempty"` // it is going back to Old
	Steps   []*Step   `json:"steps"`
}

// Step is one place of a rotation.
type Step struct {
	Scope    string            `json:"scope"` // global, project or team
	Project  string            `json:"project,omitempty"`
	Service  string            `json:"service,omitempty"`
	Dir      string            `json:"dir,omitempty"`
	Env      string            `json:"env,omitempty"`
	Key      string            `json:"key"`
	Inside   bool              `json:"inside,omitempty"` // the value is a part of a longer one
	First    string            `json:"first,omitempty"`  // this cluster goes before the others
	State    string            `json:"state"`
	Detail   string            `json:"detail,omitempty"`
	Clusters map[string]string `json:"clusters,omitempty"` // name -> "" once it has the value, or what is wrong
}

func (d *Data) fill() {
	if d.Globals == nil {
		d.Globals = map[string]*Secret{}
	}
	if d.Projects == nil {
		d.Projects = map[string]*Project{}
	}
	if d.Contacts == nil {
		d.Contacts = map[string]string{}
	}
	if d.Teams == nil {
		d.Teams = map[string]*Pin{}
	}
	if d.Rotations == nil {
		d.Rotations = map[string]*Rotation{}
	}
	for _, p := range d.Projects {
		p.fill()
	}
}

func (p *Project) fill() {
	if p.Overrides == nil {
		p.Overrides = map[string]map[string]*Secret{}
	}
	if p.Approved == nil {
		p.Approved = map[string][]string{}
	}
}

// Project returns the record for name, creating it if needed.
func (d *Data) Project(name string) *Project {
	p := d.Projects[name]
	if p == nil {
		p = &Project{}
		d.Projects[name] = p
	}
	p.fill()
	return p
}

type header struct {
	VaultID string `json:"vault_id"`
	Seq     uint64 `json:"seq"`
	Suite   string `json:"suite"`
	Mode    string `json:"mode"`
	Wrapped string `json:"wrapped,omitempty"` // passphrase mode: the master key in an age scrypt file
}

const suite = "xchacha20poly1305"

// Store is an open vault.
type Store struct {
	dir    string
	master []byte
	mu     sync.Mutex
	hdr    header
	data   *Data
}

// Passphrase supplies the passphrase when the vault needs one.
type Passphrase func(prompt string) (string, error)

var (
	// ErrNoVault means `onceenv init` has not been run.
	ErrNoVault = errors.New("no vault yet: run `onceenv init`")
	// ErrRollback means the file on disk is older than one this machine has seen.
	ErrRollback = errors.New("the vault file is older than the last version this machine wrote (rollback). " +
		"If you restored it on purpose, run: onceenv vault accept-rollback")
	// ErrTampered means authentication failed.
	ErrTampered = errors.New("the vault file failed authentication: it was modified, corrupted, or belongs to another key")
)

// Path returns the vault file in dir.
func Path(dir string) string { return filepath.Join(dir, "vault.onceenv") }

func (s *Store) lock() (func(), error) {
	l := flock.New(filepath.Join(s.dir, ".lock"))
	if err := l.Lock(); err != nil {
		return nil, fmt.Errorf("cannot lock the vault: %w", err)
	}
	return func() { l.Unlock() }, nil
}

func newID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Create makes a new vault. With mode keychain it returns an error if no usable
// keychain exists; the caller may then fall back to a passphrase.
func Create(dir, mode, pass string, data *Data) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if _, err := os.Stat(Path(dir)); err == nil {
		return nil, errors.New("a vault already exists in " + dir)
	}
	if data == nil {
		data = &Data{}
	}
	data.fill()
	if data.Identity == nil {
		id, err := identity.Generate("")
		if err != nil {
			return nil, err
		}
		data.Identity = id
	}
	s := &Store{dir: dir, master: newMaster(), data: data}
	s.hdr = header{VaultID: newID(), Suite: suite}
	if err := s.setMode(mode, pass); err != nil {
		return nil, err
	}
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	return s, s.write()
}

func (s *Store) setMode(mode, pass string) error {
	switch mode {
	case ModeKeychain:
		if err := keychainPut(s.hdr.VaultID, s.master); err != nil {
			return fmt.Errorf("the OS keychain is not usable: %w", err)
		}
		s.hdr.Wrapped = ""
	case ModePassphrase:
		if len(pass) < 8 {
			return errors.New("use a passphrase of at least 8 characters")
		}
		w, err := SealPassphrase(s.master, pass)
		if err != nil {
			return err
		}
		s.hdr.Wrapped = w
	default:
		return fmt.Errorf("unknown key mode %q", mode)
	}
	s.hdr.Mode = mode
	return nil
}

func readHeader(dir string) (header, []byte, string, error) {
	var h header
	b, err := os.ReadFile(Path(dir))
	if errors.Is(err, os.ErrNotExist) {
		return h, nil, "", ErrNoVault
	}
	if err != nil {
		return h, nil, "", err
	}
	parts := strings.SplitN(string(b), "\n", 3)
	if len(parts) != 3 || parts[0] != magic {
		if strings.HasPrefix(parts[0], "onceenv-vault/") {
			return h, nil, "", errors.New("this vault was written by a newer onceenv: upgrade to open it")
		}
		return h, nil, "", ErrTampered
	}
	if err := json.Unmarshal([]byte(parts[1]), &h); err != nil {
		return h, nil, "", ErrTampered
	}
	if h.Suite != suite {
		return h, nil, "", fmt.Errorf("unknown cipher suite %q: upgrade onceenv", h.Suite)
	}
	return h, []byte(parts[0] + "\n" + parts[1]), strings.TrimSpace(parts[2]), nil
}

// Open unlocks the vault in dir.
func Open(dir string, pass Passphrase) (*Store, error) { return open(dir, pass, false) }

// AcceptRollback opens a vault that is older than expected and makes it current.
func AcceptRollback(dir string, pass Passphrase) (*Store, error) {
	s, err := open(dir, pass, true)
	if err != nil {
		return nil, err
	}
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	high, err := s.high()
	if err != nil {
		return nil, err
	}
	s.hdr.Seq = max(s.hdr.Seq, high)
	return s, s.write()
}

func open(dir string, pass Passphrase, allowOld bool) (*Store, error) {
	if fi, err := os.Stat(dir); err == nil && runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, fmt.Errorf("%s is accessible to other users and cannot be fixed: %w", dir, err)
		}
	}
	h, _, _, err := readHeader(dir)
	if err != nil {
		return nil, err
	}
	s := &Store{dir: dir}
	switch h.Mode {
	case ModeKeychain:
		s.master, err = keychainGet(h.VaultID)
	case ModePassphrase:
		if pass == nil {
			return nil, ErrLocked
		}
		var p string
		if p, err = pass("Vault passphrase: "); err == nil {
			s.master, err = OpenPassphrase(h.Wrapped, p)
		}
	default:
		err = ErrTampered
	}
	if err != nil {
		return nil, err
	}
	return s, s.lockedLoad(allowOld)
}

// lockedLoad reads the file and the rollback counter as a pair. Without the lock,
// a write by another process between the two reads would look like a rollback.
func (s *Store) lockedLoad(allowOld bool) error {
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	return s.load(allowOld)
}

func (s *Store) high() (uint64, error) {
	if s.hdr.Mode == ModeKeychain {
		return seqGet(s.hdr.VaultID)
	}
	b, err := os.ReadFile(filepath.Join(s.dir, "seq"))
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
}

func (s *Store) load(allowOld bool) error {
	h, aad, body, err := readHeader(s.dir)
	if err != nil {
		return err
	}
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil || len(raw) < chacha20poly1305.NonceSizeX {
		return ErrTampered
	}
	aead, err := chacha20poly1305.NewX(s.master)
	if err != nil {
		return err
	}
	pt, err := aead.Open(nil, raw[:chacha20poly1305.NonceSizeX], raw[chacha20poly1305.NonceSizeX:], aad)
	if err != nil {
		return ErrTampered
	}
	d := &Data{}
	if err := json.Unmarshal(pt, d); err != nil {
		return ErrTampered
	}
	d.fill()
	s.hdr, s.data = h, d
	if !allowOld {
		high, err := s.high()
		if err != nil {
			return fmt.Errorf("cannot read the rollback counter: %w", err)
		}
		if h.Seq < high {
			return ErrRollback
		}
	}
	return nil
}

// write bumps the sequence number, keeps the previous file as a backup and
// replaces the vault. The counter is raised only after the file is durable, so
// a crash in between leaves file seq > counter, which load accepts.
func (s *Store) write() error {
	s.hdr.Seq++
	h, err := json.Marshal(s.hdr)
	if err != nil {
		return err
	}
	pt, err := json.Marshal(s.data)
	if err != nil {
		return err
	}
	aad := []byte(magic + "\n" + string(h))
	aead, err := chacha20poly1305.NewX(s.master)
	if err != nil {
		return err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	rand.Read(nonce)
	ct := aead.Seal(nonce, nonce, pt, aad)
	var out bytes.Buffer
	out.Write(aad)
	out.WriteByte('\n')
	out.WriteString(base64.StdEncoding.EncodeToString(ct))
	out.WriteByte('\n')
	if old, err := os.ReadFile(Path(s.dir)); err == nil {
		if err := fsx.WriteAtomic(Path(s.dir)+".prev", old, 0o600); err != nil {
			return err
		}
	}
	if err := fsx.WriteAtomic(Path(s.dir), out.Bytes(), 0o600); err != nil {
		return err
	}
	if s.hdr.Mode == ModeKeychain {
		return seqPut(s.hdr.VaultID, s.hdr.Seq)
	}
	return fsx.WriteAtomic(filepath.Join(s.dir, "seq"), []byte(strconv.FormatUint(s.hdr.Seq, 10)), 0o600)
}

// Data returns the vault as of the last load. Callers must not modify it.
func (s *Store) Data() *Data {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data
}

// Reload re-reads the file, to see changes made by another process.
func (s *Store) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lockedLoad(false)
}

// Update applies fn to a fresh copy under a cross-process lock and saves it.
// If fn or the write fails, nothing changes.
func (s *Store) Update(fn func(*Data) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	// load builds a new Data, so readers that hold the old one are unaffected.
	if err := s.load(false); err != nil {
		return err
	}
	if err := fn(s.data); err != nil {
		if e := s.load(false); e != nil {
			return errors.Join(err, e)
		}
		return err
	}
	return s.write()
}

// Mode reports how the master key is protected.
func (s *Store) Mode() string { return s.hdr.Mode }

// Rekey replaces the master key and moves it to the given mode.
func (s *Store) Rekey(mode, pass string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.load(false); err != nil {
		return err
	}
	// A new vault ID means a new keychain item, so a crash before the file is
	// replaced leaves the old file with its old key still in place.
	oldHdr, oldMaster := s.hdr, s.master
	s.hdr.VaultID, s.master = newID(), newMaster()
	if err := s.setMode(mode, pass); err != nil {
		s.hdr, s.master = oldHdr, oldMaster
		return err
	}
	if err := s.write(); err != nil {
		return err
	}
	if oldHdr.Mode == ModeKeychain {
		keychainDelete(oldHdr.VaultID)
	}
	return os.Remove(Path(s.dir) + ".prev") // it is encrypted under the old key
}

// Export returns the vault contents for a backup.
func (s *Store) Export() ([]byte, error) { return json.Marshal(s.Data()) }

// Import parses an exported backup.
func Import(b []byte) (*Data, error) {
	d := &Data{}
	if err := json.Unmarshal(b, d); err != nil {
		return nil, errors.New("this is not a onceenv backup")
	}
	if d.Identity == nil {
		return nil, errors.New("this is not a onceenv backup")
	}
	d.fill()
	return d, nil
}
