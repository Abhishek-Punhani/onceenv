// Package team implements the shared project file: an append-only log of signed
// permission changes, plus one ciphertext per live secret.
//
// Anyone who has the file can check every rule in it. Each entry names the hash
// of the entry before it and is signed by its author with Ed25519 and ML-DSA-65.
// A reader replays the log from the start and rejects the whole file if any
// entry was not allowed at the time it was signed.
//
// Values are encrypted per secret to the people whose grants let them read it.
// A member with only the "use" role is never a recipient.
package team

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
)

// Format is the file format tag.
const Format = "onceenv-team/1"

const sigContext = "team-entry"

// Member is a person (or a gateway machine) in the project.
type Member struct {
	Public  *identity.Public `json:"public"`
	Grants  []Grant          `json:"grants"`
	Machine *Machine         `json:"machine,omitempty"`
}

// Machine marks a member as a deployed program and not a person. It may only
// read keys that are named one by one.
type Machine struct {
	OIDC    *OIDC    `json:"oidc,omitempty"`
	Cluster *Cluster `json:"cluster,omitempty"` // set if it is the agent of a Kubernetes cluster
}

// OIDC names the workload identity a server must also see before it hands
// anything to the machine. All three are compared exactly.
type OIDC struct {
	Issuer   string `json:"issuer"`
	Audience string `json:"audience"`
	Subject  string `json:"subject"`
}

func (m *Member) checkMachine() error {
	if m.Machine == nil {
		return nil
	}
	if c := m.Machine.Cluster; c != nil {
		if err := c.check(); err != nil {
			return err
		}
	}
	for _, g := range m.Grants {
		if g.Role != RoleView || len(g.Keys) == 0 {
			return errors.New("a machine can only have the view role, limited to named keys")
		}
		for _, k := range g.Keys {
			if !ValidKey(k) { // a pattern would also cover keys that do not exist yet
				return fmt.Errorf("name each key of a machine in full: %q is not a key name", k)
			}
		}
	}
	if o := m.Machine.OIDC; o != nil {
		if !strings.HasPrefix(o.Issuer, "https://") || o.Audience == "" || o.Subject == "" {
			return errors.New("workload identity needs an https issuer, an audience and a subject")
		}
	}
	return nil
}

// Broker says where requests for "use" members go, and whose TLS key to expect.
type Broker struct {
	Addr   string `json:"addr"`
	Member string `json:"member"`
}

// Entry is one signed change.
type Entry struct {
	V       int       `json:"v"`
	Seq     int       `json:"seq"`
	Prev    string    `json:"prev,omitempty"`
	Author  string    `json:"author"`
	Time    time.Time `json:"time"`
	Op      string    `json:"op"`
	Project string    `json:"project,omitempty"` // genesis: display name
	Nonce   string    `json:"nonce,omitempty"`   // genesis: makes the team ID unique

	Member  *Member           `json:"member,omitempty"`
	ID      string            `json:"id,omitempty"`      // member.remove
	Key     string            `json:"key,omitempty"`     // secret.*, policy.*
	Version int               `json:"version,omitempty"` // secret.put
	Rotated bool              `json:"rotated,omitempty"` // secret.put: the author replaced it upstream
	Commit  string            `json:"commit,omitempty"`  // secret.put: fixes the value without showing it
	First   []string          `json:"first,omitempty"`   // secret.put: only these clusters may use it until secret.release
	Sealed  map[string]string `json:"sealed,omitempty"`  // key -> sha256 of its ciphertext
	Policy  *Policy           `json:"policy,omitempty"`
	Broker  *Broker           `json:"broker,omitempty"`
	Target  *Target           `json:"target,omitempty"`
	Name    string            `json:"name,omitempty"` // target.delete
}

type signed struct {
	P   string       `json:"p"` // the exact bytes that were signed
	Sig identity.Sig `json:"sig"`
}

type file struct {
	Format  string            `json:"format"`
	Note    string            `json:"note"`
	Entries []signed          `json:"entries"`
	Blobs   map[string][]byte `json:"blobs"`
}

const note = "Encrypted and signed by onceenv. Safe to commit. Do not edit by hand."

// Secret is the current state of one shared key.
type Secret struct {
	Version int
	Sealed  string
	Author  string
	Updated time.Time
	Exposed []string // members who lost read access since the value last changed upstream
	Commit  string
	First   []string // while set, only these clusters may use this version
	Old     []Old    // earlier versions, newest first
}

// Old is an earlier version of a value. Its ciphertext is kept for undo, and may
// be missing.
type Old struct {
	Version        int
	Sealed, Commit string
}

const keepOld = 5

// State is the result of replaying the log.
type State struct {
	Project  string
	Founder  string // signed the first entry. New people check this fingerprint, whoever the owners are now
	Members  map[string]*Member
	Secrets  map[string]*Secret
	Policies map[string]*Policy
	Broker   *Broker
	Targets  map[string]*Target
}

// Team is a verified team file.
type Team struct {
	entries []signed
	parsed  []Entry
	hashes  []string
	blobs   map[string][]byte
	State   State
}

func hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// ID identifies the team: the hash of its first entry, which holds the owner's keys.
func (t *Team) ID() string { return t.hashes[0] }

// Head returns the last sequence number and its hash.
func (t *Team) Head() (int, string) { n := len(t.hashes) - 1; return n, t.hashes[n] }

// FounderName is what the founder was called, even if they have left.
func (t *Team) FounderName() string { return t.parsed[0].Member.Public.Name }

// Entries returns the decoded log.
func (t *Team) Entries() []Entry { return t.parsed }

// Name returns a member's display name.
func (s *State) Name(id string) string {
	if m := s.Members[id]; m != nil {
		return m.Public.Name
	}
	return "removed member " + identity.Fingerprint(id)[:5]
}

// Role returns the member's strongest role over a key. For key "" it returns
// the project-wide role.
func (s *State) Role(id, key string) string {
	m := s.Members[id]
	if m == nil {
		return ""
	}
	best := ""
	for _, g := range m.Grants {
		if (key == "" && len(g.Keys) > 0) || (key != "" && !g.covers(key)) {
			continue
		}
		if rank[g.Role] > rank[best] {
			best = g.Role
		}
	}
	return best
}

func (s *State) atLeast(id, key, role string) bool { return rank[s.Role(id, key)] >= rank[role] }

// CanRead reports whether the member receives the value.
func (s *State) CanRead(id, key string) bool { return s.atLeast(id, key, RoleView) }

// CanEdit reports whether the member may sign new values.
func (s *State) CanEdit(id, key string) bool { return s.atLeast(id, key, RoleEdit) }

// CanManage reports whether the member may change members and policies.
func (s *State) CanManage(id string) bool { return s.atLeast(id, "", RoleManage) }

// UseGrants returns the "use" grants that cover a key. A member who can read
// the key may use it through the broker too, with no extra limit.
func (s *State) UseGrants(id, key string) []Grant {
	m := s.Members[id]
	if m == nil {
		return nil
	}
	var out []Grant
	for _, g := range m.Grants {
		if g.covers(key) {
			out = append(out, g)
		}
	}
	return out
}

// Readers lists the members who receive a key's value.
func (s *State) Readers(key string) []*identity.Public {
	var out []*identity.Public
	for _, id := range slices.Sorted(maps.Keys(s.Members)) {
		if s.CanRead(id, key) {
			out = append(out, s.Members[id].Public)
		}
	}
	return out
}

// IsOwner reports whether the member is one of the owners.
func (s *State) IsOwner(id string) bool { return s.atLeast(id, "", RoleOwner) }

// Owners lists the owners' IDs.
func (s *State) Owners() []string {
	var out []string
	for _, id := range slices.Sorted(maps.Keys(s.Members)) {
		if s.IsOwner(id) {
			out = append(out, id)
		}
	}
	return out
}

func isOwner(m *Member) bool {
	return slices.ContainsFunc(m.Grants, func(g Grant) bool { return g.Role == RoleOwner })
}

func isManager(m *Member) bool {
	for _, g := range m.Grants {
		if rank[g.Role] >= rank[RoleManage] {
			return true
		}
	}
	return false
}

// affected returns the live keys whose reader set changes when member id's
// grants become next (nil removes the member), and which of those they lose.
func (s *State) affected(id string, next *Member) (all, lost []string) {
	after := State{Members: maps.Clone(s.Members)}
	if next == nil {
		delete(after.Members, id)
	} else {
		after.Members[id] = next
	}
	for k := range s.Secrets {
		b, a := s.CanRead(id, k), after.CanRead(id, k)
		if b != a {
			all = append(all, k)
		}
		if b && !a {
			lost = append(lost, k)
		}
	}
	slices.Sort(all)
	slices.Sort(lost)
	return
}

// apply checks one entry against the state before it and updates the state.
func (s *State) apply(e *Entry) error {
	if e.Seq == 0 {
		if e.Op != "genesis" || e.Member == nil || e.Member.Public == nil || e.Project == "" || len(e.Nonce) < 32 {
			return errors.New("the first entry is not a valid genesis")
		}
		if err := e.Member.Public.Check(); err != nil {
			return err
		}
		if e.Member.Public.ID() != e.Author || len(e.Member.Grants) != 1 || e.Member.Grants[0].Role != RoleOwner {
			return errors.New("the first entry is not signed by its owner")
		}
		if err := e.Member.Grants[0].check(); err != nil {
			return err
		}
		*s = State{Project: e.Project, Founder: e.Author, Members: map[string]*Member{e.Author: e.Member},
			Secrets: map[string]*Secret{}, Policies: map[string]*Policy{}, Targets: map[string]*Target{}}
		return nil
	}
	deny := func(need string) error {
		return fmt.Errorf("%s does not have permission to do this (needs %s)", s.Name(e.Author), need)
	}
	resealed := func(all, lost []string, who string) error {
		if len(all) != len(e.Sealed) {
			return errors.New("the entry does not re-encrypt exactly the affected secrets")
		}
		for _, k := range all {
			h, ok := e.Sealed[k]
			if !ok || h == s.Secrets[k].Sealed {
				return fmt.Errorf("the entry does not re-encrypt %s", k)
			}
			s.Secrets[k].Sealed = h
		}
		for _, k := range lost {
			s.Secrets[k].Exposed = append(s.Secrets[k].Exposed, who)
		}
		return nil
	}
	switch e.Op {
	case "member.put":
		if !s.CanManage(e.Author) {
			return deny("manage")
		}
		if e.Member == nil || e.Member.Public == nil ||
			(len(e.Member.Grants) == 0 && (e.Member.Machine == nil || e.Member.Machine.Cluster == nil)) { // a new cluster may read nothing
			return errors.New("incomplete member entry")
		}
		if len(e.Member.Grants) > maxGrants {
			return fmt.Errorf("a member can have at most %d grants", maxGrants)
		}
		if err := e.Member.Public.Check(); err != nil {
			return err
		}
		for _, g := range e.Member.Grants {
			if g.Role == RoleOwner && len(e.Member.Grants) != 1 {
				return errors.New("an owner has only the owner role")
			}
			if err := g.check(); err != nil {
				return err
			}
		}
		if err := e.Member.checkMachine(); err != nil {
			return err
		}
		id := e.Member.Public.ID()
		old := s.Members[id]
		if old != nil && isOwner(old) && !isOwner(e.Member) && len(s.Owners()) == 1 {
			return errors.New("the last owner's role cannot be changed: add another owner first")
		}
		if old != nil && (old.Machine == nil) != (e.Member.Machine == nil) {
			return errors.New("a machine cannot become a person, or a person a machine: remove it and add a new one")
		}
		if (isManager(e.Member) || (old != nil && isManager(old))) && !s.IsOwner(e.Author) {
			return deny("owner")
		}
		for _, t := range s.Targets {
			if t.Cluster == id {
				after := State{Members: map[string]*Member{id: e.Member}}
				if err := after.checkTarget(t); err != nil {
					return fmt.Errorf("target %s still needs this: %w", t.Name, err)
				}
			}
		}
		all, lost := s.affected(id, e.Member)
		if err := resealed(all, lost, e.Member.Public.Name); err != nil {
			return err
		}
		s.Members[id] = e.Member
	case "member.remove":
		if !s.CanManage(e.Author) {
			return deny("manage")
		}
		m := s.Members[e.ID]
		if m == nil {
			return errors.New("no such member")
		}
		if isOwner(m) && len(s.Owners()) == 1 {
			return errors.New("the last owner cannot be removed: add another owner first")
		}
		if isManager(m) && !s.IsOwner(e.Author) {
			return deny("owner")
		}
		all, lost := s.affected(e.ID, nil)
		if err := resealed(all, lost, m.Public.Name); err != nil {
			return err
		}
		delete(s.Members, e.ID)
		if s.Broker != nil && s.Broker.Member == e.ID {
			s.Broker = nil
		}
		maps.DeleteFunc(s.Targets, func(_ string, t *Target) bool { return t.Cluster == e.ID })
	case "secret.put":
		if !ValidKey(e.Key) {
			return fmt.Errorf("bad key name %q", e.Key)
		}
		if !s.CanEdit(e.Author, e.Key) {
			return deny("edit on " + e.Key)
		}
		old := s.Secrets[e.Key]
		n := &Secret{Version: 1, Sealed: e.Sealed[e.Key], Author: e.Author, Updated: e.Time, Commit: e.Commit, First: e.First}
		if old != nil {
			n.Version = old.Version + 1
			n.Old = append([]Old{{old.Version, old.Sealed, old.Commit}}, old.Old[:min(len(old.Old), keepOld-1)]...)
			if !e.Rotated {
				n.Exposed = old.Exposed
			}
		}
		if e.Version != n.Version || len(e.Sealed) != 1 || n.Sealed == "" || (old != nil && n.Sealed == old.Sealed) || len(e.Commit) != 64 {
			return errors.New("bad secret entry")
		}
		for _, id := range e.First {
			if !s.isCluster(id) {
				return errors.New("a rollout can start only with clusters of this environment")
			}
		}
		s.Secrets[e.Key] = n
	case "secret.delete":
		if s.Secrets[e.Key] == nil {
			return errors.New("no such secret")
		}
		if !s.CanEdit(e.Author, e.Key) {
			return deny("edit on " + e.Key)
		}
		for _, t := range s.Targets {
			if t.uses(e.Key) {
				return fmt.Errorf("target %s uses %s: change the target first", t.Name, e.Key)
			}
		}
		delete(s.Secrets, e.Key)
	case "secret.release":
		c := s.Secrets[e.Key]
		if c == nil || c.Version != e.Version || len(c.First) == 0 {
			return errors.New("no such rollout is waiting")
		}
		if !s.CanEdit(e.Author, e.Key) {
			return deny("edit on " + e.Key)
		}
		c.First = nil
	case "target.put", "target.delete":
		if !s.CanManage(e.Author) {
			return deny("manage")
		}
		if e.Op == "target.delete" {
			if s.Targets[e.Name] == nil {
				return errors.New("no such target")
			}
			delete(s.Targets, e.Name)
			break
		}
		if e.Target == nil {
			return errors.New("incomplete target entry")
		}
		if err := s.checkTarget(e.Target); err != nil {
			return err
		}
		if len(s.Targets) >= maxTargets && s.Targets[e.Target.Name] == nil {
			return fmt.Errorf("at most %d targets", maxTargets)
		}
		for _, k := range e.Target.Data {
			if s.Secrets[k] == nil {
				return fmt.Errorf("there is no value for %s", k)
			}
		}
		for _, t := range s.Targets {
			if t.Name != e.Target.Name && t.Cluster == e.Target.Cluster && t.Namespace == e.Target.Namespace && t.Secret == e.Target.Secret {
				return fmt.Errorf("target %s already writes that Secret", t.Name)
			}
		}
		s.Targets[e.Target.Name] = e.Target
	case "policy.put", "policy.delete":
		if !s.CanManage(e.Author) {
			return deny("manage")
		}
		if !ValidKey(e.Key) {
			return fmt.Errorf("bad key name %q", e.Key)
		}
		if e.Op == "policy.delete" {
			delete(s.Policies, e.Key)
			break
		}
		if e.Policy == nil {
			return errors.New("incomplete policy entry")
		}
		if err := e.Policy.Check(); err != nil {
			return err
		}
		s.Policies[e.Key] = e.Policy
	case "broker.put":
		if !s.CanManage(e.Author) {
			return deny("manage")
		}
		if e.Broker == nil || e.Broker.Addr == "" || s.Members[e.Broker.Member] == nil {
			return errors.New("the broker must be a member")
		}
		s.Broker = e.Broker
	default:
		return fmt.Errorf("unknown operation %q: upgrade onceenv", e.Op)
	}
	return nil
}

// Load parses and verifies a team file.
func Load(b []byte) (*Team, error) { return load(b, func(*State, string) bool { return true }) }

// LoadFor is Load for a file from BytesFor(id): the log is checked in full, and
// a ciphertext may be missing only if the member cannot read it anyway.
func LoadFor(b []byte, id string) (*Team, error) {
	return load(b, func(s *State, key string) bool { return s.CanRead(id, key) })
}

func load(b []byte, needs func(s *State, key string) bool) (*Team, error) {
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		if bytes.Contains(b, []byte("<<<<<<<")) {
			return nil, errors.New("the team file has git conflict markers. Keep the other side " +
				"(git checkout --theirs, or --ours in a rebase), then run: onceenv team merge")
		}
		return nil, errors.New("the team file is damaged")
	}
	if f.Format != Format {
		return nil, fmt.Errorf("unknown team file format %q: upgrade onceenv", f.Format)
	}
	if len(f.Entries) == 0 {
		return nil, errors.New("the team file is empty")
	}
	t := &Team{blobs: f.Blobs}
	for _, s := range f.Entries {
		if err := t.push(s); err != nil {
			return nil, err
		}
	}
	for k, s := range t.State.Secrets {
		c, ok := t.blobs[s.Sealed]
		if !ok && !needs(&t.State, k) {
			continue
		}
		if !ok || hash(c) != s.Sealed {
			return nil, fmt.Errorf("the ciphertext of %s is missing or was modified", k)
		}
		for _, o := range s.Old { // may be missing, but not wrong
			if c, ok := t.blobs[o.Sealed]; ok && hash(c) != o.Sealed {
				return nil, fmt.Errorf("the ciphertext of %s, version %d, was modified", k, o.Version)
			}
		}
	}
	return t, nil
}

// KeepOld takes over earlier versions that t lacks and from has. Without this,
// anyone who may push could destroy what others need for undo.
func (t *Team) KeepOld(from *Team) {
	blobs := maps.Clone(t.blobs)
	for _, s := range t.State.Secrets {
		for _, o := range s.Old {
			if c, ok := from.blobs[o.Sealed]; ok && blobs[o.Sealed] == nil {
				blobs[o.Sealed] = c
			}
		}
	}
	t.blobs = blobs
}

func (t *Team) push(s signed) error {
	i := len(t.entries)
	fail := func(err error) error { return fmt.Errorf("team log rejected at entry %d: %w", i, err) }
	var e Entry
	d := json.NewDecoder(strings.NewReader(s.P))
	d.DisallowUnknownFields() // an unknown field may be a restriction this version cannot enforce
	if err := d.Decode(&e); err != nil {
		return fail(fmt.Errorf("cannot read it: %w", err))
	}
	if e.V != 1 {
		return fail(errors.New("newer entry version: upgrade onceenv"))
	}
	// Decoders differ on repeated names, on upper and lower case, and on what
	// follows the object. Only one spelling is accepted, so nobody can read an
	// entry in another way than this program does.
	if c, err := json.Marshal(e); err != nil || string(c) != s.P {
		return fail(errors.New("it is not written in the standard form"))
	}
	prev := ""
	if i > 0 {
		prev = t.hashes[i-1]
	}
	if e.Seq != i || e.Prev != prev {
		return fail(errors.New("the hash chain is broken"))
	}
	var author *identity.Public
	if i == 0 {
		if e.Member != nil {
			author = e.Member.Public
		}
	} else if m := t.State.Members[e.Author]; m != nil {
		author = m.Public
	}
	if author == nil || author.ID() != e.Author {
		return fail(errors.New("the author is not a member"))
	}
	if err := author.Verify(sigContext, []byte(s.P), s.Sig); err != nil {
		return fail(err)
	}
	if err := t.State.apply(&e); err != nil {
		return fail(err)
	}
	t.entries, t.parsed, t.hashes = append(t.entries, s), append(t.parsed, e), append(t.hashes, hash([]byte(s.P)))
	return nil
}

func (t *Team) sign(by *identity.Private, e Entry) (signed, error) {
	pub, err := by.Public()
	if err != nil {
		return signed{}, err
	}
	e.V, e.Seq, e.Author, e.Time = 1, len(t.entries), pub.ID(), time.Now().UTC().Truncate(time.Second)
	if e.Seq > 0 {
		e.Prev = t.hashes[e.Seq-1]
	}
	p, err := json.Marshal(e)
	if err != nil {
		return signed{}, err
	}
	s, err := by.Sign(sigContext, p)
	return signed{P: string(p), Sig: s}, err
}

// clone makes a copy so that a failed change leaves the original alone.
func (t *Team) clone() (*Team, error) { return Load(t.Bytes()) }

// commit signs e, applies it, and drops ciphertexts that are no longer live.
func (t *Team) commit(by *identity.Private, e Entry, blobs map[string][]byte) error {
	next, err := t.clone()
	if err != nil {
		return err
	}
	s, err := next.sign(by, e)
	if err != nil {
		return err
	}
	maps.Copy(next.blobs, blobs)
	if err := next.push(s); err != nil {
		var inner error = err
		if u := errors.Unwrap(err); u != nil {
			inner = u // "you may not do this" reads better without the log position
		}
		return inner
	}
	next.blobs = next.with(func(string) bool { return true }).blobs
	*t = *next
	return nil
}

// Signed is one log entry as it is stored and sent.
type Signed struct {
	P   string
	Sig identity.Sig
}

// Since returns the entries after seq.
func (t *Team) Since(seq int) []Signed {
	var out []Signed
	for _, s := range t.entries[min(max(seq+1, 0), len(t.entries)):] {
		out = append(out, Signed{s.P, s.Sig})
	}
	return out
}

// Extend returns a new Team with entries added at the end. Every entry is checked
// as in Load, but the ones that t already has are not checked again. blobs are
// the ciphertexts that member id needs now; t may already have some of them. A
// nil t starts from nothing.
func Extend(t *Team, add []Signed, blobs map[string][]byte, id string) (*Team, error) {
	next := &Team{blobs: map[string][]byte{}}
	if t != nil {
		next.entries, next.parsed, next.hashes = slices.Clip(t.entries), slices.Clip(t.parsed), slices.Clip(t.hashes)
		next.State = t.State.clone()
		maps.Copy(next.blobs, t.blobs)
	}
	for _, s := range add {
		if err := next.push(signed{s.P, s.Sig}); err != nil {
			return nil, err
		}
	}
	if len(next.entries) == 0 {
		return nil, errors.New("the history is empty")
	}
	maps.Copy(next.blobs, blobs)
	for k, s := range next.State.Secrets {
		if c, ok := next.blobs[s.Sealed]; next.State.CanRead(id, k) && (!ok || hash(c) != s.Sealed) {
			return nil, fmt.Errorf("the ciphertext of %s is missing or was modified", k)
		}
	}
	next.blobs = next.BlobsFor(id)
	return next, nil
}

// clone copies everything that apply changes in place.
func (s *State) clone() State {
	c := *s
	c.Members, c.Policies, c.Targets = maps.Clone(s.Members), maps.Clone(s.Policies), maps.Clone(s.Targets)
	c.Secrets = map[string]*Secret{}
	for k, v := range s.Secrets {
		n := *v
		n.Exposed = slices.Clip(v.Exposed)
		c.Secrets[k] = &n
	}
	return c
}

// Bytes serialises the file.
func (t *Team) Bytes() []byte {
	b, _ := json.MarshalIndent(file{Format: Format, Note: note, Entries: t.entries, Blobs: t.blobs}, "", " ")
	return append(b, '\n')
}

// BytesFor serialises the whole log but only the ciphertexts that the member can
// read. Any other content of the original file is left out.
func (t *Team) BytesFor(id string) []byte {
	c := &Team{entries: t.entries, blobs: t.BlobsFor(id)}
	return c.Bytes()
}

// BlobsFor returns the ciphertexts of the current values that the member can
// read. A machine has no use for earlier ones.
func (t *Team) BlobsFor(id string) map[string][]byte {
	out := map[string][]byte{}
	for k, s := range t.State.Secrets {
		if b, ok := t.blobs[s.Sealed]; ok && t.State.CanRead(id, k) {
			out[s.Sealed] = b
		}
	}
	return out
}

// LiveBytes serialises the file without ciphertexts that no secret refers to.
func (t *Team) LiveBytes() []byte { return t.with(func(string) bool { return true }).Bytes() }

func (t *Team) with(keep func(key string) bool) *Team {
	c := &Team{entries: t.entries, blobs: map[string][]byte{}}
	for k, s := range t.State.Secrets {
		if !keep(k) {
			continue
		}
		if b, ok := t.blobs[s.Sealed]; ok {
			c.blobs[s.Sealed] = b
		}
		for _, o := range s.Old {
			if b, ok := t.blobs[o.Sealed]; ok {
				c.blobs[o.Sealed] = b
			}
		}
	}
	return c
}

// Create starts a project owned by the given identity.
func Create(project string, owner *identity.Private) (*Team, error) {
	pub, err := owner.Public()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 16)
	rand.Read(nonce)
	t := &Team{blobs: map[string][]byte{}}
	s, err := t.sign(owner, Entry{Op: "genesis", Project: project, Nonce: hex.EncodeToString(nonce),
		Member: &Member{Public: pub, Grants: []Grant{{Role: RoleOwner}}}})
	if err != nil {
		return nil, err
	}
	return t, t.push(s)
}

// payload is what gets encrypted. Naming the team, key and version inside stops
// one ciphertext from being passed off as another.
type payload struct {
	Team    string `json:"team"`
	Key     string `json:"key"`
	Version int    `json:"version"`
	Value   string `json:"value"`
	Salt    []byte `json:"salt"`
	Pad     string `json:"pad"` // hides the exact length
	// Template says how the value was built from other keys of this team. It is
	// filled in before the lock closes, so whoever receives the value needs no part of it.
	Template string `json:"template,omitempty"`
}

// commit ties a value to its log entry. Re-encrypting for a new reader keeps the
// salt, so whoever does it cannot change the value on the way. The salt is
// secret, so the log does not help to guess a short value.
func (p *payload) commit() string {
	what := []any{"onceenv/value", p.Team, p.Key, p.Version, p.Value, p.Salt}
	if p.Template != "" {
		what = append(what, p.Template)
	}
	b, _ := json.Marshal(what)
	return hash(b)
}

func seal(p payload, to []*identity.Public) (string, []byte, error) {
	p.Pad = ""
	if n := (len(p.Value) + len(p.Template)) % 64; n != 0 {
		p.Pad = strings.Repeat(".", 64-n)
	}
	b, err := json.Marshal(p)
	if err != nil {
		return "", nil, err
	}
	c, err := identity.Seal(b, to...)
	if err != nil {
		return "", nil, err
	}
	return hash(c), c, nil
}

// ErrNoAccess means the reader's role does not include the value.
var ErrNoAccess = errors.New("your role does not include this value")

// Read decrypts one secret.
func (t *Team) Read(me *identity.Private, key string) (string, error) {
	s := t.State.Secrets[key]
	if s == nil {
		return "", fmt.Errorf("the team has no secret named %s", key)
	}
	p, err := t.open(me, key, Old{s.Version, s.Sealed, s.Commit})
	if errors.Is(err, identity.ErrNotForMe) {
		pub, e := me.Public()
		if e == nil && t.State.CanRead(pub.ID(), key) {
			return "", fmt.Errorf("%s was not encrypted to you although your role allows it: ask %s to save it again",
				key, t.State.Name(s.Author))
		}
		return "", ErrNoAccess
	}
	if err != nil {
		return "", err
	}
	return p.Value, nil
}

func (t *Team) open(me *identity.Private, key string, v Old) (*payload, error) {
	b, err := me.Open(t.blobs[v.Sealed])
	if err != nil {
		return nil, err
	}
	p := &payload{}
	if err := json.Unmarshal(b, p); err != nil || p.Team != t.ID() || p.Key != key || p.Version != v.Version {
		return nil, fmt.Errorf("the ciphertext stored for %s belongs to something else", key)
	}
	if p.commit() != v.Commit {
		return nil, fmt.Errorf("the value of %s is not the one its author signed: someone changed it while re-encrypting it", key)
	}
	return p, nil
}

// ReadOld decrypts an earlier version of a value.
func (t *Team) ReadOld(me *identity.Private, key string, version int) (string, error) {
	p, err := t.openOld(me, key, version)
	if err != nil {
		return "", err
	}
	return p.Value, nil
}

func (t *Team) openOld(me *identity.Private, key string, version int) (*payload, error) {
	s := t.State.Secrets[key]
	if s == nil {
		return nil, fmt.Errorf("the team has no secret named %s", key)
	}
	for _, o := range s.Old {
		if o.Version != version {
			continue
		}
		if t.blobs[o.Sealed] == nil {
			return nil, fmt.Errorf("version %d of %s is no longer stored", version, key)
		}
		p, err := t.open(me, key, o)
		if errors.Is(err, identity.ErrNotForMe) {
			return nil, fmt.Errorf("version %d of %s was not encrypted to you", version, key)
		}
		return p, err
	}
	return nil, fmt.Errorf("version %d of %s is not kept: only the last %d are", version, key, keepOld)
}

func (t *Team) reseal(by *identity.Private, keys []string, after State) (map[string]string, map[string][]byte, error) {
	sealed, blobs := map[string]string{}, map[string][]byte{}
	for _, k := range keys {
		if _, err := t.Read(by, k); err != nil { // its errors say more
			return nil, nil, err
		}
		s := t.State.Secrets[k]
		p, err := t.open(by, k, Old{s.Version, s.Sealed, s.Commit})
		if err != nil {
			return nil, nil, err
		}
		h, c, err := seal(*p, after.Readers(k))
		if err != nil {
			return nil, nil, err
		}
		sealed[k], blobs[h] = h, c
	}
	return sealed, blobs, nil
}

// SetMember adds a member or replaces their grants, and re-encrypts every
// secret whose reader set changes. It returns the keys the member can no longer
// read: they need rotation at the provider.
func (t *Team) SetMember(by *identity.Private, pub *identity.Public, grants []Grant) (exposed []string, err error) {
	m := &Member{Public: pub, Grants: grants}
	if old := t.State.Members[pub.ID()]; old != nil {
		m.Machine = old.Machine
	}
	return t.setMember(by, m)
}

// AddMachine adds a deployed program that can read the named keys. If id is
// set, a server also asks it for that workload identity.
func (t *Team) AddMachine(by *identity.Private, pub *identity.Public, keys []string, id *OIDC) error {
	_, err := t.setMember(by, &Member{Public: pub, Grants: []Grant{{Role: RoleView, Keys: keys}}, Machine: &Machine{OIDC: id}})
	return err
}

func (t *Team) setMember(by *identity.Private, m *Member) (exposed []string, err error) {
	pub := m.Public
	all, lost := t.State.affected(pub.ID(), m)
	after := State{Members: maps.Clone(t.State.Members)}
	after.Members[pub.ID()] = m
	sealed, blobs, err := t.reseal(by, all, after)
	if err != nil {
		return nil, err
	}
	return lost, t.commit(by, Entry{Op: "member.put", Member: m, Sealed: sealed}, blobs)
}

// RemoveMember removes a member and re-encrypts everything they could read.
func (t *Team) RemoveMember(by *identity.Private, id string) (exposed []string, err error) {
	if t.State.Members[id] == nil {
		return nil, errors.New("no such member")
	}
	all, lost := t.State.affected(id, nil)
	after := State{Members: maps.Clone(t.State.Members)}
	delete(after.Members, id)
	sealed, blobs, err := t.reseal(by, all, after)
	if err != nil {
		return nil, err
	}
	return lost, t.commit(by, Entry{Op: "member.remove", ID: id, Sealed: sealed}, blobs)
}

// SetPolicy sets or, with nil, deletes a key's broker policy.
func (t *Team) SetPolicy(by *identity.Private, key string, p *Policy) error {
	if p == nil {
		return t.commit(by, Entry{Op: "policy.delete", Key: key}, nil)
	}
	return t.commit(by, Entry{Op: "policy.put", Key: key, Policy: p}, nil)
}

// SetBroker records the broker's address and identity.
func (t *Team) SetBroker(by *identity.Private, addr, member string) error {
	return t.commit(by, Entry{Op: "broker.put", Broker: &Broker{Addr: addr, Member: member}}, nil)
}

// ErrDiverged means the file does not contain the history this machine accepted.
var ErrDiverged = errors.New("the team file is older than, or has split from, the version this machine last accepted. " +
	"If two people edited at once, run: onceenv team merge. Otherwise someone may have rolled it back")

// Contains checks that the log includes the given entry hash at seq.
func (t *Team) Contains(seq int, h string) bool {
	return seq >= 0 && seq < len(t.hashes) && t.hashes[seq] == h
}

// Replayed describes what Merge did with this side's entries.
type Replayed struct{ Applied, Dropped []string }

// Merge resolves a split. It keeps theirs and signs this user's own secret
// changes again on top. Other changes on our side are listed as dropped.
func Merge(mine, theirs *Team, by *identity.Private) (*Team, Replayed, error) {
	var r Replayed
	if mine.ID() != theirs.ID() {
		return nil, r, errors.New("these are two different teams")
	}
	pub, err := by.Public()
	if err != nil {
		return nil, r, err
	}
	out, err := theirs.clone()
	if err != nil {
		return nil, r, err
	}
	i := 0
	for i < len(mine.hashes) && i < len(theirs.hashes) && mine.hashes[i] == theirs.hashes[i] {
		i++
	}
	last := map[string]Entry{}
	for _, e := range mine.parsed[i:] {
		what := strings.TrimSpace(e.Op + " " + e.Key)
		if e.Op == "secret.release" && e.Author == pub.ID() {
			continue // part of the state that the put below carries over
		}
		if e.Author != pub.ID() || !strings.HasPrefix(e.Op, "secret.") {
			r.Dropped = append(r.Dropped, what+" by "+mine.State.Name(e.Author))
			continue
		}
		last[e.Key] = e
	}
	built := map[string]func() error{} // these come last, when their parts are in place
	for _, k := range slices.Sorted(maps.Keys(last)) {
		e := last[k]
		if e.Op == "secret.delete" {
			if out.State.Secrets[k] != nil {
				err = out.Delete(by, k)
			}
		} else {
			var p *payload
			if p, err = mine.current(by, k); err == nil {
				first := slices.DeleteFunc(slices.Clone(mine.State.Secrets[k].First), func(id string) bool { return !out.State.isCluster(id) })
				if p.Template != "" {
					built[k] = func() error { return out.PutBuilt(by, k, p.Template, first) }
				} else {
					err = out.PutFirst(by, k, p.Value, e.Rotated, first)
				}
			}
		}
		if err != nil {
			return nil, r, fmt.Errorf("cannot re-apply %s: %w", k, err)
		}
		r.Applied = append(r.Applied, e.Op+" "+k)
	}
	for _, k := range slices.Sorted(maps.Keys(built)) {
		if err := built[k](); err != nil {
			return nil, r, fmt.Errorf("cannot re-apply %s: %w", k, err)
		}
	}
	return out, r, nil
}
