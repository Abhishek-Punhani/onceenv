package team

import (
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
)

// Cluster marks a machine as the agent of a Kubernetes cluster.
type Cluster struct {
	Namespaces []string `json:"namespaces"` // where it may write
}

// Target says which Kubernetes Secret a cluster writes. It is signed, so a hub
// cannot send a value to another place.
type Target struct {
	Name      string            `json:"name"`
	Cluster   string            `json:"cluster"` // member ID
	Namespace string            `json:"namespace"`
	Secret    string            `json:"secret"`
	Type      string            `json:"type,omitempty"`      // Kubernetes' type; empty means Opaque
	Data      map[string]string `json:"data"`                // name in the Kubernetes Secret -> key here
	Restart   []string          `json:"restart,omitempty"`   // Deployments to restart after a change
	TakeOver  bool              `json:"take_over,omitempty"` // may replace a Secret that someone else made
}

const (
	maxTargets    = 500
	maxNamespaces = 50
	maxData       = 200
	maxRestart    = 20
)

var (
	label     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	subdomain = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	dataName  = regexp.MustCompile(`^[-._a-zA-Z0-9]{1,253}$`)
)

// types lists the Secret types that may be written, with the names each needs.
// Kubernetes gives others a meaning of its own: a service account token, for one.
var types = map[string][]string{
	"":                               nil,
	"kubernetes.io/tls":              {"tls.crt", "tls.key"},
	"kubernetes.io/dockerconfigjson": {".dockerconfigjson"},
}

func (c *Cluster) check() error {
	if len(c.Namespaces) == 0 || len(c.Namespaces) > maxNamespaces {
		return fmt.Errorf("a cluster needs between 1 and %d namespaces", maxNamespaces)
	}
	for _, n := range c.Namespaces {
		if !label.MatchString(n) {
			return fmt.Errorf("%q is not a namespace", n)
		}
	}
	return nil
}

func validObject(s string) bool { return len(s) <= 253 && subdomain.MatchString(s) }

func (s *State) isCluster(id string) bool {
	m := s.Members[id]
	return m != nil && m.Machine != nil && m.Machine.Cluster != nil
}

func (t *Target) uses(key string) bool {
	for _, k := range t.Data {
		if k == key {
			return true
		}
	}
	return false
}

func (s *State) checkTarget(t *Target) error {
	if !label.MatchString(t.Name) {
		return errors.New("a target's name has small letters, digits and dashes")
	}
	if !s.isCluster(t.Cluster) {
		return errors.New("the target's cluster is not in this environment")
	}
	if !slices.Contains(s.Members[t.Cluster].Machine.Cluster.Namespaces, t.Namespace) {
		return fmt.Errorf("the cluster may not write in the namespace %q", t.Namespace)
	}
	if !validObject(t.Secret) {
		return fmt.Errorf("%q is not a name for a Kubernetes Secret", t.Secret)
	}
	need, ok := types[t.Type]
	if !ok {
		return fmt.Errorf("Secrets of type %q are not supported", t.Type)
	}
	if len(t.Data) == 0 || len(t.Data) > maxData || len(t.Restart) > maxRestart {
		return fmt.Errorf("a target needs between 1 and %d keys, and at most %d Deployments to restart", maxData, maxRestart)
	}
	for _, n := range need {
		if t.Data[n] == "" {
			return fmt.Errorf("a Secret of type %s needs %s", t.Type, n)
		}
	}
	for n, k := range t.Data {
		if !dataName.MatchString(n) || n == "." || n == ".." {
			return fmt.Errorf("%q is not a name inside a Kubernetes Secret", n)
		}
		if !ValidKey(k) {
			return fmt.Errorf("bad key name %q", k)
		}
		if !s.CanRead(t.Cluster, k) {
			return fmt.Errorf("the cluster may not read %s", k)
		}
	}
	for _, d := range t.Restart {
		if !validObject(d) {
			return fmt.Errorf("%q is not a name for a Deployment", d)
		}
	}
	return nil
}

// AddCluster adds the agent of a cluster. It can read nothing yet.
func (t *Team) AddCluster(by *identity.Private, pub *identity.Public, namespaces []string) error {
	_, err := t.setMember(by, &Member{Public: pub, Grants: []Grant{}, Machine: &Machine{Cluster: &Cluster{Namespaces: namespaces}}})
	return err
}

// SetNamespaces changes where a cluster may write.
func (t *Team) SetNamespaces(by *identity.Private, id string, namespaces []string) error {
	if !t.State.isCluster(id) {
		return errors.New("no such cluster")
	}
	m := t.State.Members[id]
	_, err := t.setMember(by, &Member{Public: m.Public, Grants: m.Grants, Machine: &Machine{Cluster: &Cluster{Namespaces: namespaces}}})
	return err
}

// SetTarget adds or replaces a target and gives its cluster exactly the keys that
// its targets need. It returns the keys that the cluster can no longer read.
func (t *Team) SetTarget(by *identity.Private, n *Target) (exposed []string, err error) {
	next, err := t.clone()
	if err != nil {
		return nil, err
	}
	old := next.State.Targets[n.Name]
	if old != nil && old.Cluster != n.Cluster {
		return nil, fmt.Errorf("target %s belongs to another cluster: remove it first", n.Name)
	}
	for _, k := range n.Data {
		if next.State.Secrets[k] == nil {
			return nil, fmt.Errorf("there is no value for %s", k)
		}
	}
	// Wide enough for the old and the new target, then the change, then tight.
	if _, err := next.grant(by, n.Cluster, n); err != nil {
		return nil, err
	}
	if err := next.commit(by, Entry{Op: "target.put", Target: n}, nil); err != nil {
		return nil, err
	}
	if exposed, err = next.grant(by, n.Cluster, nil); err != nil {
		return nil, err
	}
	*t = *next
	return exposed, nil
}

// DeleteTarget removes a target. The agent then deletes the Kubernetes Secret.
func (t *Team) DeleteTarget(by *identity.Private, name string) (exposed []string, err error) {
	old := t.State.Targets[name]
	if old == nil {
		return nil, fmt.Errorf("no target named %q", name)
	}
	next, err := t.clone()
	if err != nil {
		return nil, err
	}
	if err := next.commit(by, Entry{Op: "target.delete", Name: name}, nil); err != nil {
		return nil, err
	}
	if exposed, err = next.grant(by, old.Cluster, nil); err != nil {
		return nil, err
	}
	*t = *next
	return exposed, nil
}

// grant lets a cluster read what its targets need, and extra.
func (t *Team) grant(by *identity.Private, id string, extra *Target) ([]string, error) {
	m := t.State.Members[id]
	if !t.State.isCluster(id) {
		return nil, errors.New("no such cluster")
	}
	var want []string
	add := func(x *Target) {
		for _, k := range x.Data {
			want = append(want, k)
		}
	}
	for _, x := range t.State.Targets {
		if x.Cluster == id {
			add(x)
		}
	}
	if extra != nil {
		add(extra)
	}
	slices.Sort(want)
	want = slices.Compact(want)
	var have []string
	for _, g := range m.Grants {
		have = append(have, g.Keys...)
	}
	if slices.Equal(have, want) {
		return nil, nil
	}
	n := &Member{Public: m.Public, Grants: []Grant{}, Machine: m.Machine}
	if len(want) > 0 {
		n.Grants = append(n.Grants, Grant{Role: RoleView, Keys: want})
	}
	return t.setMember(by, n)
}

// Release lets all clusters use the current version of a key.
func (t *Team) Release(by *identity.Private, key string) error {
	s := t.State.Secrets[key]
	if s == nil || len(s.First) == 0 {
		return fmt.Errorf("no rollout of %s is waiting", key)
	}
	if err := t.commit(by, Entry{Op: "secret.release", Key: key, Version: s.Version}, nil); err != nil {
		return err
	}
	for _, d := range t.builtFrom(by, key) { // they went out with it, so they follow it
		if x := t.State.Secrets[d.Key]; len(x.First) > 0 && len(t.firstOf(d.Template)) == 0 {
			if err := t.commit(by, Entry{Op: "secret.release", Key: d.Key, Version: x.Version}, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// Ready reports whether a cluster may use the current version of a key.
func (s *State) Ready(cluster, key string) bool {
	c := s.Secrets[key]
	return c != nil && (len(c.First) == 0 || slices.Contains(c.First, cluster))
}

// TargetsOf lists a cluster's targets by name.
func (s *State) TargetsOf(cluster string) []*Target {
	var out []*Target
	for _, t := range s.Targets {
		if t.Cluster == cluster {
			out = append(out, t)
		}
	}
	slices.SortFunc(out, func(a, b *Target) int {
		if a.Name < b.Name {
			return -1
		}
		return 1
	})
	return out
}
