// Package agent runs in a Kubernetes cluster. It takes signed changes from a hub,
// decrypts what is meant for this cluster, and keeps Kubernetes Secrets in step.
//
// It does not trust the hub: it checks every change against the team's own
// signatures. Applications do not depend on it: a Kubernetes Secret stays when
// the agent or the hub is gone.
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/pb"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
)

// Names of the agent's own objects, in its own namespace.
const (
	StateSecret = "onceenv-agent"  // its private key, and the last point in the history it has seen
	ConfigName  = "onceenv-config" // what the person who installed it told it
)

// Config is written once by `onceenv cluster add`, with that person's own access
// to the cluster. Nothing in it comes from the hub.
type Config struct {
	Server     string   `json:"server"`
	Connect    string   `json:"connect,omitempty"`
	CA         string   `json:"ca,omitempty"`
	Project    string   `json:"project"`
	Seq        int      `json:"seq"` // the history must contain this entry
	Head       string   `json:"head"`
	Member     string   `json:"member"`
	Namespaces []string `json:"namespaces"`
	Restart    bool     `json:"restart,omitempty"`
}

const (
	labelManaged = "app.kubernetes.io/managed-by"
	labelOwner   = "onceenv.dev/agent" // which agent wrote it
	annTarget    = "onceenv.dev/target"
	annVersions  = "onceenv.dev/versions"
	annRestart   = "onceenv.dev/restart"  // on a Secret: Deployments must catch up to this
	annRestarted = "restart.onceenv.dev/" // and the target's name, on a Deployment: it did
)

// Agent is one cluster's agent.
type Agent struct {
	Kube      *Kube
	Namespace string // its own
	Version   string
	Resync    time.Duration // how often to look for edits by hand; 0 means a minute
	Heartbeat time.Duration // how often to report without news; 0 means five minutes
	Log       *log.Logger

	key  *identity.Private
	id   string
	cfg  *Config
	team *team.Team
	pin  pin

	said     string // the last report, without its time
	saidAt   time.Time
	lastTime int64
}

var errWaiting = errors.New("waiting for `onceenv cluster add` to finish")

type pin struct {
	Project string `json:"project"`
	Seq     int    `json:"seq"`
	Hash    string `json:"hash"`
}

// Run works until ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	if a.Resync <= 0 {
		a.Resync = time.Minute
	}
	if a.Heartbeat <= 0 {
		a.Heartbeat = 5 * time.Minute
	}
	wait := time.Second
	for ctx.Err() == nil {
		began := time.Now()
		err := a.session(ctx)
		if ctx.Err() != nil {
			break
		}
		if time.Since(began) > time.Minute {
			wait = time.Second
		}
		a.Log.Printf("%v", err)
		switch {
		case errors.Is(err, errWaiting): // someone sits in front of it
			wait = 2 * time.Second
		case errors.Is(err, remote.ErrDenied): // asking more often does not help
			wait = time.Minute
		}
		if a.team != nil { // without a hub, still undo edits by hand
			a.reconcile(ctx)
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait/2 + rand.N(wait)):
		}
		wait = min(2*wait, time.Minute)
	}
	return nil
}

// setup reads the agent's own objects. The key is made here, in the cluster, and
// never leaves it.
func (a *Agent) setup(ctx context.Context) error {
	st := &Secret{}
	if err := a.Kube.do(ctx, "GET", secretPath(a.Namespace, StateSecret), nil, st); err != nil {
		return fmt.Errorf("the agent's own Secret %s: %w", StateSecret, err)
	}
	if a.key == nil {
		if b := st.Data["identity"]; len(b) > 0 {
			k := &identity.Private{}
			if err := json.Unmarshal(b, k); err != nil {
				return errors.New("the agent's key is damaged")
			}
			a.key = k
		} else {
			k, err := identity.Generate("cluster")
			if err != nil {
				return err
			}
			pub, err := k.Public()
			if err != nil {
				return err
			}
			b, err := json.Marshal(k)
			if err != nil {
				return err
			}
			if st.Data == nil {
				st.Data = map[string][]byte{}
			}
			st.Data["identity"], st.Data["public"] = b, []byte(pub.String())
			st.APIVersion, st.Kind = "v1", "Secret"
			if err := a.Kube.do(ctx, "PUT", secretPath(a.Namespace, StateSecret), st, st); err != nil {
				return fmt.Errorf("cannot store the agent's new key: %w", err)
			}
			a.key = k
			a.Log.Print("made a new key")
		}
		pub, err := a.key.Public()
		if err != nil {
			return err
		}
		a.id = pub.ID()
	}
	cm := &ConfigMap{}
	if err := a.Kube.do(ctx, "GET", path("/api/v1", a.Namespace, "configmaps", ConfigName), nil, cm); err != nil && !errors.Is(err, errNotFound) {
		return err
	}
	if cm.Data["config.json"] == "" {
		return errWaiting
	}
	c := &Config{}
	if err := json.Unmarshal([]byte(cm.Data["config.json"]), c); err != nil {
		return errors.New("the agent's configuration is damaged")
	}
	if !remote.IsHash(c.Project) || !remote.IsHash(c.Head) || c.Seq < 0 || c.Member != a.id {
		return errors.New("the agent's configuration is not for this agent's key: run `onceenv cluster add` again")
	}
	if a.cfg != nil && a.cfg.Project != c.Project {
		a.team = nil
	}
	a.cfg = c
	a.pin = pin{}
	if b := st.Data["pin"]; len(b) > 0 {
		var p pin
		if json.Unmarshal(b, &p) != nil || (p.Project == c.Project && !remote.IsHash(p.Hash)) {
			return errors.New("the agent's note of what it has seen is damaged")
		}
		if p.Project == c.Project {
			a.pin = p
		}
	}
	return nil
}

func (a *Agent) savePin(ctx context.Context) error {
	seq, h := a.team.Head()
	p := pin{a.cfg.Project, seq, h}
	if p == a.pin {
		return nil
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if err := a.Kube.do(ctx, "PATCH", secretPath(a.Namespace, StateSecret), map[string]any{"data": map[string][]byte{"pin": b}}, nil); err != nil {
		return fmt.Errorf("cannot note what was seen: %w", err)
	}
	a.pin = p
	return nil
}

// session is one connection to the hub.
func (a *Agent) session(ctx context.Context) error {
	if err := a.setup(ctx); err != nil {
		return err
	}
	var ca []byte
	if a.cfg.CA != "" {
		ca = []byte(a.cfg.CA)
	}
	hub := &remote.Hub{Server: a.cfg.Server, Connect: a.cfg.Connect, CA: ca, Key: a.key}
	have := remote.Have{Project: a.cfg.Project, Seq: -1}
	if a.team != nil {
		have.Seq, have.Hash = a.team.Head()
	}
	octx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	conn, err := hub.Open(octx, have)
	if err != nil {
		return err
	}
	defer conn.Close()
	a.said = "" // tell a hub that may have forgotten
	greeted := false
	for {
		rctx, cancel := context.WithTimeout(ctx, a.Resync)
		ch, err := conn.Recv(rctx)
		late := rctx.Err() != nil && ctx.Err() == nil
		cancel()
		switch {
		case err == nil:
			if err := a.accept(ch); err != nil {
				return fmt.Errorf("the hub's answer was rejected: %w", err)
			}
			// Note it before acting on it, or a restart could go back.
			if err := a.savePin(ctx); err != nil {
				return err
			}
			if greeted && len(ch.Entries) == 0 {
				continue // the hub must not decide how often this agent asks Kubernetes
			}
			if !greeted {
				greeted = true
				seq, _ := a.team.Head()
				a.Log.Printf("connected to %s (%s), at change %d", a.cfg.Server, cmpOr(a.cfg.Connect, "https"), seq)
			}
		case late: // nothing new: look after the Secrets
		default:
			return err
		}
		if a.team == nil {
			continue
		}
		if err := a.tell(ctx, conn, a.reconcile(ctx)); err != nil {
			return err
		}
	}
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (a *Agent) accept(ch *pb.Changes) error {
	t, err := remote.Apply(a.team, ch, a.id)
	if err != nil {
		return err
	}
	if t.ID() != a.cfg.Project {
		return errors.New("it is a different project")
	}
	if !t.Contains(a.cfg.Seq, a.cfg.Head) {
		return errors.New("it is older than this installation, or a different history")
	}
	if a.pin.Hash != "" && !t.Contains(a.pin.Seq, a.pin.Hash) {
		return remote.ErrBehind
	}
	if m := t.State.Members[a.id]; m == nil || m.Machine == nil || m.Machine.Cluster == nil {
		return errors.New("this cluster is no longer in the team")
	}
	a.team = t
	return nil
}

func (a *Agent) tell(ctx context.Context, conn remote.Conn, ts []*pb.TargetStatus) error {
	seq, h := a.team.Head()
	st := &pb.ReportStatement{Project: a.cfg.Project, Head: int64(seq), HeadHash: h, Targets: ts, Agent: a.Version}
	said, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if string(said) == a.said && time.Since(a.saidAt) < a.Heartbeat {
		return nil
	}
	a.lastTime = max(a.lastTime+1, time.Now().UnixMilli())
	st.Time = a.lastTime
	r, err := remote.SignReport(a.key, st)
	if err != nil {
		return err
	}
	if err := conn.Report(ctx, r); err != nil {
		return err
	}
	a.said, a.saidAt = string(said), time.Now()
	return nil
}

// owner is the label value that marks this agent's Secrets.
func (a *Agent) owner() string { return a.id[:32] }

// reconcile makes the Kubernetes Secrets what the team's log says, and describes
// the outcome of each target.
func (a *Agent) reconcile(ctx context.Context) []*pb.TargetStatus {
	var out []*pb.TargetStatus
	keep := map[string]bool{}
	for _, t := range a.team.State.TargetsOf(a.id) {
		keep[t.Namespace+"/"+t.Secret] = true
		st := &pb.TargetStatus{Name: t.Name}
		out = append(out, st)
		if err := a.target(ctx, t, st); err != nil {
			st.State, st.Detail = pb.TargetStatus_STATE_FAILED, clip(err.Error())
		}
	}
	for _, ns := range a.cfg.Namespaces {
		if err := a.prune(ctx, ns, keep); err != nil && ctx.Err() == nil {
			a.Log.Printf("cleaning up in %s: %v", ns, err)
		}
	}
	return out
}

func clip(s string) string {
	if len(s) > 300 {
		return strings.ToValidUTF8(s[:300], "") + "..."
	}
	return s
}

func (a *Agent) target(ctx context.Context, t *team.Target, st *pb.TargetStatus) error {
	if t.Namespace == a.Namespace { // its own key is there
		return errors.New("a target cannot be in the agent's own namespace")
	}
	if !slices.Contains(a.cfg.Namespaces, t.Namespace) {
		return fmt.Errorf("this agent was not installed for the namespace %s", t.Namespace)
	}
	p := secretPath(t.Namespace, t.Secret)
	old := &Secret{}
	err := a.Kube.do(ctx, "GET", p, nil, old)
	exists := err == nil
	if err != nil && !errors.Is(err, errNotFound) {
		return err
	}
	mine := exists && old.Meta.Labels[labelOwner] == a.owner()
	if exists && !mine && !t.TakeOver {
		return fmt.Errorf("the Secret %s/%s is already there and is not from this agent. To replace it, set the target again with --take-over", t.Namespace, t.Secret)
	}
	if mine {
		st.Versions = parseVersions(old.Meta.Annotations[annVersions])
	}
	want := &Secret{APIVersion: "v1", Kind: "Secret", Type: cmpOr(t.Type, "Opaque"), Data: map[string][]byte{},
		Meta: Meta{Name: t.Secret, Namespace: t.Namespace, Labels: map[string]string{labelManaged: "onceenv", labelOwner: a.owner()},
			Annotations: map[string]string{annTarget: t.Name}}}
	versions := map[string]uint32{}
	for name, key := range t.Data {
		if !a.team.State.Ready(a.id, key) {
			st.State, st.Detail = pb.TargetStatus_STATE_WAITING, key+" goes to other clusters first"
			return nil
		}
		v, err := a.team.Read(a.key, key) // all or nothing: the old Secret stays if one fails
		if err != nil {
			return err
		}
		want.Data[name], versions[key] = []byte(v), uint32(a.team.State.Secrets[key].Version)
	}
	want.Meta.Annotations[annVersions] = formatVersions(versions)
	st.State = pb.TargetStatus_STATE_APPLIED

	switch {
	case !exists:
		err = a.Kube.do(ctx, "POST", secretPath(t.Namespace, ""), want, nil)
	case old.Type != want.Type: // Kubernetes does not let a type change
		if err = a.Kube.do(ctx, "DELETE", p, map[string]any{"preconditions": map[string]string{"uid": old.Meta.UID}}, nil); err == nil {
			err = a.Kube.do(ctx, "POST", secretPath(t.Namespace, ""), want, nil)
		}
	default:
		same := maps.EqualFunc(old.Data, want.Data, func(x, y []byte) bool { return string(x) == string(y) })
		if r := old.Meta.Annotations[annRestart]; mine && r != "" {
			want.Meta.Annotations[annRestart] = r
		}
		if same && mine && old.Meta.Annotations[annVersions] == want.Meta.Annotations[annVersions] && old.Meta.Annotations[annTarget] == t.Name {
			break
		}
		if !same {
			want.Meta.Annotations[annRestart] = a.mark(t, want.Meta.Annotations[annVersions])
			if mine && old.Meta.Annotations[annVersions] == want.Meta.Annotations[annVersions] {
				a.Log.Printf("%s/%s was changed by hand: put back", t.Namespace, t.Secret)
			}
		}
		// Labels and annotations of other tools stay.
		for k, v := range old.Meta.Labels {
			if want.Meta.Labels[k] == "" {
				want.Meta.Labels[k] = v
			}
		}
		for k, v := range old.Meta.Annotations {
			if _, ok := want.Meta.Annotations[k]; !ok && !strings.HasPrefix(k, "onceenv.dev/") && !strings.HasPrefix(k, "kubectl.kubernetes.io/last-applied") {
				want.Meta.Annotations[k] = v // last-applied can hold the old values in plain text
			}
		}
		want.Meta.ResourceVersion = old.Meta.ResourceVersion
		err = a.Kube.do(ctx, "PUT", p, want, nil)
	}
	if err != nil {
		return err
	}
	if fmt.Sprint(st.Versions) != fmt.Sprint(versions) {
		a.Log.Printf("%s/%s now has %s", t.Namespace, t.Secret, formatVersions(versions))
	}
	st.Versions = versions
	return a.restart(ctx, t, want.Meta.Annotations[annRestart], st)
}

// mark names the values of a target without showing them. Versions alone do not: a
// key that is deleted and made again starts at 1.
func (a *Agent) mark(t *team.Target, versions string) string {
	h := sha256.New()
	for _, n := range slices.Sorted(maps.Keys(t.Data)) {
		fmt.Fprintln(h, n, a.team.State.Secrets[t.Data[n]].Commit)
	}
	return versions + "#" + hex.EncodeToString(h.Sum(nil)[:6])
}

// restart rolls the target's Deployments, once for each change. What is due is
// written on the Secret, so an agent that stops in between does it later.
func (a *Agent) restart(ctx context.Context, t *team.Target, due string, st *pb.TargetStatus) error {
	if len(t.Restart) == 0 {
		return nil
	}
	if !a.cfg.Restart {
		st.Detail = "written, but this agent may not restart Deployments: install it with --allow-restart"
		return nil
	}
	key := annRestarted + t.Name
	for _, d := range t.Restart {
		dep := &Deployment{}
		err := a.Kube.do(ctx, "GET", deploymentPath(t.Namespace, d), nil, dep)
		if errors.Is(err, errNotFound) {
			st.Detail = "written, but there is no Deployment " + d
			continue
		}
		if err != nil {
			return fmt.Errorf("the Secret is written, but: %w", err)
		}
		if due == "" || dep.Spec.Template.Meta.Annotations[key] == due { // pods wait for a Secret that is new
			continue
		}
		patch := map[string]any{"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{"annotations": map[string]string{key: due}}}}}
		if err := a.Kube.do(ctx, "PATCH", deploymentPath(t.Namespace, d), patch, nil); err != nil {
			return fmt.Errorf("the Secret is written, but: %w", err)
		}
		a.Log.Printf("restarting %s/%s", t.Namespace, d)
	}
	return nil
}

// prune deletes this agent's Secrets that no target wants any more.
func (a *Agent) prune(ctx context.Context, ns string, keep map[string]bool) error {
	var l struct{ Items []Secret }
	if err := a.Kube.do(ctx, "GET", secretPath(ns, "")+"?labelSelector="+labelOwner+"%3D"+a.owner(), nil, &l); err != nil {
		return err
	}
	for _, s := range l.Items {
		if s.Meta.Labels[labelOwner] != a.owner() || keep[ns+"/"+s.Meta.Name] {
			continue
		}
		err := a.Kube.do(ctx, "DELETE", secretPath(ns, s.Meta.Name), map[string]any{"preconditions": map[string]string{"uid": s.Meta.UID}}, nil)
		if err != nil && !errors.Is(err, errNotFound) {
			return err
		}
		a.Log.Printf("deleted %s/%s: no target wants it", ns, s.Meta.Name)
	}
	return nil
}

func formatVersions(m map[string]uint32) string {
	var out []string
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return strings.Join(out, ",")
}

func parseVersions(s string) map[string]uint32 {
	m := map[string]uint32{}
	for _, p := range strings.Split(s, ",") {
		if k, v, ok := strings.Cut(p, "="); ok {
			n, _ := strconv.ParseUint(v, 10, 32)
			m[k] = uint32(n)
		}
	}
	return m
}
