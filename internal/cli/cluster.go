package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Abhishek-Punhani/onceenv/internal/agent"
	"github.com/Abhishek-Punhani/onceenv/internal/app"
	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/pb"
	"github.com/Abhishek-Punhani/onceenv/internal/project"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
)

// envCommands take --env.
var envCommands = map[string]bool{"set": true, "get": true, "rm": true, "status": true, "allow": true, "run": true, "team": true, "member": true,
	"policy": true, "broker": true, "server": true, "machine": true, "cluster": true, "target": true, "release": true, "undo": true, "render": true}

func inEnv(env string) string {
	if env == "" {
		return ""
	}
	return " in " + env
}

func envFlag(env string) string {
	if env == "" {
		return ""
	}
	return " --env " + env
}

// inEnv makes --env mean the team's value: an environment has no other.
func (w *where) inEnv(x *ctx) error {
	if x.env == "" {
		return nil
	}
	if w.project || w.service != "" {
		return errors.New("--project and --service are for your own values on this computer, and --env is for shared ones")
	}
	w.team = true
	return nil
}

func (x *ctx) noWaitFlag(f *flag.FlagSet) {
	f.BoolVar(&x.noWait, "no-wait", false, "do not wait until the clusters confirm")
}

func commitHint(c *project.Config) string {
	if c.Environment != "" {
		return "" // it is not in git
	}
	return " Commit " + c.TeamFile() + "."
}

// edit changes the team, on the hub if this team has one that matters, and then
// asks the clusters whether they have it.
func (x *ctx) edit(c *project.Config, fn func(*teamT, *privT) error, done func(*teamT)) (*teamT, error) {
	return x.change(c, false, fn, done)
}

func (x *ctx) editOnHub(c *project.Config, fn func(*teamT, *privT) error, done func(*teamT)) (*teamT, error) {
	return x.change(c, true, fn, done)
}

func (x *ctx) change(c *project.Config, hub bool, fn func(*teamT, *privT) error, done func(*teamT)) (*teamT, error) {
	ctx, stop := timeout()
	defer stop()
	t, before, err := x.app.Change(ctx, c, hub, fn)
	if t == nil || (err != nil && errors.Is(err, remote.ErrDenied)) {
		if errors.Is(err, remote.ErrDenied) {
			err = fmt.Errorf("%w. If this team is not on the server yet: onceenv server push --create%s", err, envFlag(x.env))
		}
		return nil, err
	}
	if done != nil {
		done(t)
	}
	if err != nil {
		return t, err
	}
	if !hub && !app.OnHub(c, t) {
		x.pushHint(c)
		return t, nil
	}
	x.before = before
	return t, x.confirmed(c, t)
}

// confirmed waits until every cluster has the last change, and says what it did.
func (x *ctx) confirmed(c *project.Config, t *teamT) error {
	if x.noWait || x.noWaitOnce || !app.HasClusters(t) {
		return nil
	}
	seq, _ := t.Head()
	ctx, stop := context.WithTimeout(context.Background(), app.ConfirmWithin)
	defer stop()
	told, now := map[string]bool{}, app.Wants(t)
	var missing, failed []string
	err := x.app.Watch(ctx, c, t, func(all []app.ClusterStatus) bool {
		missing = nil
		for _, s := range all {
			if s.Seq < seq {
				missing = append(missing, s.Name)
				continue
			}
			if told[s.Name] {
				continue
			}
			told[s.Name] = true
			fmt.Fprintf(x.out, "  %s has this change\n", s.Name)
			for _, n := range slices.Sorted(maps.Keys(s.Targets)) {
				switch y := s.Targets[n]; y.State {
				case pb.TargetStatus_STATE_FAILED:
					if x.before[n] == now[n] { // not the fault of this change
						fmt.Fprintf(x.out, "    %s still fails, as before this change: %s\n", n, app.Clean(y.Detail))
						continue
					}
					failed = append(failed, s.Name+"/"+n)
					fmt.Fprintf(x.out, "    %s FAILED, the old Secret stays: %s\n", n, app.Clean(y.Detail))
				case pb.TargetStatus_STATE_WAITING:
					fmt.Fprintf(x.out, "    %s waits: %s\n", n, app.Clean(y.Detail))
				default:
					if y.Detail != "" {
						fmt.Fprintf(x.out, "    %s: %s\n", n, app.Clean(y.Detail))
					}
				}
			}
		}
		return len(missing) == 0
	})
	if errors.Is(err, context.DeadlineExceeded) || (err != nil && len(missing) > 0) {
		return fmt.Errorf("the change is saved, but not confirmed by %s. Look again with: onceenv cluster status%s", strings.Join(missing, ", "), envFlag(x.env))
	}
	if err != nil {
		return fmt.Errorf("the change is saved, but the clusters could not be asked: %w", err)
	}
	if len(failed) > 0 {
		return fmt.Errorf("the change is saved, but %s could not use it", strings.Join(failed, ", "))
	}
	return nil
}

func clusterID(t *teamT, name string) (string, error) {
	id, err := app.FindMember(t, name)
	if err == nil && (t.State.Members[id].Machine == nil || t.State.Members[id].Machine.Cluster == nil) {
		err = fmt.Errorf("%s is not a cluster", name)
	}
	return id, err
}

func clusterIDs(t *teamT, names []string) ([]string, error) {
	var out []string
	for _, n := range names {
		id, err := clusterID(t, n)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

func cmdEnv(x *ctx, args []string) error {
	pos, err := x.flags("env", args, nil)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errUsage
	}
	switch pos[0] {
	case "list":
		c, err := x.config()
		if err != nil {
			return err
		}
		rows := [][]string{{"ENVIRONMENT", "FILE"}, {"(usual)", project.TeamName}}
		for _, n := range slices.Sorted(maps.Keys(c.Environments)) {
			e, err := c.For(n)
			if err != nil {
				return err
			}
			rows = append(rows, []string{n, e.TeamFile()})
		}
		x.table(rows...)
		return nil
	case "create":
		if len(pos) != 2 {
			return errUsage
		}
		x.env, x.newEnv = pos[1], true
		c, err := x.both()
		if err != nil {
			return err
		}
		// The file has the names of production keys, which not everyone with the
		// repository should see. The hub keeps it.
		if err := ignore(c.Root, c.TeamFile()); err != nil {
			return err
		}
		if _, err := x.app.CreateTeam(c); err != nil {
			return err
		}
		fmt.Fprintf(x.out, "Created %s. It has its own people, values and clusters, and never borrows a value from elsewhere.\n"+
			"Commit onceenv.toml and .gitignore. %s stays out of git, because it names the keys: the hub keeps it.\n", x.env, c.TeamFile())
		if c.Server.URL == "" {
			fmt.Fprintln(x.out, "Next: onceenv server set https://...")
		}
		fmt.Fprintf(x.out, "Then: onceenv server push --create --env %s\n", x.env)
		return nil
	}
	return errUsage
}

func ignore(root, name string) error {
	p := filepath.Join(root, ".gitignore")
	b, err := os.ReadFile(p)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(l) == "/"+name {
			return nil
		}
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if len(b) > 0 && b[len(b)-1] != '\n' {
		name = "\n/" + name
	} else {
		name = "/" + name
	}
	_, err = fmt.Fprintln(f, name)
	return errors.Join(err, f.Close())
}

// kubectl uses the person's own access to the cluster, as they set it up.
type kubectl struct{ context string }

func (k kubectl) run(in []byte, args ...string) ([]byte, error) {
	if k.context != "" {
		args = append([]string{"--context", k.context}, args...)
	}
	return runKubectl(in, args)
}

// runKubectl is replaced in tests.
var runKubectl = func(in []byte, args []string) ([]byte, error) {
	c := exec.Command("kubectl", args...)
	c.Stdin = bytes.NewReader(in)
	var out, errw bytes.Buffer
	c.Stdout, c.Stderr = &out, &errw
	if err := c.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, errors.New("kubectl was not found: onceenv uses it to reach your cluster")
		}
		return nil, fmt.Errorf("kubectl: %s", strings.TrimSpace(errw.String()))
	}
	return out.Bytes(), nil
}

func cmdCluster(x *ctx, args []string) error {
	var namespaces, image, connect, kctx, ownNS, caFile, pull string
	var restart, replace, uninstall, installed bool
	pos, err := x.flags("cluster", args, func(f *flag.FlagSet) {
		f.StringVar(&namespaces, "namespaces", "", "add: where the agent may write Secrets, and nowhere else")
		f.StringVar(&image, "image", "", "add: the agent's container image")
		f.StringVar(&pull, "image-pull-policy", "IfNotPresent", "add: Never, IfNotPresent or Always")
		f.StringVar(&connect, "connect", "", "add: https (the default), grpc://host:port or wire://host:port")
		f.StringVar(&kctx, "context", "", "the kubectl context of the cluster (default: the current one)")
		f.StringVar(&ownNS, "agent-namespace", "onceenv", "the agent's own namespace")
		f.StringVar(&caFile, "ca", os.Getenv(remote.EnvCAFile), "add: the hub's CA certificate, if it is not a public one")
		f.BoolVar(&restart, "allow-restart", false, "add: let the agent restart Deployments. This right also lets it change what runs there")
		f.BoolVar(&installed, "installed", false, "add: the agent is there already, from the Helm chart or from git")
		f.BoolVar(&replace, "replace", false, "add: the cluster lost its agent's key. Move its targets to the new one")
		f.BoolVar(&uninstall, "uninstall", false, "rm: also delete the agent. The Secrets it wrote stay")
		x.noWaitFlag(f)
	})
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errUsage
	}
	i := &install{namespace: ownNS, namespaces: csv(namespaces), image: image, pull: pull, restart: restart}
	k := kubectl{kctx}
	if slices.Contains(i.namespaces, ownNS) {
		return fmt.Errorf("%s holds the agent's own key: apps, and their Secrets, belong in another namespace", ownNS)
	}
	if pos[0] == "manifest" { // for people who install through git
		if len(i.namespaces) == 0 || image == "" {
			return errUsage
		}
		_, err := x.out.Write(list(i.objects()...))
		return err
	}
	c, t, err := x.team()
	if err != nil {
		return err
	}
	switch pos[0] {
	case "status":
		return x.clusterStatus(c, t)
	case "rm":
		if len(pos) != 2 {
			return errUsage
		}
		id, err := clusterID(t, pos[1])
		if err != nil {
			return err
		}
		var release string
		if uninstall {
			if release, err = k.release(ownNS); err != nil {
				return err
			}
		}
		var lost []string
		if _, err := x.editOnHub(c, func(t *teamT, me *privT) (err error) {
			lost, err = t.RemoveMember(me, id)
			return err
		}, func(*teamT) {
			fmt.Fprintf(x.out, "Removed %s. The hub refuses it from now on. The Secrets in the cluster stay, so its apps keep running.\n", pos[1])
			x.exposed(pos[1], lost)
		}); err != nil {
			return err
		}
		if release != "" {
			fmt.Fprintf(x.out, "Helm installed the agent, so Helm has to delete it: helm uninstall %s -n %s\n", release, ownNS)
			return nil
		}
		if uninstall {
			if _, err := k.run(nil, "-n", ownNS, "delete", "deployment,rolebinding,role,serviceaccount,configmap,secret", "-l", "app.kubernetes.io/name="+agentName, "--ignore-not-found"); err != nil {
				return err
			}
			// By name: another agent may work in the same namespace, with the same labels.
			for _, ns := range t.State.Members[id].Machine.Cluster.Namespaces {
				if _, err := k.run(nil, "-n", ns, "delete", "rolebinding,role", i.role(), "--ignore-not-found"); err != nil {
					return err
				}
			}
			fmt.Fprintf(x.out, "Deleted the agent. The namespace %s is still there.\n", ownNS)
		}
		return nil
	case "add":
	default:
		return errUsage
	}
	if installed {
		if len(i.namespaces) > 0 || image != "" || restart {
			return errors.New("with --installed, the namespaces, the image and the right to restart come from what is installed")
		}
		if err := i.fromCluster(k); err != nil {
			return err
		}
	} else if release, err := k.release(ownNS); image != "" && err == nil && release != "" {
		return fmt.Errorf("Helm installed the agent in %s: change it with helm upgrade %s, and use --installed here", ownNS, release)
	}
	if len(pos) != 2 || len(i.namespaces) == 0 || (image == "" && !installed) {
		return errUsage
	}
	name := pos[1]
	if !project.ValidName(name) {
		return errors.New("a cluster's name may have letters, digits, dots, dashes and underscores")
	}
	if _, _, err := remote.ParseConnect(connect); err != nil {
		return err
	}
	if !t.State.CanManage(mustID(x)) {
		return errors.New("only a manager or an owner can add a cluster")
	}
	server, err := remote.ServerURL(c.Server.URL)
	if err != nil {
		return errors.New("this project has no server yet: run `onceenv server set https://...`")
	}
	var ca []byte
	if caFile != "" {
		if ca, err = os.ReadFile(caFile); err != nil {
			return err
		}
	}
	old, err := app.FindMember(t, name)
	if err != nil {
		old = ""
	} else if _, err := clusterID(t, name); err != nil {
		return fmt.Errorf("there is already a member named %q", name)
	}
	if !installed {
		fmt.Fprintf(x.out, "Installing the agent in the namespace %s ...\n", ownNS)
		if _, err := k.run(list(i.objects()...), "apply", "-f", "-"); err != nil {
			return err
		}
	}
	// The key is read with this person's own access, and not through the hub: so
	// the hub cannot put its own key in the place of the cluster's.
	pub, err := x.agentKey(k, ownNS)
	if err != nil {
		return err
	}
	pub.Name = name
	id := pub.ID()
	if old != "" && old != id && !replace {
		return fmt.Errorf("%s is already in the team with another key. If the cluster lost its key, or was built anew, run this again with --replace", name)
	}
	for other, m := range t.State.Members {
		if other == id && old == "" {
			return fmt.Errorf("this cluster is already in the team as %q", m.Public.Name)
		}
	}
	x.noWaitOnce = true
	nt, err := x.editOnHub(c, func(t *teamT, me *privT) error {
		if old == id && slices.Equal(t.State.Members[id].Machine.Cluster.Namespaces, i.namespaces) {
			return nil // installed again, for a new image or connection
		}
		if old == id {
			return t.SetNamespaces(me, id, i.namespaces)
		}
		var move []*team.Target
		if old != "" {
			move = t.State.TargetsOf(old)
			if _, err := t.RemoveMember(me, old); err != nil {
				return err
			}
		}
		if err := t.AddCluster(me, pub, i.namespaces); err != nil {
			return err
		}
		for _, x := range move {
			n := *x
			n.Cluster, n.TakeOver = id, true
			if _, err := t.SetTarget(me, &n); err != nil {
				return err
			}
		}
		return nil
	}, func(*teamT) {})
	x.noWaitOnce = false
	if nt == nil {
		return err
	}
	seq, h := nt.Head()
	cm, err := i.config(&agent.Config{Server: server, Connect: connect, CA: string(ca), Project: nt.ID(), Seq: seq, Head: h, Member: id, Namespaces: i.namespaces, Restart: i.restart})
	if err != nil {
		return err
	}
	if _, err := k.run(list(cm), "apply", "-f", "-"); err != nil {
		return err
	}
	if old == id { // it reads its configuration when it starts
		if _, err := k.run(nil, "-n", ownNS, "rollout", "restart", "deployment/"+agentName); err != nil {
			return err
		}
	}
	fmt.Fprintf(x.out, "Added %s (%s). It can read nothing until you give it a target.\n", name, identity.Fingerprint(id))
	if err := x.confirmed(c, nt); err != nil {
		return err
	}
	fmt.Fprintf(x.out, "Next: onceenv target set NAME --cluster %s --namespace %s --secret NAME --keys KEY,...%s\n", name, i.namespaces[0], envFlag(x.env))
	fmt.Fprintln(x.out, "Also turn on encryption of Secrets in the cluster: Kubernetes stores them in plain text unless told otherwise.")
	return nil
}

// release is the Helm release that owns the agent, if one does.
func (k kubectl) release(ns string) (string, error) {
	d, err := k.deployment(ns)
	if d == nil || d.Meta.Labels["app.kubernetes.io/managed-by"] != "Helm" {
		return "", err
	}
	return d.Meta.Labels["app.kubernetes.io/instance"], nil
}

type deployment struct {
	Meta agent.Meta `json:"metadata"`
}

// deployment is nil if the agent is not installed.
func (k kubectl) deployment(ns string) (*deployment, error) {
	b, err := k.run(nil, "-n", ns, "get", "deployment", agentName, "--ignore-not-found", "-o", "json")
	if err != nil || len(bytes.TrimSpace(b)) == 0 {
		return nil, err
	}
	d := &deployment{}
	return d, json.Unmarshal(b, d)
}

// fromCluster reads what the installer allowed: the agent's rights end there.
func (i *install) fromCluster(k kubectl) error {
	d, err := k.deployment(i.namespace)
	if err != nil {
		return err
	}
	if d == nil {
		return fmt.Errorf("there is no agent in the namespace %s: install the chart first, or leave out --installed", i.namespace)
	}
	i.namespaces, i.restart = csv(d.Meta.Annotations[annNamespaces]), d.Meta.Annotations[annRestart] == "true"
	if len(i.namespaces) == 0 {
		return errors.New("the agent's Deployment does not say where it may write: it needs the annotation " + annNamespaces)
	}
	if slices.Contains(i.namespaces, i.namespace) {
		return fmt.Errorf("%s holds the agent's own key: apps, and their Secrets, belong in another namespace", i.namespace)
	}
	return nil
}

func mustID(x *ctx) string {
	p, err := x.app.Me()
	if err != nil {
		return ""
	}
	return p.ID()
}

func (x *ctx) agentKey(k kubectl, ns string) (*identity.Public, error) {
	deadline := time.Now().Add(2 * time.Minute)
	for {
		b, err := k.run(nil, "-n", ns, "get", "secret", agent.StateSecret, "-o", "jsonpath={.data.public}")
		if err != nil {
			return nil, err
		}
		if len(b) > 0 {
			raw, err := base64.StdEncoding.DecodeString(string(b))
			if err != nil {
				return nil, errors.New("the agent's public key is damaged")
			}
			return identity.Parse(string(raw))
		}
		if time.Now().After(deadline) {
			why, _ := k.run(nil, "-n", ns, "get", "pods", "-l", "app.kubernetes.io/name="+agentName)
			return nil, fmt.Errorf("the agent did not start within 2 minutes:\n%s", why)
		}
		time.Sleep(time.Second)
	}
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	d := time.Since(t).Round(time.Second)
	if d < 0 {
		return "its clock is ahead"
	}
	return d.String() + " ago"
}

func (x *ctx) clusterStatus(c *project.Config, _ *teamT) error {
	ctx, stop := timeout()
	defer stop()
	p, err := x.app.Pull(ctx, c, false)
	if err != nil {
		return err
	}
	t := p.Team
	if !app.HasClusters(t) {
		fmt.Fprintln(x.out, "No clusters yet: onceenv cluster add")
		return nil
	}
	seq, _ := t.Head()
	return x.app.Watch(ctx, c, t, func(all []app.ClusterStatus) bool {
		rows := [][]string{{"CLUSTER", "LAST HEARD", "TARGET", "SECRET", "STATE"}}
		for _, s := range all {
			name, heard := s.Name, ago(s.Heard)
			if s.Seq >= 0 && s.Seq < seq {
				heard += fmt.Sprintf(", %d changes behind", seq-s.Seq)
			}
			ts := t.State.TargetsOf(s.ID)
			if len(ts) == 0 {
				rows = append(rows, []string{name, heard, "-", "", ""})
			}
			for _, tg := range ts {
				words, _ := app.TargetState(t, tg, s.Targets[tg.Name])
				rows = append(rows, []string{name, heard, tg.Name, tg.Namespace + "/" + tg.Secret, words})
				name, heard = "", ""
			}
		}
		x.table(rows...)
		return true
	})
}

func cmdTarget(x *ctx, args []string) error {
	var cluster, ns, secret, keys, typ, restart, kctx string
	var take bool
	pos, err := x.flags("target", args, func(f *flag.FlagSet) {
		f.StringVar(&cluster, "cluster", "", "the cluster")
		f.StringVar(&ns, "namespace", "", "the namespace in it")
		f.StringVar(&secret, "secret", "", "the name of the Kubernetes Secret")
		f.StringVar(&keys, "keys", "", "set: the keys in it. NAME=KEY gives a key another name, for example tls.crt=TLS_CERT")
		f.StringVar(&typ, "type", "", "set: kubernetes.io/tls or kubernetes.io/dockerconfigjson, if it is one of these")
		f.StringVar(&restart, "restart", "", "Deployments to restart after a change")
		f.StringVar(&kctx, "context", "", "import: the kubectl context of the cluster")
		f.BoolVar(&take, "take-over", false, "set: replace a Secret of this name that is already there")
		x.noWaitFlag(f)
	})
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errUsage
	}
	c, t, err := x.team()
	if err != nil {
		return err
	}
	if pos[0] == "list" {
		rows := [][]string{{"TARGET", "CLUSTER", "SECRET", "KEYS", "RESTARTS"}}
		for _, n := range slices.Sorted(maps.Keys(t.State.Targets)) {
			g := t.State.Targets[n]
			var ks []string
			for _, d := range slices.Sorted(maps.Keys(g.Data)) {
				if d != g.Data[d] {
					d += "=" + g.Data[d]
				}
				ks = append(ks, d)
			}
			rows = append(rows, []string{n, t.State.Name(g.Cluster), g.Namespace + "/" + g.Secret, strings.Join(ks, ","), strings.Join(g.Restart, ",")})
		}
		x.table(rows...)
		return nil
	}
	if len(pos) != 2 {
		return errUsage
	}
	name := pos[1]
	if pos[0] == "rm" {
		var lost []string
		where := ""
		_, err := x.editOnHub(c, func(t *teamT, me *privT) (err error) {
			if g := t.State.Targets[name]; g != nil {
				where = t.State.Name(g.Cluster)
			}
			lost, err = t.DeleteTarget(me, name)
			return err
		}, func(*teamT) {
			fmt.Fprintf(x.out, "Removed %s. The agent deletes the Kubernetes Secret.\n", name)
			x.exposed(where, lost)
		})
		return err
	}
	if cluster == "" || ns == "" || secret == "" {
		return errUsage
	}
	g := &team.Target{Name: name, Namespace: ns, Secret: secret, Type: typ, Data: map[string]string{}, Restart: csv(restart), TakeOver: take}
	values := map[string]string{}
	switch pos[0] {
	case "set":
		for _, k := range csv(keys) {
			n, key, ok := strings.Cut(k, "=")
			if !ok {
				key = n
			}
			g.Data[n] = key
		}
		if len(g.Data) == 0 {
			return errUsage
		}
	case "import":
		b, err := kubectl{kctx}.run(nil, "-n", ns, "get", "secret", secret, "-o", "json")
		if err != nil {
			return err
		}
		s := &agent.Secret{}
		if err := json.Unmarshal(b, s); err != nil {
			return err
		}
		if s.Type != "Opaque" {
			g.Type = s.Type
		}
		g.TakeOver = true
		for n, v := range s.Data {
			key := n
			if !team.ValidKey(key) {
				key = strings.ToUpper(strings.Trim(strings.NewReplacer(".", "_", "-", "_").Replace(n), "_"))
			}
			if _, twice := values[key]; twice || !team.ValidKey(key) {
				return fmt.Errorf("%s in this Secret cannot become a key name of its own", n)
			}
			if !utf8.Valid(v) {
				return fmt.Errorf("%s in this Secret is not text, and onceenv keeps only text", n)
			}
			if err := app.CleanValue(string(v)); err != nil {
				return fmt.Errorf("%s: %w", n, err)
			}
			g.Data[n], values[key] = key, string(v)
		}
	default:
		return errUsage
	}
	var lost []string
	_, err = x.editOnHub(c, func(t *teamT, me *privT) error {
		id, err := clusterID(t, cluster)
		if err != nil {
			return err
		}
		g.Cluster = id
		for _, k := range slices.Sorted(maps.Keys(values)) {
			if t.State.Secrets[k] != nil {
				if v, err := t.Read(me, k); err != nil || v != values[k] {
					return fmt.Errorf("%s is already set to another value: decide which one is right first", k)
				}
				continue
			}
			if err := t.Put(me, k, values[k], false); err != nil {
				return err
			}
		}
		lost, err = t.SetTarget(me, g)
		return err
	}, func(*teamT) {
		fmt.Fprintf(x.out, "%s writes %s/%s: %s\n", cluster, ns, secret, strings.Join(slices.Sorted(maps.Keys(g.Data)), ", "))
		x.exposed(cluster, lost)
	})
	return err
}

func cmdRelease(x *ctx, args []string) error {
	pos, err := x.flags("release", args, x.noWaitFlag)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errUsage
	}
	c, _, err := x.team()
	if err != nil {
		return err
	}
	_, err = x.editOnHub(c, func(t *teamT, me *privT) error { return t.Release(me, pos[0]) },
		func(*teamT) { fmt.Fprintf(x.out, "All clusters may use %s now.\n", pos[0]) })
	return err
}

func cmdUndo(x *ctx, args []string) error {
	var w where
	to := 0
	pos, err := x.flags("undo", args, func(f *flag.FlagSet) {
		w.add(f)
		f.IntVar(&to, "to", 0, "with --team or --env: the version to go back to (default: the one before)")
		x.noWaitFlag(f)
	})
	if err != nil {
		return err
	}
	if err := w.inEnv(x); err != nil {
		return err
	}
	if len(pos) != 1 {
		return errUsage
	}
	key := pos[0]
	if err := x.open(); err != nil {
		return err
	}
	if !w.team {
		if to != 0 {
			return errors.New("versions have numbers only in a team. Without --team, this goes back one step")
		}
		proj, name := "", "Every project that lists it now gets it."
		if w.project || w.service != "" {
			c, err := x.config()
			if err != nil {
				return err
			}
			proj, name = c.Project, "Only for "+scopeName(c, w.service)+"."
		}
		if err := x.app.Undo(proj, w.service, key); err != nil {
			return err
		}
		fmt.Fprintf(x.out, "%s has its earlier value again. %s\n", key, name)
		return nil
	}
	c, _, err := x.team()
	if err != nil {
		return err
	}
	now := 0
	_, err = x.edit(c, func(t *teamT, me *privT) (err error) {
		if to, err = t.Undo(me, key, to); err == nil {
			now = t.State.Secrets[key].Version
		}
		return err
	}, func(*teamT) {
		fmt.Fprintf(x.out, "%s has the value of version %d again, as version %d. If the provider has switched that value off, this does not bring it back.\n", key, to, now)
	})
	return err
}
