package team

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"
)

func withCluster(t *testing.T) (*Team, map[string]person) {
	tm, ps := setup(t)
	for _, n := range []string{"eu", "us"} {
		ps[n] = mk(t, n)
		ok(t, tm.AddCluster(ps["manage"].Private, ps[n].pub, []string{"shop"}))
	}
	return tm, ps
}

func target(name string, cluster person, keys ...string) *Target {
	d := map[string]string{}
	for _, k := range keys {
		d[k] = k
	}
	return &Target{Name: name, Cluster: cluster.id, Namespace: "shop", Secret: name + "-env", Data: d}
}

func TestClusterReadsOnlyWhatItsTargetsNeed(t *testing.T) {
	tm, ps := withCluster(t)
	if len(tm.BlobsFor(ps["eu"].id)) != 0 {
		t.Error("a new cluster can read something")
	}
	_, err := tm.SetTarget(ps["manage"].Private, target("api", ps["eu"], "STRIPE", "DB"))
	ok(t, err)
	v, err := tm.Read(ps["eu"].Private, "DB")
	if err != nil || !strings.Contains(v, "db-password") {
		t.Fatal(v, err)
	}
	if _, err := tm.Read(ps["us"].Private, "DB"); err == nil {
		t.Error("the other cluster can read it")
	}
	lost, err := tm.SetTarget(ps["manage"].Private, target("api", ps["eu"], "STRIPE"))
	ok(t, err)
	if strings.Join(lost, ",") != "DB" || tm.State.CanRead(ps["eu"].id, "DB") {
		t.Errorf("lost %v", lost)
	}
	rejected(t, tm.Delete(ps["owner"].Private, "STRIPE"), "target api uses")
	lost, err = tm.DeleteTarget(ps["manage"].Private, "api")
	ok(t, err)
	if strings.Join(lost, ",") != "STRIPE" || len(tm.State.Members[ps["eu"].id].Grants) != 0 {
		t.Errorf("lost %v", lost)
	}
	_, err = Load(tm.Bytes())
	ok(t, err)
}

func TestTargetRules(t *testing.T) {
	tm, ps := withCluster(t)
	_, err := tm.SetTarget(ps["manage"].Private, target("api", ps["eu"], "STRIPE"))
	ok(t, err)
	edit := func(fn func(*Target)) *Target {
		n := target("bad", ps["eu"], "STRIPE")
		fn(n)
		return n
	}
	for _, c := range []struct {
		name, who, want string
		tg              *Target
	}{
		{"an editor", "edit", "needs manage", edit(func(*Target) {})},
		{"the cluster itself", "eu", "needs manage", edit(func(*Target) {})},
		{"another namespace", "owner", "may not write in", edit(func(n *Target) { n.Namespace = "kube-system" })},
		{"a person as cluster", "owner", "not in this environment", edit(func(n *Target) { n.Cluster = ps["view"].id })},
		{"a key it may not read", "owner", "may not read DB", edit(func(n *Target) { n.Data["DB"] = "DB" })},
		{"the same Secret twice", "owner", "already writes", edit(func(n *Target) { n.Secret = "api-env" })},
		{"a service account token", "owner", "not supported", edit(func(n *Target) { n.Type = "kubernetes.io/service-account-token" })},
		{"half a certificate", "owner", "needs tls", edit(func(n *Target) { n.Type = "kubernetes.io/tls" })},
		{"a path as name", "owner", "not a name", edit(func(n *Target) { n.Secret = "../pods/x" })},
		{"a path as data name", "owner", "not a name", edit(func(n *Target) { n.Data["../x"] = "STRIPE" })},
		{"a path as Deployment", "owner", "not a name", edit(func(n *Target) { n.Restart = []string{"a/b"} })},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Load(forge(t, tm, ps[c.who], Entry{Op: "target.put", Target: c.tg}, nil))
			rejected(t, err, c.want)
		})
	}
	_, err = Load(forge(t, tm, ps["owner"], Entry{Op: "target.put", Target: edit(func(*Target) {})}, nil))
	ok(t, err)
	// Taking the key from the cluster while a target needs it.
	m := *tm.State.Members[ps["eu"].id]
	m.Grants = []Grant{}
	_, err = Load(forge(t, tm, ps["owner"], Entry{Op: "member.put", Member: &m}, nil))
	rejected(t, err, "still needs this")
	// A removed cluster takes its targets with it.
	_, err = tm.RemoveMember(ps["manage"].Private, ps["eu"].id)
	ok(t, err)
	if len(tm.State.Targets) != 0 {
		t.Error("the target is still there")
	}
}

func TestRolloutOrder(t *testing.T) {
	tm, ps := withCluster(t)
	eu, us := ps["eu"].id, ps["us"].id
	ok(t, tm.PutFirst(ps["edit"].Private, "STRIPE", "v2", false, []string{eu}))
	if !tm.State.Ready(eu, "STRIPE") || tm.State.Ready(us, "STRIPE") || !tm.State.Ready(us, "DB") {
		t.Error("wrong cluster may go on")
	}
	rejected(t, tm.Release(ps["view"].Private, "STRIPE"), "needs edit")
	ok(t, tm.Release(ps["edit"].Private, "STRIPE"))
	if !tm.State.Ready(us, "STRIPE") {
		t.Error("released, but still waiting")
	}
	rejected(t, tm.Release(ps["edit"].Private, "STRIPE"), "no rollout")
	rejected(t, tm.PutFirst(ps["edit"].Private, "STRIPE", "v3", false, []string{ps["view"].id}), "only with clusters")
}

func TestOldVersions(t *testing.T) {
	tm, ps := setup(t)
	for _, v := range []string{"v2", "v3", "v4", "v5", "v6", "v7"} {
		ok(t, tm.Put(ps["edit"].Private, "STRIPE", v, false))
	}
	thin, err := Load(tm.BytesFor(ps["edit"].id)) // without earlier versions
	ok(t, err)
	_, err = thin.ReadOld(ps["edit"].Private, "STRIPE", 6)
	rejected(t, err, "no longer stored")
	thin.KeepOld(tm)
	tm, err = Load(thin.LiveBytes())
	ok(t, err)
	v, err := tm.ReadOld(ps["edit"].Private, "STRIPE", 6)
	if err != nil || v != "v6" {
		t.Fatal(v, err)
	}
	_, err = tm.ReadOld(ps["edit"].Private, "STRIPE", 1)
	rejected(t, err, "is not kept")
	// Someone who joins now cannot read what was there before.
	_, err = tm.SetMember(ps["owner"].Private, ps["outsider"].pub, grant(RoleEdit))
	ok(t, err)
	_, err = tm.ReadOld(ps["outsider"].Private, "STRIPE", 6)
	rejected(t, err, "not encrypted to you")
	if n := len(tm.BlobsFor(ps["outsider"].id)); n != 2 {
		t.Errorf("a member gets %d ciphertexts through BlobsFor, not only the 2 current ones", n)
	}
}

func TestSecondOwner(t *testing.T) {
	tm, ps := setup(t)
	_, err := tm.SetMember(ps["owner"].Private, ps["manage"].pub, grant(RoleOwner))
	ok(t, err)
	_, err = tm.RemoveMember(ps["manage"].Private, ps["owner"].id)
	ok(t, err)
	// The founder stays the one to check, or anyone could found a team, name your
	// colleague as another owner, and pass your check of the colleague's fingerprint.
	if tm.State.Founder != ps["owner"].id || tm.FounderName() != "owner" {
		t.Error("the founder changed")
	}
	_, err = tm.RemoveMember(ps["manage"].Private, ps["manage"].id)
	rejected(t, err, "last owner")
	_, err = Load(tm.Bytes())
	ok(t, err)
}

// A manager re-encrypts values when people join. They must not be able to replace
// one on that occasion, because the version number would stay the same.
func TestReencryptingCannotChangeAValue(t *testing.T) {
	tm, ps := setup(t)
	sealed, blobs := map[string]string{}, map[string][]byte{}
	after := State{Members: maps.Clone(tm.State.Members)}
	m := &Member{Public: ps["outsider"].pub, Grants: grant(RoleView)}
	after.Members[ps["outsider"].id] = m
	for _, k := range []string{"STRIPE", "DB"} {
		s := tm.State.Secrets[k]
		p, err := tm.open(ps["manage"].Private, k, Old{s.Version, s.Sealed, s.Commit})
		ok(t, err)
		p.Value = "swapped"
		h, c, err := seal(*p, after.Readers(k))
		ok(t, err)
		sealed[k], blobs[h] = h, c
	}
	bad, err := Load(forge(t, tm, ps["manage"], Entry{Op: "member.put", Member: m, Sealed: sealed}, blobs))
	ok(t, err) // the log cannot show it, but everyone who opens the value sees it
	_, err = bad.Read(ps["view"].Private, "DB")
	rejected(t, err, "not the one its author signed")
}

func TestOnlyOneSpelling(t *testing.T) {
	tm, ps := setup(t)
	c, err := tm.clone()
	ok(t, err)
	good, err := c.sign(ps["owner"].Private, Entry{Op: "policy.delete", Key: "STRIPE"})
	ok(t, err)
	for name, p := range map[string]string{
		"twice":    strings.Replace(good.P, `"key":"STRIPE"`, `"key":"DB","key":"STRIPE"`, 1),
		"case":     strings.Replace(good.P, `"key"`, `"KEY"`, 1),
		"trailing": good.P + ` {"op":"genesis"}`,
		"space":    strings.Replace(good.P, `"key":`, `"key": `, 1),
	} {
		if p == good.P {
			t.Fatal("nothing changed")
		}
		sig, err := ps["owner"].Sign(sigContext, []byte(p))
		ok(t, err)
		rejected(t, c.push(signed{p, sig}), "standard form")
		_ = name
	}
	ok(t, c.push(good))
}

func TestExtend(t *testing.T) {
	tm, ps := withCluster(t)
	eu := ps["eu"]
	_, err := tm.SetTarget(ps["owner"].Private, target("api", eu, "STRIPE"))
	ok(t, err)
	mine, err := Extend(nil, tm.Since(-1), tm.BlobsFor(eu.id), eu.id)
	ok(t, err)
	seq, h := mine.Head()
	before, _ := json.Marshal(mine.State)
	ok(t, tm.Put(ps["edit"].Private, "STRIPE", "v2", false))
	ok(t, tm.Put(ps["edit"].Private, "DB", "other", false))
	if n := len(tm.Since(seq)); n != 2 {
		t.Fatalf("%d new entries", n)
	}
	next, err := Extend(mine, tm.Since(seq), tm.BlobsFor(eu.id), eu.id)
	ok(t, err)
	if v, err := next.Read(eu.Private, "STRIPE"); err != nil || v != "v2" {
		t.Fatal(v, err)
	}
	if !next.Contains(seq, h) {
		t.Error("lost the old point")
	}
	if now, _ := json.Marshal(mine.State); string(now) != string(before) {
		t.Error("Extend changed the old team")
	}
	_, err = Extend(mine, tm.Since(seq), nil, eu.id)
	rejected(t, err, "missing or was modified")
	_, err = Extend(mine, tm.Since(seq)[1:], tm.BlobsFor(eu.id), eu.id)
	rejected(t, err, "chain is broken")
	other, err := Create("shop", eu.Private)
	ok(t, err)
	_, err = Extend(mine, other.Since(-1), nil, eu.id)
	rejected(t, err, "chain is broken")
}
