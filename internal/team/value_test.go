package team

import (
	"strings"
	"testing"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
)

func someone(t *testing.T, name string) (*identity.Private, *identity.Public) {
	t.Helper()
	p, err := identity.Generate(name)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := p.Public()
	if err != nil {
		t.Fatal(err)
	}
	return p, pub
}

func TestBuiltInTeam(t *testing.T) {
	me, _ := someone(t, "Asha")
	ben, benPub := someone(t, "Ben")
	_, eu := someone(t, "eu")
	_, us := someone(t, "us")
	x, err := Create("shop", me)
	do := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	no := func(err error, why string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), why) {
			t.Fatalf("want an error with %q, got %v", why, err)
		}
	}
	is := func(k, want string, version int) {
		t.Helper()
		if v, err := x.Read(me, k); err != nil || v != want || x.State.Secrets[k].Version != version {
			t.Fatalf("%s is %q, version %d (%v), want %q, version %d", k, v, x.State.Secrets[k].Version, err, want, version)
		}
	}
	do(err)
	do(x.Put(me, "PW", "a/b", false))
	do(x.Put(me, "HOST", "db", false))
	do(x.PutBuilt(me, "URL", "pg://${PW|url}@${HOST}", nil))
	do(x.PutBuilt(me, "CONF", "url=${URL};pw=${PW}", nil)) // built from a built one, and from the same part
	is("CONF", "url=pg://a%2Fb@db;pw=a/b", 1)
	do(x.Put(me, "PW", "c", false))
	is("URL", "pg://c@db", 2)
	is("CONF", "url=pg://c@db;pw=c", 2) // once, although two of its parts changed

	no(x.PutBuilt(me, "PW", "${CONF}", nil), "from itself")
	no(x.PutBuilt(me, "Z", "${NOPE}", nil), "not shared here")
	no(x.Delete(me, "PW"), "built from PW")
	is("PW", "c", 2)

	// A rollout to one cluster takes the built values along, and lets go of them together.
	do(x.AddCluster(me, eu, []string{"shop"}))
	do(x.AddCluster(me, us, []string{"shop"}))
	do(x.PutFirst(me, "PW", "d", false, []string{eu.ID()}))
	if x.State.Ready(us.ID(), "CONF") || !x.State.Ready(eu.ID(), "CONF") {
		t.Fatal("a cluster that has to wait for PW gets it inside CONF")
	}
	do(x.Put(me, "HOST", "db2", false)) // must not open the rollout of PW by a side door
	if x.State.Ready(us.ID(), "URL") {
		t.Fatal("a change of HOST gave the new PW to a cluster that has to wait")
	}
	do(x.Release(me, "PW"))
	if !x.State.Ready(us.ID(), "CONF") || !x.State.Ready(us.ID(), "URL") {
		t.Fatal("PW is released, and what is built from it still waits")
	}
	is("CONF", "url=pg://d@db2;pw=d", 4)

	// Undo of a part brings the whole along. The whole by itself cannot go back.
	_, err = x.Undo(me, "CONF", 0)
	no(err, "is built from")
	_, err = x.Undo(me, "PW", 0)
	do(err)
	is("CONF", "url=pg://c@db2;pw=c", 5)

	// Someone who may change a part, and not the whole, cannot leave them different.
	_, err = x.SetMember(me, benPub, []Grant{{Role: RoleEdit, Keys: []string{"PW"}}, {Role: RoleView, Keys: []string{"URL"}}})
	do(err)
	no(x.Put(ben, "PW", "e", false), "you may not change it")
	is("PW", "c", 4)

	// The whole file still verifies, and the template is signed with the value.
	y, err := Load(x.Bytes())
	do(err)
	if y.Template(me, "URL") != "pg://${PW|url}@${HOST}" {
		t.Error("the template is lost")
	}
	s := y.State.Secrets["URL"]
	p, err := y.open(me, "URL", Old{s.Version, s.Sealed, s.Commit})
	do(err)
	p.Template = "pg://evil/${PW}"
	h, c, err := seal(*p, y.State.Readers("URL"))
	do(err)
	y.blobs[h], s.Sealed = c, h
	if _, err := y.Read(me, "URL"); err == nil {
		t.Error("whoever encrypts a value again can swap its template")
	}
}

func TestMergeKeepsTemplates(t *testing.T) {
	me, _ := someone(t, "Asha")
	base, err := Create("shop", me)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"PW": "one", "HOST": "db"} {
		if err := base.Put(me, k, v, false); err != nil {
			t.Fatal(err)
		}
	}
	mine, _ := base.clone()
	theirs, _ := base.clone()
	if err := mine.PutBuilt(me, "URL", "${PW}@${HOST}", nil); err != nil {
		t.Fatal(err)
	}
	if err := theirs.Put(me, "PW", "two", false); err != nil {
		t.Fatal(err)
	}
	out, _, err := Merge(mine, theirs, me)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := out.Read(me, "URL"); v != "two@db" || out.Template(me, "URL") == "" {
		t.Errorf("got %q", v)
	}
}
