package team

import (
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
)

type person struct {
	*identity.Private
	pub *identity.Public
	id  string
}

func mk(t *testing.T, name string) person {
	t.Helper()
	p, err := identity.Generate(name)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := p.Public()
	if err != nil {
		t.Fatal(err)
	}
	return person{p, pub, pub.ID()}
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func rejected(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("want an error with %q, got %v", want, err)
	}
}

func grant(role string, keys ...string) []Grant { return []Grant{{Role: role, Keys: keys}} }

const secretValue = "sk_live_THE_REAL_VALUE_123456" // onceenv:allow

// setup: owner, and one member for each role, with STRIPE and DB shared.
func setup(t *testing.T) (*Team, map[string]person) {
	ps := map[string]person{}
	for _, n := range []string{"owner", "manage", "edit", "view", "use", "outsider"} {
		ps[n] = mk(t, n)
	}
	tm, err := Create("shop", ps["owner"].Private)
	ok(t, err)
	ok(t, tm.Put(ps["owner"].Private, "STRIPE", secretValue, false))
	ok(t, tm.Put(ps["owner"].Private, "DB", "postgres://db-password-xyz", false))
	for _, r := range []string{"manage", "edit", "view", "use"} {
		_, err := tm.SetMember(ps["owner"].Private, ps[r].pub, grant(r))
		ok(t, err)
	}
	return tm, ps
}

func TestWhoCanRead(t *testing.T) {
	tm, ps := setup(t)
	tm, err := Load(tm.Bytes())
	ok(t, err)
	for name, p := range ps {
		v, err := tm.Read(p.Private, "STRIPE")
		if name == "use" || name == "outsider" {
			if !errors.Is(err, ErrNoAccess) {
				t.Errorf("%s: want ErrNoAccess, got %q %v", name, v, err)
			}
			// Do not rely on Read's own check: try the raw ciphertexts too.
			for _, b := range tm.blobs {
				if _, err := p.Open(b); !errors.Is(err, identity.ErrNotForMe) {
					t.Errorf("%s can open a ciphertext: %v", name, err)
				}
			}
			continue
		}
		if err != nil || v != secretValue {
			t.Errorf("%s: %v", name, err)
		}
	}
	if strings.Contains(string(tm.Bytes()), secretValue) || strings.Contains(string(tm.Bytes()), "db-password") {
		t.Error("plain text in the team file")
	}
}

func TestRolesAreEnforcedForHonestClients(t *testing.T) {
	tm, ps := setup(t)
	before := string(tm.Bytes())
	for _, r := range []string{"use", "view", "outsider"} {
		rejected(t, tm.Put(ps[r].Private, "STRIPE", "evil", false), "")
		rejected(t, tm.Delete(ps[r].Private, "STRIPE"), "")
	}
	for _, r := range []string{"use", "view", "edit", "outsider"} {
		_, err := tm.SetMember(ps[r].Private, ps["outsider"].pub, grant(RoleUse))
		rejected(t, err, "")
		rejected(t, tm.SetPolicy(ps[r].Private, "STRIPE", &Policy{Kind: "http", Hosts: []string{"evil.test"}, Header: "A", Format: "{}"}), "")
		rejected(t, tm.SetBroker(ps[r].Private, "evil:1", ps[r].id), "")
	}
	if string(tm.Bytes()) != before {
		t.Error("a refused change modified the team")
	}
	ok(t, tm.Put(ps["edit"].Private, "STRIPE", "sk_live_new_value_from_editor", false))
}

// forge signs an entry with p's real key, skipping every client-side check, the
// way a modified client would. The signature is valid; only the rules say no.
func forge(t *testing.T, tm *Team, p person, e Entry, blobs map[string][]byte) []byte {
	t.Helper()
	c, err := tm.clone()
	ok(t, err)
	s, err := c.sign(p.Private, e)
	ok(t, err)
	c.entries = append(c.entries, s)
	maps.Copy(c.blobs, blobs)
	return c.Bytes()
}

func TestModifiedClientIsRejectedByEveryoneElse(t *testing.T) {
	tm, ps := setup(t)
	p := payload{Team: tm.ID(), Key: "STRIPE", Version: 2, Value: "attacker value", Salt: []byte("salt")}
	h, blob, err := seal(p, tm.State.Readers("STRIPE"))
	ok(t, err)
	put := Entry{Op: "secret.put", Key: "STRIPE", Version: 2, Commit: p.commit(), Sealed: map[string]string{"STRIPE": h}}
	self := func(p person, role string) Entry {
		return Entry{Op: "member.put", Member: &Member{Public: p.pub, Grants: grant(role)}}
	}
	for _, c := range []struct {
		name, who, want string
		e               Entry
	}{
		{"view-only edit", "view", "needs edit", put},
		{"use-only edit", "use", "needs edit", put},
		{"outsider edit", "outsider", "not a member", put},
		{"use-only delete", "use", "needs edit", Entry{Op: "secret.delete", Key: "STRIPE"}},
		{"view promotes itself", "view", "needs manage", self(ps["view"], RoleManage)},
		{"use promotes itself to view", "use", "needs manage", self(ps["use"], RoleView)},
		{"editor sends the key to its own host", "edit", "needs manage", Entry{Op: "policy.put", Key: "STRIPE",
			Policy: &Policy{Kind: "http", Hosts: []string{"evil.test"}, Header: "Authorization", Format: "Bearer {}"}}},
		{"manager makes a manager", "manage", "needs owner", self(ps["outsider"], RoleManage)},
		{"manager removes the owner", "manage", "last owner cannot be removed", Entry{Op: "member.remove", ID: ps["owner"].id}},
		{"manager makes an owner", "manage", "needs owner", self(ps["view"], RoleOwner)},
		{"the last owner steps down", "owner", "last owner", self(ps["owner"], RoleView)},
		{"removal without re-encryption", "owner", "re-encrypt", Entry{Op: "member.remove", ID: ps["view"].id}},
		{"unknown operation", "owner", "unknown operation", Entry{Op: "future.thing"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Load(forge(t, tm, ps[c.who], c.e, map[string][]byte{h: blob}))
			rejected(t, err, c.want)
		})
	}
	// The same entry from an editor is fine, so the cases above fail for the right reason.
	_, err = Load(forge(t, tm, ps["edit"], put, map[string][]byte{h: blob}))
	ok(t, err)
}

func TestRemovedMember(t *testing.T) {
	tm, ps := setup(t)
	old, err := tm.clone()
	ok(t, err)
	exposed, err := tm.RemoveMember(ps["manage"].Private, ps["view"].id)
	ok(t, err)
	if strings.Join(exposed, ",") != "DB,STRIPE" {
		t.Errorf("exposed = %v", exposed)
	}
	ok(t, tm.Put(ps["owner"].Private, "NEW", "made after the removal", false))
	for k := range tm.State.Secrets {
		if _, err := tm.Read(ps["view"].Private, k); !errors.Is(err, ErrNoAccess) {
			t.Errorf("removed member can read %s", k)
		}
		if v, err := tm.Read(ps["edit"].Private, k); err != nil || v == "" {
			t.Errorf("remaining member lost %s: %v", k, err)
		}
	}
	for _, b := range tm.blobs {
		if _, err := ps["view"].Open(b); !errors.Is(err, identity.ErrNotForMe) {
			t.Error("removed member can open a current ciphertext")
		}
	}
	// The limit of revocation: what they had, they keep. The docs say so.
	if v, _ := old.Read(ps["view"].Private, "STRIPE"); v != secretValue {
		t.Error("expected the old copy to stay readable")
	}
	if got := tm.State.Secrets["STRIPE"].Exposed; len(got) != 1 {
		t.Errorf("rotation warning missing: %v", got)
	}
	ok(t, tm.Put(ps["owner"].Private, "STRIPE", "typo fix only, same upstream key", false))
	if len(tm.State.Secrets["STRIPE"].Exposed) == 0 {
		t.Error("a plain edit cleared the rotation warning")
	}
	ok(t, tm.Put(ps["owner"].Private, "STRIPE", "rotated upstream", true))
	if len(tm.State.Secrets["STRIPE"].Exposed) != 0 {
		t.Error("rotation did not clear the warning")
	}
	_, err = Load(forge(t, tm, ps["view"], Entry{Op: "secret.delete", Key: "DB"}, nil))
	rejected(t, err, "not a member")
}

func TestPerKeyGrants(t *testing.T) {
	tm, ps := setup(t)
	o, p := ps["owner"].Private, ps["outsider"]
	ok(t, tm.Put(o, "STRIPE_TEST", "sk_test_value", false))
	_, err := tm.SetMember(o, p.pub, []Grant{{Role: RoleView, Keys: []string{"STRIPE_*"}}, {Role: RoleUse, Keys: []string{"DB"}}, {Role: RoleEdit, Keys: []string{"OWN_*"}}})
	ok(t, err)
	if v, err := tm.Read(p.Private, "STRIPE_TEST"); err != nil || v != "sk_test_value" {
		t.Error(err)
	}
	for _, k := range []string{"STRIPE", "DB"} {
		if _, err := tm.Read(p.Private, k); !errors.Is(err, ErrNoAccess) {
			t.Errorf("%s: %v", k, err)
		}
	}
	rejected(t, tm.Put(p.Private, "STRIPE_TEST", "x", false), "edit")
	ok(t, tm.Put(p.Private, "OWN_KEY", "mine", false))
	lost, err := tm.SetMember(o, p.pub, grant(RoleUse, "STRIPE_*"))
	ok(t, err)
	if strings.Join(lost, ",") != "OWN_KEY,STRIPE_TEST" {
		t.Errorf("lost = %v", lost)
	}
	exp := time.Now().Add(time.Hour)
	_, err = tm.SetMember(o, p.pub, []Grant{{Role: RoleView, Expires: &exp}})
	rejected(t, err, "only for the use role")
}

func TestTampering(t *testing.T) {
	tm, ps := setup(t)
	good := tm.Bytes()
	mutate := func(fn func(*file)) error {
		var f file
		ok(t, json.Unmarshal(good, &f))
		fn(&f)
		b, _ := json.Marshal(f)
		_, err := Load(b)
		return err
	}
	ok(t, mutate(func(*file) {}))
	flip := func(b []byte) { b[len(b)/2] ^= 1 }
	rejected(t, mutate(func(f *file) { f.Entries[3].P = strings.Replace(f.Entries[3].P, `"manage"`, `"view"`, 1) }), "signature")
	rejected(t, mutate(func(f *file) { flip(f.Entries[2].Sig.Ed) }), "Ed25519")
	rejected(t, mutate(func(f *file) { flip(f.Entries[2].Sig.PQ) }), "ML-DSA")
	rejected(t, mutate(func(f *file) { f.Entries = append(f.Entries[:2], f.Entries[3:]...) }), "hash chain")
	rejected(t, mutate(func(f *file) { f.Entries[1], f.Entries[2] = f.Entries[2], f.Entries[1] }), "hash chain")
	rejected(t, mutate(func(f *file) {
		for _, b := range f.Blobs {
			flip(b)
			break
		}
	}), "modified")
	rejected(t, mutate(func(f *file) { f.Blobs = nil }), "missing")
	rejected(t, mutate(func(f *file) { f.Entries[1].P = strings.Replace(f.Entries[1].P, `{`, `{"new_rule":1,`, 1) }), "unknown field")

	// A valid but older file, and a fork, both fail the pin.
	seq, h := tm.Head()
	older, err := Load(good)
	ok(t, err)
	older.entries = older.entries[:len(older.entries)-1]
	short, err := Load(older.Bytes())
	ok(t, err)
	if short.Contains(seq, h) {
		t.Error("rollback not noticed")
	}
	ok(t, short.Put(ps["owner"].Private, "OTHER", "x", false))
	if short.Contains(seq, h) {
		t.Error("fork not noticed")
	}
	ok(t, tm.Put(ps["owner"].Private, "OTHER", "x", false))
	if !tm.Contains(seq, h) {
		t.Error("a normal change must keep the pinned entry")
	}
}

// An editor can write any ciphertext. Readers must notice one that was made for
// another key, another version or another team.
func TestCiphertextSwap(t *testing.T) {
	tm, ps := setup(t)
	p := payload{Team: tm.ID(), Key: "DB", Version: 1, Value: "value of DB"}
	h, blob, err := seal(p, tm.State.Readers("DB"))
	ok(t, err)
	b := forge(t, tm, ps["edit"], Entry{Op: "secret.put", Key: "STRIPE", Version: 2, Commit: p.commit(), Sealed: map[string]string{"STRIPE": h}}, map[string][]byte{h: blob})
	got, err := Load(b)
	ok(t, err)
	_, err = got.Read(ps["view"].Private, "STRIPE")
	rejected(t, err, "belongs to something else")
}

func TestMerge(t *testing.T) {
	base, ps := setup(t)
	mine, _ := base.clone()
	theirs, _ := base.clone()
	ok(t, mine.Put(ps["edit"].Private, "MINE", "my value", false))
	ok(t, mine.Put(ps["edit"].Private, "MINE", "my value 2", false))
	ok(t, theirs.Put(ps["owner"].Private, "THEIRS", "their value", false))
	out, r, err := Merge(mine, theirs, ps["edit"].Private)
	ok(t, err)
	out, err = Load(out.Bytes())
	ok(t, err)
	seq, h := theirs.Head()
	if !out.Contains(seq, h) || len(r.Applied) != 1 {
		t.Errorf("%+v", r)
	}
	for k, want := range map[string]string{"MINE": "my value 2", "THEIRS": "their value"} {
		if v, err := out.Read(ps["view"].Private, k); v != want {
			t.Errorf("%s = %q %v", k, v, err)
		}
	}
	// If they removed me meanwhile, my edits must not come back.
	ok(t, func() error { _, err := theirs.RemoveMember(ps["owner"].Private, ps["edit"].id); return err }())
	_, _, err = Merge(mine, theirs, ps["edit"].Private)
	rejected(t, err, "cannot re-apply")
}

func TestPathRules(t *testing.T) {
	for _, c := range []struct {
		rule, path string
		want       bool
	}{
		{"/v1/charges", "/v1/charges", true}, {"/v1/charges", "/v1/charges/", false}, {"/v1/charges", "/v1/chargesX", false},
		{"/v1/*", "/v1/a", true}, {"/v1/*", "/v1/a/b", false}, {"/v1/*", "/v1/", false},
		{"/v1/**", "/v1/a/b", true}, {"/v1/**", "/v1", false}, {"/v1/**", "/v2/a", false}, {"/**", "/x", true},
		{"/repos/*/*/pulls", "/repos/a/b/pulls", true}, {"/repos/*/*/pulls", "/repos/a/pulls", false},
		{"/v1/keys", "/v1/%6beys", true}, // matched after decoding, as the server would
	} {
		if got := MatchPath(c.rule, c.path); got != c.want {
			t.Errorf("%s %s = %v", c.rule, c.path, got)
		}
	}
	for _, p := range []string{"/v1/../admin", "/v1/%2e%2e/admin", "/v1%2fadmin", "/v1//admin", "/v1/x;y", `/v1\admin`, "/a%00", "/%252e", "nope", "/./a"} {
		if SafePath(p) == nil {
			t.Errorf("accepted %q", p)
		}
	}
	for _, h := range []string{"*.stripe.com", "https://a.b", "a.b/c", "", "A.B", "a.b@evil.test"} {
		p := Policy{Kind: "http", Hosts: []string{h}, Header: "Authorization", Format: "Bearer {}"}
		if p.Check() == nil {
			t.Errorf("accepted host %q", h)
		}
	}
	for _, f := range []string{"x", "{}{}", "{}\r\nX: y"} {
		p := Policy{Kind: "http", Hosts: []string{"a.b"}, Header: "Authorization", Format: f}
		if p.Check() == nil {
			t.Errorf("accepted format %q", f)
		}
	}
}

func TestMachines(t *testing.T) {
	tm, ps := setup(t)
	ci := mk(t, "ci")
	ok(t, tm.AddMachine(ps["manage"].Private, ci.pub, []string{"DB"}, &OIDC{"https://i.example", "https://s.example", "repo:x"}))
	tm, err := Load(tm.Bytes())
	ok(t, err)
	if _, err := tm.Read(ci.Private, "DB"); err != nil {
		t.Fatal(err)
	}
	_, err = tm.Read(ci.Private, "STRIPE")
	rejected(t, err, ErrNoAccess.Error())

	x := mk(t, "x")
	rejected(t, tm.AddMachine(ps["edit"].Private, x.pub, []string{"DB"}, nil), "permission")
	for _, keys := range [][]string{nil, {}, {"*"}, {"STRIPE*"}, {"DB", "S?"}} {
		if tm.AddMachine(ps["owner"].Private, x.pub, keys, nil) == nil {
			t.Errorf("a machine got the pattern %q", keys)
		}
	}
	for _, o := range []*OIDC{{"http://i", "a", "s"}, {"https://i", "", "s"}, {"https://i", "a", ""}} {
		rejected(t, tm.AddMachine(ps["owner"].Private, x.pub, []string{"DB"}, o), "workload identity")
	}
	for _, r := range []string{RoleUse, RoleEdit, RoleManage} {
		if _, err := tm.SetMember(ps["owner"].Private, ci.pub, []Grant{{Role: r}}); err == nil {
			t.Errorf("a machine became %s", r)
		}
	}
	rejected(t, tm.AddMachine(ps["owner"].Private, ps["view"].pub, []string{"DB"}, nil), "cannot become")
	// Changing its keys keeps the workload identity.
	_, err = tm.SetMember(ps["owner"].Private, ci.pub, grant(RoleView, "STRIPE"))
	ok(t, err)
	if m := tm.State.Members[ci.id].Machine; m == nil || m.OIDC == nil {
		t.Error("the workload identity was dropped")
	}
	rejected(t, tm.Put(ci.Private, "STRIPE", "v", false), "permission")

	// A file for one member has the whole log and only their ciphertexts.
	b := tm.BytesFor(ci.id)
	if _, err := Load(b); err == nil {
		t.Error("Load accepted a file with ciphertexts missing")
	}
	part, err := LoadFor(b, ci.id)
	ok(t, err)
	if len(part.blobs) != 1 {
		t.Errorf("%d ciphertexts", len(part.blobs))
	}
	if v, err := part.Read(ci.Private, "STRIPE"); err != nil || v != secretValue {
		t.Errorf("%q, %v", v, err)
	}
	if _, err := LoadFor(b, ps["view"].id); err == nil {
		t.Error("a ciphertext that the member may read is missing, and nobody noticed")
	}
}
