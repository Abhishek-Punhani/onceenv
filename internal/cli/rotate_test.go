package cli

import (
	"strings"
	"testing"
)

// Eve has your leaked key and puts it into a project that she shares with you.
// Replacing it "everywhere" must not hand her the new one.
func TestAttackPlantedValue(t *testing.T) {
	const old, next = "FAKE-leaked-key-1", "FAKE-fresh-key-2"
	you, eve := newUser(t, "Asha"), newUser(t, "Eve")
	you.must("", "init", "--name", "club")
	you.must("", "add", "API_KEY")
	you.must(old, "set", "API_KEY")
	you.must("", "team", "create")
	you.knows(eve, "Eve")
	you.must("", "member", "add", "Eve", "--role", "edit")
	_, fp := you.id()
	eve.pull(you)
	eve.must("", "team", "trust", "--fingerprint", fp)
	eve.must(old, "set", "API_KEY", "--team")
	you.pull(eve)

	out := you.must(next, "rotate", "API_KEY", "--yes")
	if !strings.Contains(out, "set by Eve") || !strings.Contains(out, "others who can read it: 1") || !strings.Contains(out, "--places") {
		t.Errorf("it does not say why a place is left out:\n%s", out)
	}
	if v := you.must("", "get", "API_KEY"); v != next+"\n" {
		t.Errorf("here: %q", v)
	}
	eve.pull(you)
	if v := eve.must("", "get", "API_KEY", "--team"); v != old+"\n" {
		t.Errorf("Eve has %q", v)
	}
}
