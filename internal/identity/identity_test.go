package identity

import (
	"strings"
	"testing"
)

func TestIdentity(t *testing.T) {
	a, err := Generate("Asha")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := a.Public()
	if err != nil {
		t.Fatal(err)
	}
	s := pub.String()
	wrapped := s[:80] + "\n  " + s[80:] // as a chat app might wrap it
	got, err := Parse(wrapped)
	if err != nil || got.ID() != pub.ID() {
		t.Fatal(err)
	}
	if !MatchFingerprint(strings.ToLower(strings.ReplaceAll(Fingerprint(pub.ID()), "-", " ")), pub.ID()) {
		t.Error("fingerprint should ignore case and separators")
	}
	for _, bad := range []string{"", Fingerprint(pub.ID())[:11], "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA"} {
		if MatchFingerprint(bad, pub.ID()) {
			t.Errorf("accepted %q", bad)
		}
	}
	// Swapping any single key must change the ID.
	b, _ := Generate("Asha")
	bp, _ := b.Public()
	for i, m := range []func(*Public){func(p *Public) { p.Age = bp.Age }, func(p *Public) { p.Ed = bp.Ed }, func(p *Public) { p.PQ = bp.PQ }, func(p *Public) { p.TLS = bp.TLS }} {
		c := *pub
		m(&c)
		if c.ID() == pub.ID() {
			t.Errorf("key %d is not covered by the fingerprint", i)
		}
	}
	sig, err := a.Sign("one", []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	if pub.Verify("one", []byte("m"), sig) != nil {
		t.Error("good signature refused")
	}
	if pub.Verify("two", []byte("m"), sig) == nil || pub.Verify("one", []byte("n"), sig) == nil {
		t.Error("signature accepted for another purpose or message")
	}
	for _, x := range []Sig{{Ed: sig.Ed}, {PQ: sig.PQ}, {}} { // both algorithms are required
		if pub.Verify("one", []byte("m"), x) == nil {
			t.Error("half a signature was accepted")
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(prefix + "e30")
	f.Fuzz(func(t *testing.T, s string) { Parse(s) })
}
