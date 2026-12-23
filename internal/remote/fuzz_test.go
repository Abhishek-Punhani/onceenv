package remote

import (
	"bufio"
	"bytes"
	"slices"
	"testing"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/pb"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
	"google.golang.org/protobuf/proto"
)

// FuzzFrame gives both readers of the wire protocol any bytes. They must not
// panic, and what they accept must survive being written and read again.
func FuzzFrame(f *testing.F) {
	var b bytes.Buffer
	WriteClient(&b, &pb.ClientMessage{Kind: &pb.ClientMessage_Hello{Hello: &pb.Hello{Statement: []byte("x")}}})
	f.Add(b.Bytes())
	b.Reset()
	WriteServer(&b, &pb.ServerMessage{Kind: &pb.ServerMessage_Changes{Changes: &pb.Changes{Head: 3, Blobs: map[string][]byte{"a": {1}}}}})
	f.Add(b.Bytes())
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 2})
	f.Add([]byte{0, 0, 0, 0, 4})
	f.Fuzz(func(t *testing.T, in []byte) {
		if m, err := ReadClient(bufio.NewReader(bytes.NewReader(in))); err == nil {
			var o bytes.Buffer
			if err := WriteClient(&o, m); err != nil {
				t.Fatal(err)
			}
			n, err := ReadClient(bufio.NewReader(&o))
			if err != nil || !proto.Equal(m, n) {
				t.Fatalf("%v is not %v: %v", n, m, err)
			}
		}
		if m, err := ReadServer(bufio.NewReader(bytes.NewReader(in))); err == nil {
			var o bytes.Buffer
			if err := WriteServer(&o, m); err != nil {
				t.Fatal(err)
			}
			n, err := ReadServer(bufio.NewReader(&o))
			if err != nil || !proto.Equal(m, n) {
				t.Fatalf("%v is not %v: %v", n, m, err)
			}
		}
		h := &pb.Hello{}
		if proto.Unmarshal(in, h) == nil {
			ReadHello(h, "https://x", Wire)
		}
	})
}

// FuzzApply gives an agent any answer from a hub. Nothing that the team did not
// sign may be accepted.
func FuzzApply(f *testing.F) {
	k, _ := gen(f, "Asha")
	tm, err := teamFor(k)
	ok(f, err)
	seq, h := tm.Head()
	add := tm.Since(-1)
	good, err := proto.Marshal(ChangesOf(add, tm.BlobsFor(""), seq, h))
	ok(f, err)
	// Each worker process has a key of its own, so what is fuzzed is not the answer
	// but what a dishonest hub does to it.
	f.Add(uint32(0), uint32(0), []byte{})
	f.Add(uint32(40), uint32(1), []byte("x"))
	f.Add(uint32(200), uint32(9000), []byte{})
	f.Fuzz(func(t *testing.T, at, cut uint32, put []byte) {
		a := int(at) % (len(good) + 1)
		b := a + int(cut)%(len(good)-a+1)
		c := &pb.Changes{}
		if proto.Unmarshal(slices.Concat(good[:a], put, good[b:]), c) != nil {
			return
		}
		n, err := Apply(nil, c, "")
		if err != nil {
			return
		}
		if s, x := n.Head(); !tm.Contains(s, x) {
			t.Fatal("a history that nobody signed was accepted")
		}
		if v, err := n.Read(k, "A"); n.State.Secrets["A"] != nil && err == nil && v != "FAKE" {
			t.Fatal("another value was accepted")
		}
	})
}

func teamFor(k *identity.Private) (*team.Team, error) {
	t, err := team.Create("shop", k)
	if err == nil {
		err = t.Put(k, "A", "FAKE", false)
	}
	return t, err
}
