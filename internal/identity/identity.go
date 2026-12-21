// Package identity holds a person's keys: an age hybrid (X25519 + ML-KEM-768)
// key to receive secrets, an Ed25519 + ML-DSA-65 pair to sign with, and a
// separate Ed25519 key for TLS to the broker.
package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"filippo.io/age"
)

// Suite names the algorithms, so a later version can replace them.
const Suite = "x25519mlkem768+ed25519+mldsa65/1"

const prefix = "onceenv-id1:"

// Private is a full identity. It lives only inside the encrypted vault and backups.
type Private struct {
	Name string `json:"name"`
	Age  string `json:"age"`
	Ed   []byte `json:"ed"`
	PQ   []byte `json:"pq"`
	TLS  []byte `json:"tls"`
}

// Public is what other people hold.
type Public struct {
	Suite string `json:"suite"`
	Name  string `json:"name"`
	Age   string `json:"age"`
	Ed    []byte `json:"ed"`
	PQ    []byte `json:"pq"`
	TLS   []byte `json:"tls"`
}

// Sig is a pair of signatures. Both must verify.
type Sig struct {
	Ed []byte `json:"ed"`
	PQ []byte `json:"pq"`
}

// Generate makes a new identity.
func Generate(name string) (*Private, error) {
	a, err := age.GenerateHybridIdentity()
	if err != nil {
		return nil, err
	}
	seed := func() []byte { b := make([]byte, 32); rand.Read(b); return b }
	return &Private{Name: name, Age: a.String(), Ed: seed(), PQ: seed(), TLS: seed()}, nil
}

func (p *Private) pq() (*mldsa.PrivateKey, error) {
	return mldsa.NewPrivateKey(mldsa.MLDSA65(), p.PQ)
}

// TLSKey returns the key used for broker connections.
func (p *Private) TLSKey() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(p.TLS) }

// Public derives the public half.
func (p *Private) Public() (*Public, error) {
	a, err := age.ParseHybridIdentity(p.Age)
	if err != nil {
		return nil, err
	}
	q, err := p.pq()
	if err != nil {
		return nil, err
	}
	return &Public{
		Suite: Suite, Name: p.Name, Age: a.Recipient().String(),
		Ed:  ed25519.NewKeyFromSeed(p.Ed).Public().(ed25519.PublicKey),
		PQ:  q.PublicKey().Bytes(),
		TLS: p.TLSKey().Public().(ed25519.PublicKey),
	}, nil
}

func bind(context string, msg []byte) []byte {
	return append([]byte("onceenv/"+context+"\x00"), msg...)
}

// Sign signs msg for one purpose with both algorithms.
func (p *Private) Sign(context string, msg []byte) (Sig, error) {
	m := bind(context, msg)
	q, err := p.pq()
	if err != nil {
		return Sig{}, err
	}
	s, err := q.Sign(rand.Reader, m, &mldsa.Options{Context: context})
	if err != nil {
		return Sig{}, err
	}
	return Sig{Ed: ed25519.Sign(ed25519.NewKeyFromSeed(p.Ed), m), PQ: s}, nil
}

// Verify checks both signatures.
func (p *Public) Verify(context string, msg []byte, s Sig) error {
	m := bind(context, msg)
	if len(p.Ed) != ed25519.PublicKeySize || !ed25519.Verify(p.Ed, m, s.Ed) {
		return errors.New("bad Ed25519 signature")
	}
	k, err := mldsa.NewPublicKey(mldsa.MLDSA65(), p.PQ)
	if err != nil {
		return err
	}
	if err := mldsa.Verify(k, m, s.PQ, &mldsa.Options{Context: context}); err != nil {
		return errors.New("bad ML-DSA signature")
	}
	return nil
}

// ID is a SHA-256 over every public key. The name is a label and is not covered.
func (p *Public) ID() string {
	h := sha256.New()
	for _, f := range [][]byte{[]byte("onceenv/id"), []byte(p.Suite), []byte(p.Age), p.Ed, p.PQ, p.TLS} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(f)))
		h.Write(n[:])
		h.Write(f)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Fingerprint shortens an ID to 25 base32 characters (125 bits) for people to
// compare. Finding another key with the same fingerprint takes about 2^125 work,
// which is why it is this long and not a six-digit code.
func Fingerprint(id string) string {
	raw, err := hex.DecodeString(id)
	if err != nil || len(raw) != 32 {
		return "invalid"
	}
	s := base32.StdEncoding.EncodeToString(raw)[:25]
	return strings.Join([]string{s[:5], s[5:10], s[10:15], s[15:20], s[20:]}, "-")
}

// MatchFingerprint compares typed input with an ID's fingerprint. It ignores
// case, spaces and dashes, and needs all 25 characters.
func MatchFingerprint(typed, id string) bool {
	clean := func(s string) string {
		return strings.Map(func(r rune) rune {
			if (r >= 'A' && r <= 'Z') || (r >= '2' && r <= '7') {
				return r
			}
			return -1
		}, strings.ToUpper(s))
	}
	a, b := clean(typed), clean(Fingerprint(id))
	return len(a) == 25 && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// String encodes the public identity on one line, for pasting.
func (p *Public) String() string {
	b, _ := json.Marshal(p)
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// Parse reads String's output and checks that every key is well formed.
func Parse(s string) (*Public, error) {
	s = strings.Join(strings.Fields(s), "") // chat apps wrap long lines
	if !strings.HasPrefix(s, prefix) {
		return nil, errors.New("not a onceenv identity (it starts with " + prefix + ")")
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, prefix))
	if err != nil {
		return nil, errors.New("the identity text is damaged")
	}
	p := &Public{}
	if err := json.Unmarshal(b, p); err != nil {
		return nil, errors.New("the identity text is damaged")
	}
	return p, p.Check()
}

// Check validates the key material.
func (p *Public) Check() error {
	if p.Suite != Suite {
		return errors.New("this identity uses an unknown suite: upgrade onceenv")
	}
	if _, err := age.ParseHybridRecipient(p.Age); err != nil {
		return errors.New("bad encryption key in identity")
	}
	if len(p.Ed) != ed25519.PublicKeySize || len(p.TLS) != ed25519.PublicKeySize {
		return errors.New("bad signing key in identity")
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), p.PQ); err != nil {
		return errors.New("bad ML-DSA key in identity")
	}
	return nil
}

// Seal encrypts data so that any of the given people can read it.
func Seal(data []byte, to ...*Public) ([]byte, error) {
	var rs []age.Recipient
	for _, p := range to {
		r, err := age.ParseHybridRecipient(p.Age)
		if err != nil {
			return nil, err
		}
		rs = append(rs, r)
	}
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, rs...)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil { // flushes the last chunk, so read buf after it
		return nil, err
	}
	return buf.Bytes(), nil
}

// ErrNotForMe means the ciphertext was not encrypted to this identity.
var ErrNotForMe = errors.New("this is not encrypted to your key")

// Open decrypts something sealed to this identity.
func (p *Private) Open(ct []byte) ([]byte, error) {
	id, err := age.ParseHybridIdentity(p.Age)
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(bytes.NewReader(ct), id)
	if err != nil {
		var no *age.NoIdentityMatchError
		if errors.As(err, &no) {
			return nil, ErrNotForMe
		}
		return nil, err
	}
	return io.ReadAll(r)
}
