package remote

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/pb"
	"github.com/Abhishek-Punhani/onceenv/internal/team"
	"google.golang.org/protobuf/proto"
)

// The three ways to reach a hub.
const (
	HTTPS = "https"
	GRPC  = "grpc"
	Wire  = "wire"
)

const (
	helloContext  = "hub-hello"
	reportContext = "cluster-report"

	// PingEvery is how often a hub says that it is still there. Silent is when
	// either side gives up on the other.
	PingEvery = 25 * time.Second
	Silent    = 75 * time.Second
)

// ErrBehind means that the hub lacks something this client has already seen.
var ErrBehind = errors.New("the hub does not have a change that was already seen here: it lost data, was restored from an old copy, " +
	"or holds another history. Push from a computer that has the latest changes")

// ParseConnect splits "", "https", "grpc://host:port" or "wire://host:port".
func ParseConnect(s string) (via, addr string, err error) {
	if s == "" || s == HTTPS {
		return HTTPS, "", nil
	}
	via, addr, ok := strings.Cut(s, "://")
	if !ok || (via != GRPC && via != Wire) {
		return "", "", fmt.Errorf("%q must be https, grpc://host:port or wire://host:port", s)
	}
	h, p, err := net.SplitHostPort(addr)
	if err != nil || h == "" || p == "" || strings.ContainsAny(addr, "/@?#") {
		return "", "", fmt.Errorf("%q needs a host and a port", s)
	}
	return via, addr, nil
}

// Hub says how to reach a hub, and as whom.
type Hub struct {
	Server  string // from ServerURL. Every signature names it, whatever Connect is
	Connect string // see ParseConnect
	CA      []byte // PEM, or nil for ONCEENV_SERVER_CA or the system's
	Key     *identity.Private
	OIDC    string // audience of the workload identity token to attach, or ""
}

// Have is what the client already holds.
type Have struct {
	Project string
	Seq     int // -1 for nothing
	Hash    string
	Reports bool // also send the clusters' reports (people only)
}

// Conn is an open connection to a hub. It is for one goroutine at a time.
type Conn interface {
	// Recv waits for something new. If ctx ends first, nothing is lost, and Recv
	// can be called again.
	Recv(ctx context.Context) (*pb.Changes, error)
	// Report sends a report. It may go out together with the next Recv.
	Report(ctx context.Context, r *pb.Report) error
	Close() error
}

// Open connects and says hello. A refusal may only show in the first Recv.
func (h *Hub) Open(ctx context.Context, have Have) (Conn, error) {
	via, addr, err := ParseConnect(h.Connect)
	if err != nil {
		return nil, err
	}
	switch via {
	case GRPC:
		return h.openGRPC(ctx, addr, have)
	case Wire:
		return h.openWire(ctx, addr, have)
	}
	return h.openHTTPS(have)
}

func (h *Hub) hello(ctx context.Context, via string, have Have) (*pb.Hello, error) {
	pub, err := h.Key.Public()
	if err != nil {
		return nil, err
	}
	token := ""
	if h.OIDC != "" {
		if token, err = workloadToken(ctx, h.OIDC); err != nil {
			return nil, err
		}
	}
	n := make([]byte, 16)
	rand.Read(n)
	o := sha256.Sum256([]byte(token))
	b, err := proto.Marshal(&pb.HelloStatement{Version: 1, Server: h.Server, Transport: via, Project: have.Project, Member: pub.ID(),
		Time: time.Now().Unix(), Nonce: hex.EncodeToString(n), Have: int64(have.Seq), HaveHash: have.Hash, WantReports: have.Reports, OidcSha256: o[:]})
	if err != nil {
		return nil, err
	}
	sig, err := h.Key.Sign(helloContext, b)
	if err != nil {
		return nil, err
	}
	return &pb.Hello{Statement: b, Signature: toPB(sig), OidcToken: token}, nil
}

// ReadHello parses a Hello and checks everything but the signature, which needs
// the member's key.
func ReadHello(h *pb.Hello, server, via string) (*pb.HelloStatement, error) {
	bad := errors.New("bad hello")
	s := &pb.HelloStatement{}
	if len(h.GetStatement()) > 4<<10 || proto.Unmarshal(h.GetStatement(), s) != nil || s.Version != 1 {
		return nil, bad
	}
	if s.Server != server || s.Transport != via {
		return nil, errors.New("the hello is for another server or transport")
	}
	o := sha256.Sum256([]byte(h.OidcToken))
	if !IsHash(s.Project) || !IsHash(s.Member) || len(s.Nonce) != 32 || strings.Trim(s.Nonce, "0123456789abcdef") != "" ||
		s.Have < -1 || s.Have > 1<<30 || (s.Have >= 0) != IsHash(s.HaveHash) || string(o[:]) != string(s.OidcSha256) {
		return nil, bad
	}
	return s, nil
}

// VerifyHello checks the signature.
func VerifyHello(h *pb.Hello, p *identity.Public) error {
	return p.Verify(helloContext, h.GetStatement(), fromPB(h.GetSignature()))
}

func toPB(s identity.Sig) *pb.Signature { return &pb.Signature{Ed25519: s.Ed, Mldsa65: s.PQ} }

func fromPB(s *pb.Signature) identity.Sig {
	return identity.Sig{Ed: s.GetEd25519(), PQ: s.GetMldsa65()}
}

// SignReport signs what an agent did.
func SignReport(by *identity.Private, s *pb.ReportStatement) (*pb.Report, error) {
	pub, err := by.Public()
	if err != nil {
		return nil, err
	}
	s.Member = pub.ID()
	b, err := proto.Marshal(s)
	if err != nil {
		return nil, err
	}
	sig, err := by.Sign(reportContext, b)
	return &pb.Report{Member: s.Member, Statement: b, Signature: toPB(sig)}, err
}

// ReadReport verifies a report against the key that the team has for its signer.
func ReadReport(r *pb.Report, project string, p *identity.Public) (*pb.ReportStatement, error) {
	if err := p.Verify(reportContext, r.GetStatement(), fromPB(r.GetSignature())); err != nil {
		return nil, err
	}
	s := &pb.ReportStatement{}
	if err := proto.Unmarshal(r.Statement, s); err != nil {
		return nil, err
	}
	if s.Project != project || s.Member != p.ID() || r.Member != s.Member {
		return nil, errors.New("the report is about something else")
	}
	return s, nil
}

// ChangesOf packs what a client lacks.
func ChangesOf(add []team.Signed, blobs map[string][]byte, head int, hash string) *pb.Changes {
	c := &pb.Changes{Blobs: blobs, Head: int64(head), HeadHash: hash}
	for _, e := range add {
		c.Entries = append(c.Entries, &pb.Entry{Statement: e.P, Signature: toPB(e.Sig)})
	}
	return c
}

// Apply verifies changes on top of t, which is nil at the start.
func Apply(t *team.Team, c *pb.Changes, member string) (*team.Team, error) {
	var add []team.Signed
	for _, e := range c.Entries {
		add = append(add, team.Signed{P: e.GetStatement(), Sig: fromPB(e.GetSignature())})
	}
	next, err := team.Extend(t, add, c.Blobs, member)
	if err != nil {
		return nil, err
	}
	if seq, h := next.Head(); int64(seq) != c.Head || h != c.HeadHash {
		return nil, errors.New("the hub's answer does not fit together")
	}
	return next, nil
}

func fromError(e *pb.Error) error {
	switch e.GetCode() {
	case pb.Error_CODE_REFUSED:
		return ErrDenied
	case pb.Error_CODE_HISTORY:
		return ErrBehind
	case pb.Error_CODE_INVALID:
		return errors.New("the hub did not understand this program. Is its version older?")
	}
	return fmt.Errorf("%w: it is busy", ErrUnreachable)
}
