package broker

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/netguard"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
)

// The Postgres broker logs in to the database itself, then relays the session.
// The password is used only in that login, and with SCRAM it is not sent even to
// the database.
//
// What it cannot do is limit the SQL. The database role decides that.

type pgHello struct {
	Team string `json:"team"`
	Key  string `json:"key"`
	App  string `json:"app,omitempty"`
}

type pgReply struct {
	Error string `json:"error,omitempty"`
}

func readLine(c net.Conn, v any) (*bufio.Reader, error) {
	c.SetReadDeadline(time.Now().Add(20 * time.Second))
	defer c.SetReadDeadline(time.Time{})
	br := bufio.NewReaderSize(c, 8<<10)
	line, err := br.ReadSlice('\n')
	if err != nil {
		return nil, err
	}
	return br, json.Unmarshal(line, v)
}

func writeLine(c net.Conn, v any) error {
	b, _ := json.Marshal(v)
	_, err := c.Write(append(b, '\n'))
	return err
}

func (s *Server) servePG(ctx context.Context, c *tls.Conn) {
	defer c.Close()
	var h pgHello
	br, err := readLine(c, &h)
	if err != nil {
		return
	}
	cs := c.ConnectionState()
	peer := peerKey(&cs)
	q := request{team: h.Team, key: h.Key}
	ev := Event{Key: h.Key, Method: "POSTGRES"}
	start := time.Now()
	refuse := func(err error) {
		ev.Denied = err.Error()
		s.Audit.add(ev)
		writeLine(c, pgReply{Error: err.Error()})
	}
	a, err := s.authorize(peer, q, "postgres")
	if a != nil {
		ev.Project, ev.Member, ev.MemberID = a.t.State.Project, a.member.Public.Name, a.id
	}
	if err != nil {
		refuse(err)
		return
	}
	done, err := s.admit(a, q.key)
	if err != nil {
		refuse(err)
		return
	}
	defer done()
	ctx, cancel := s.watch(ctx, peer, q, "postgres")
	defer cancel()

	up, host, err := s.dialPG(ctx, a, h)
	ev.Host = host
	if err != nil {
		refuse(err)
		return
	}
	defer up.Conn.Close()
	if err := writeLine(c, pgReply{}); err != nil {
		return
	}
	be := pgproto3.NewBackend(br, c)
	be.Send(&pgproto3.AuthenticationOk{})
	for k, v := range up.ParameterStatuses {
		be.Send(&pgproto3.ParameterStatus{Name: k, Value: v})
	}
	fake := make([]byte, 8) // query cancel is not relayed, so do not reveal the real key
	rand.Read(fake)
	be.Send(&pgproto3.BackendKeyData{ProcessID: binary.BigEndian.Uint32(fake[:4]), SecretKey: fake[4:]})
	be.Send(&pgproto3.ReadyForQuery{TxStatus: up.TxStatus})
	if be.Flush() != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { c.Close(); up.Conn.Close() })
	defer stop()
	ev.Bytes = splice(c, br, up.Conn, up.Conn)
	ev.Status = 200
	ev.Path = fmt.Sprintf("session of %s", time.Since(start).Round(time.Second))
	if ctx.Err() != nil {
		ev.Denied = "cut off: access ended during the session"
	}
	s.Audit.add(ev)
}

// splice copies both ways until either side closes. ar and br are the readers
// for a and b. It returns the bytes sent to a.
func splice(a net.Conn, ar io.Reader, b net.Conn, br io.Reader) int64 {
	var n int64
	var wg sync.WaitGroup
	wg.Go(func() { io.Copy(b, ar); a.Close(); b.Close() })
	wg.Go(func() { n, _ = io.Copy(a, br); a.Close(); b.Close() })
	wg.Wait()
	return n
}

func (s *Server) dialPG(ctx context.Context, a *allowed, h pgHello) (*pgconn.HijackedConn, string, error) {
	if !strings.HasPrefix(a.secret, "postgres://") && !strings.HasPrefix(a.secret, "postgresql://") {
		return nil, "", deny(502, "this value is not a postgres:// URL")
	}
	cfg, err := pgconn.ParseConfig(a.secret)
	if err != nil {
		return nil, "", deny(502, "this value is not a valid postgres:// URL") // err quotes the URL
	}
	host := net.JoinHostPort(cfg.Host, fmt.Sprint(cfg.Port))
	if !a.policy.AllowsHost(host, "5432") {
		return nil, host, deny(403, "the policy does not allow this database host")
	}
	// A URL can list more hosts, or a sslmode that falls back to plain text.
	for _, f := range cfg.Fallbacks {
		if !a.policy.AllowsHost(net.JoinHostPort(f.Host, fmt.Sprint(f.Port)), "5432") {
			return nil, host, deny(403, "the policy does not allow this database host")
		}
	}
	cfg.DialFunc = netguard.Dial(a.policy.AllowPrivate)
	cfg.ConnectTimeout = 15 * time.Second
	if h.App != "" {
		cfg.RuntimeParams["application_name"] = h.App
	}
	pc, err := pgconn.ConnectConfig(ctx, cfg)
	if err != nil {
		msg := "cannot log in to the database"
		if strings.Contains(err.Error(), "refusing to connect") {
			msg = "the database address is not public, and the policy does not allow private addresses"
		}
		return nil, host, deny(502, "%s", msg)
	}
	if !a.policy.AllowSuper {
		r := pc.ExecParams(ctx, "SELECT (rolsuper OR rolcreaterole)::text FROM pg_catalog.pg_roles WHERE rolname = current_user", nil, nil, nil, nil).Read()
		if r.Err != nil || len(r.Rows) != 1 || string(r.Rows[0][0]) != "false" {
			pc.Close(ctx)
			return nil, host, deny(403, "this database role is a superuser or can create roles, so its user could make their own login. "+
				"Use a limited role, or allow it in the policy")
		}
	}
	hj, err := pc.Hijack()
	if err != nil {
		return nil, host, deny(502, "cannot take over the database session")
	}
	return hj, host, nil
}

// servePGLocal is the member's side: a local listener that a normal client can
// log in to with this run's random password.
func (ag *Agent) servePGLocal(c net.Conn, key string) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(c)
	be := pgproto3.NewBackend(br, c)
	fail := func(code, msg string) {
		be.Send(&pgproto3.ErrorResponse{Severity: "FATAL", SeverityUnlocalized: "FATAL", Code: code, Message: msg})
		be.Flush()
	}
	var start *pgproto3.StartupMessage
	for start == nil {
		m, err := be.ReceiveStartupMessage()
		if err != nil {
			return
		}
		switch m := m.(type) {
		case *pgproto3.SSLRequest, *pgproto3.GSSEncRequest:
			if _, err := c.Write([]byte("N")); err != nil {
				return
			}
		case *pgproto3.StartupMessage:
			start = m
		default:
			return
		}
	}
	be.Send(&pgproto3.AuthenticationCleartextPassword{})
	be.SetAuthType(pgproto3.AuthTypeCleartextPassword)
	if be.Flush() != nil {
		return
	}
	m, err := be.Receive()
	if err != nil {
		return
	}
	pw, ok := m.(*pgproto3.PasswordMessage)
	if !ok || subtle.ConstantTimeCompare([]byte(pw.Password), []byte(ag.token)) != 1 {
		fail("28P01", "onceenv: wrong local password")
		return
	}
	up, r, err := ag.dialBrokerPG(pgHello{Team: ag.TeamID, Key: key, App: start.Parameters["application_name"]})
	if err != nil {
		fail("08004", "onceenv broker: "+err.Error())
		return
	}
	defer up.Close()
	c.SetDeadline(time.Time{})
	splice(c, br, up, r)
}

func (ag *Agent) dialBrokerPG(h pgHello) (net.Conn, io.Reader, error) {
	cfg := ag.tls.Clone()
	cfg.NextProtos = []string{protoPG}
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: cfg}
	c, err := d.Dial("tcp", ag.Broker.Addr)
	if err != nil {
		return nil, nil, errors.New("cannot reach the broker at " + ag.Broker.Addr)
	}
	if err := writeLine(c, h); err != nil {
		c.Close()
		return nil, nil, err
	}
	var rep pgReply
	br, err := readLine(c, &rep)
	if err != nil {
		c.Close()
		return nil, nil, errors.New("the broker closed the connection: you may not be a member any more")
	}
	if rep.Error != "" {
		c.Close()
		return nil, nil, errors.New(rep.Error)
	}
	return c, br, nil
}
