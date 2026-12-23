package remote

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/Abhishek-Punhani/onceenv/internal/pb"
	"google.golang.org/protobuf/proto"
)

// The wire protocol carries the messages of hub.proto without gRPC. A frame is
// the length of its content (4 bytes, big endian), a type (1 byte) and the
// content. PROTOCOL.md describes it for people who write another client.

// ALPN is the name of the wire protocol in the TLS handshake.
const ALPN = "onceenv/1"

const (
	frameHello   = 1
	frameChanges = 2
	frameReport  = 3
	framePing    = 4
	frameError   = 5
)

// The most that one message may take, by type. A reader checks the length before
// it receives anything.
const (
	MaxHello   = 64 << 10
	MaxReport  = 512 << 10
	maxError   = 1 << 10
	frameBytes = 5
)

// ErrFrame means that the other side does not keep to the protocol.
var ErrFrame = errors.New("the other side does not keep to the protocol")

func writeFrame(w io.Writer, kind byte, m proto.Message) error {
	b := make([]byte, frameBytes, frameBytes+proto.Size(m))
	b, err := proto.MarshalOptions{}.MarshalAppend(b, m)
	if err != nil {
		return err
	}
	binary.BigEndian.PutUint32(b, uint32(len(b)-frameBytes))
	b[4] = kind
	_, err = w.Write(b) // one call, so that a small message is one packet
	return err
}

// readFrame reads one message. limits has the types that may come, with the
// largest size of each.
func readFrame(r *bufio.Reader, limits map[byte]int) (byte, []byte, error) {
	var h [frameBytes]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n, kind := binary.BigEndian.Uint32(h[:4]), h[4]
	limit, ok := limits[kind]
	if !ok {
		return 0, nil, fmt.Errorf("%w: type %d is not allowed here", ErrFrame, kind)
	}
	if uint64(n) > uint64(limit) {
		return 0, nil, fmt.Errorf("%w: a message of %d bytes", ErrFrame, n)
	}
	// The buffer grows with what arrives. The length alone reserves nothing.
	var b bytes.Buffer
	if _, err := io.CopyN(&b, r, int64(n)); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	return kind, b.Bytes(), nil
}

// packPoll puts the Hello first, where ReadPollHello expects it. Two protobuf
// messages one after the other are their sum.
func packPoll(p *pb.Poll) ([]byte, error) {
	b, err := proto.Marshal(&pb.Poll{Hello: p.Hello})
	if err != nil {
		return nil, err
	}
	return proto.MarshalOptions{}.MarshalAppend(b, &pb.Poll{Reports: p.Reports, WaitSeconds: p.WaitSeconds, SeenReports: p.SeenReports})
}

// ReadPollHello reads only the Hello at the start of a Poll, so that a hub can check
// it before it receives the rest.
func ReadPollHello(r *bufio.Reader) (*pb.Hello, error) {
	const helloField = 1<<3 | 2 // number 1, with a length
	if tag, err := r.ReadByte(); err != nil || tag != helloField {
		return nil, ErrFrame
	}
	n, err := binary.ReadUvarint(r)
	if err != nil || n > MaxHello {
		return nil, ErrFrame
	}
	b, err := io.ReadAll(io.LimitReader(r, int64(n)))
	if err != nil || uint64(len(b)) != n {
		return nil, ErrFrame
	}
	h := &pb.Hello{}
	return h, decode(b, h)
}

func decode(b []byte, m proto.Message) error {
	if err := proto.Unmarshal(b, m); err != nil {
		return fmt.Errorf("%w: %v", ErrFrame, err)
	}
	return nil
}

var fromClient = map[byte]int{frameHello: MaxHello, frameReport: MaxReport, framePing: 0}

// ReadFirst reads a client's first message, which can only be a Hello.
func ReadFirst(r *bufio.Reader) (*pb.ClientMessage, error) {
	return readClient(r, map[byte]int{frameHello: MaxHello})
}

// ReadClient reads a message that a client sent.
func ReadClient(r *bufio.Reader) (*pb.ClientMessage, error) { return readClient(r, fromClient) }

func readClient(r *bufio.Reader, limits map[byte]int) (*pb.ClientMessage, error) {
	kind, b, err := readFrame(r, limits)
	if err != nil {
		return nil, err
	}
	switch kind {
	case frameHello:
		m := &pb.Hello{}
		return &pb.ClientMessage{Kind: &pb.ClientMessage_Hello{Hello: m}}, decode(b, m)
	case frameReport:
		m := &pb.Report{}
		return &pb.ClientMessage{Kind: &pb.ClientMessage_Report{Report: m}}, decode(b, m)
	}
	return &pb.ClientMessage{Kind: &pb.ClientMessage_Ping{Ping: &pb.Ping{}}}, nil
}

// WriteClient sends a message to a hub.
func WriteClient(w io.Writer, m *pb.ClientMessage) error {
	switch k := m.Kind.(type) {
	case *pb.ClientMessage_Hello:
		return writeFrame(w, frameHello, k.Hello)
	case *pb.ClientMessage_Report:
		return writeFrame(w, frameReport, k.Report)
	case *pb.ClientMessage_Ping:
		return writeFrame(w, framePing, k.Ping)
	}
	return errors.New("empty message")
}

var fromServer = map[byte]int{frameChanges: MaxFile, framePing: 0, frameError: maxError}

// ReadServer reads a message that a hub sent.
func ReadServer(r *bufio.Reader) (*pb.ServerMessage, error) {
	kind, b, err := readFrame(r, fromServer)
	if err != nil {
		return nil, err
	}
	switch kind {
	case frameChanges:
		m := &pb.Changes{}
		return &pb.ServerMessage{Kind: &pb.ServerMessage_Changes{Changes: m}}, decode(b, m)
	case frameError:
		m := &pb.Error{}
		return &pb.ServerMessage{Kind: &pb.ServerMessage_Error{Error: m}}, decode(b, m)
	}
	return &pb.ServerMessage{Kind: &pb.ServerMessage_Ping{Ping: &pb.Ping{}}}, nil
}

// WriteServer sends a message to a client.
func WriteServer(w io.Writer, m *pb.ServerMessage) error {
	switch k := m.Kind.(type) {
	case *pb.ServerMessage_Changes:
		return writeFrame(w, frameChanges, k.Changes)
	case *pb.ServerMessage_Ping:
		return writeFrame(w, framePing, k.Ping)
	case *pb.ServerMessage_Error:
		return writeFrame(w, frameError, k.Error)
	}
	return errors.New("empty message")
}
