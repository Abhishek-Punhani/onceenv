package cli

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/pb"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
	"google.golang.org/protobuf/encoding/protodelim"
)

// cmdSDK answers one request of sdk.proto. The SDK that started it holds the other
// ends of stdin and stdout, so there is no port and no socket that another program
// could reach.
func cmdSDK(x *ctx, args []string) error {
	if _, err := x.flags("sdk", args, nil); err != nil {
		return err
	}
	if isTTY(x.out) || isTTY(x.in) {
		return errors.New("this is for the SDKs, which start it themselves. To start a program with its values: onceenv run --remote -- COMMAND")
	}
	in := bufio.NewReader(x.in)
	q := &pb.SdkRequest{}
	if err := (protodelim.UnmarshalOptions{MaxSize: 64 << 10}).UnmarshalFrom(in, q); err != nil {
		return errors.New("bad request")
	}
	var mu sync.Mutex
	send := func(m *pb.SdkResponse) error {
		mu.Lock()
		defer mu.Unlock()
		_, err := protodelim.MarshalTo(x.out, m)
		return err
	}
	fail := func(err error) error {
		return send(&pb.SdkResponse{Kind: &pb.SdkResponse_Error{Error: &pb.SdkError{Message: err.Error(), Retryable: errors.Is(err, remote.ErrUnreachable)}}})
	}
	values := func(r *remote.Result) error {
		v, err := r.Values()
		if err != nil {
			return err
		}
		seq, _ := r.Team.Head()
		return send(&pb.SdkResponse{Kind: &pb.SdkResponse_Values{Values: &pb.Values{Values: v, Versions: r.Versions(), Head: int64(seq), CachedSeconds: uint32((r.Cached + time.Second - 1) / time.Second)}}})
	}
	tk, err := remote.TokenFromEnv()
	if err != nil {
		return fail(err)
	}
	options := func(o *pb.SdkOptions) remote.Options {
		r := remote.Options{Connect: o.GetConnect(), CacheDir: o.GetCacheDir(), CacheAge: time.Duration(o.GetCacheMaxAgeSeconds()) * time.Second,
			Timeout: time.Duration(o.GetTimeoutSeconds()) * time.Second,
			Warn:    func(s string) { send(&pb.SdkResponse{Kind: &pb.SdkResponse_Warning{Warning: s}}) }}
		if r.Connect == "" {
			r.Connect = os.Getenv(remote.EnvConnect)
		}
		if r.CacheAge == 0 {
			r.CacheAge = 24 * time.Hour
		}
		return r
	}
	switch k := q.Kind.(type) {
	case *pb.SdkRequest_Load:
		r, err := remote.Fetch(context.Background(), tk, options(k.Load.Options))
		if err == nil {
			err = values(r)
		}
		if err != nil {
			return fail(err)
		}
		return nil
	case *pb.SdkRequest_Watch:
		// The program that started this one closes stdin, or is gone.
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		go func() { io.Copy(io.Discard, in); stop() }()
		if err := remote.Follow(ctx, tk, options(k.Watch.Options), values); err != nil && ctx.Err() == nil {
			return fail(err)
		}
		return nil
	}
	return fail(errors.New("unknown request: the SDK is newer than this program"))
}
