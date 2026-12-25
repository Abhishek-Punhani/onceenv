// Package onceenv lets a Go program take its own secrets from a onceenv server
// at startup.
//
// If you can, start the program with `onceenv run --remote -- program` instead.
// Then the machine token is not in the program's environment at all.
package onceenv

import (
	"context"
	"os"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/remote"
)

// Options may be left empty.
type Options struct {
	Timeout     time.Duration // for all attempts together; 0 means 30 seconds
	CacheDir    string        // keep an encrypted copy here, for when the server cannot be reached
	CacheMaxAge time.Duration // the oldest copy to use
	Warn        func(string)  // told when a cached copy is used
	Connect     string        // "" for what the token says, or "https", "grpc://host:port", "wire://host:port"
}

func (o *Options) remote() remote.Options {
	c := o.Connect
	if c == "" {
		c = os.Getenv(remote.EnvConnect)
	}
	return remote.Options{Timeout: o.Timeout, CacheDir: o.CacheDir, CacheAge: o.CacheMaxAge, Warn: o.Warn, Connect: c}
}

// Load returns every key that the machine token gives access to. It reads the
// token from the file named in ONCEENV_TOKEN_FILE, or from ONCEENV_TOKEN, and
// removes that variable from this process so that children do not inherit it.
// It does not read onceenv.toml.
func Load(ctx context.Context, o Options) (map[string]string, error) {
	t, err := remote.TokenFromEnv()
	os.Unsetenv(remote.EnvToken)
	if err != nil {
		return nil, err
	}
	r, err := remote.Fetch(ctx, t, o.remote())
	if err != nil {
		return nil, err
	}
	return r.Values()
}

// Watch calls fn with every key that the machine token gives access to: now, and
// again after each change to one of them. It ends when ctx ends, when fn returns
// an error, or when the machine is no longer allowed. While the server cannot be
// reached, the last values stay valid and Watch keeps trying.
//
// It reads the token as Load does, so call one of the two, once.
func Watch(ctx context.Context, o Options, fn func(map[string]string) error) error {
	t, err := remote.TokenFromEnv()
	os.Unsetenv(remote.EnvToken)
	if err != nil {
		return err
	}
	return remote.Follow(ctx, t, o.remote(), func(r *remote.Result) error {
		v, err := r.Values()
		if err != nil {
			return err
		}
		return fn(v)
	})
}
