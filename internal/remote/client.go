package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
)

// MaxFile bounds what a client accepts from a server.
const MaxFile = 32 << 20

var (
	// ErrUnreachable covers everything that a later attempt may fix.
	ErrUnreachable = errors.New("the server cannot be reached")
	// ErrDenied is all a server says when it refuses.
	ErrDenied = errors.New("the server refused. It does not say why: the project may not be there, the member may have been removed, " +
		"the workload identity may not fit, or a clock may be wrong")
	// ErrConflict means the stored file has changes that the pushed one does not.
	ErrConflict = errors.New("the server has changes that you do not have: run `onceenv server pull`, then push again")
)

// Client talks to one server as one member.
type Client struct {
	Server   string // from ServerURL
	Key      *identity.Private
	CA       []byte // PEM, or nil for ONCEENV_SERVER_CA or the system's
	OIDC     string // audience of the workload identity token to attach, or ""
	Attempts int    // 0 means 4

	http *http.Client
}

func (c *Client) client() (*http.Client, error) {
	if c.http != nil {
		return c.http, nil
	}
	t, err := transport(c.Server, c.CA, 15*time.Second)
	if err != nil {
		return nil, err
	}
	c.http = &http.Client{Transport: t, CheckRedirect: noRedirect}
	return c.http, nil
}

// Get returns the project's file, as far as this member may have it.
func (c *Client) Get(ctx context.Context, project string) ([]byte, error) {
	return c.do(ctx, "GET", "/v1/projects/"+project+"/file", nil)
}

// Put replaces the project's file with a longer version of it.
func (c *Client) Put(ctx context.Context, project string, file []byte) error {
	_, err := c.do(ctx, "PUT", "/v1/projects/"+project+"/file", file)
	return err
}

// Create stores a new project.
func (c *Client) Create(ctx context.Context, file []byte) error {
	_, err := c.do(ctx, "POST", "/v1/projects", file)
	return err
}

func (c *Client) do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	h, err := c.client()
	if err != nil {
		return nil, err
	}
	pub, err := c.Key.Public()
	if err != nil {
		return nil, err
	}
	n := c.Attempts
	if n <= 0 {
		n = 4
	}
	wait := 300 * time.Millisecond
	for i := 1; ; i++ {
		b, after, err := c.once(ctx, h, pub.ID(), method, path, body)
		if err == nil || !errors.Is(err, ErrUnreachable) || i == n {
			return b, err
		}
		// Random waits keep a fleet that restarts together from returning together.
		d := max(wait/2+rand.N(wait), min(after, 10*time.Second))
		wait *= 3
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(d):
		}
	}
}

func (c *Client) once(ctx context.Context, h *http.Client, id, method, path string, body []byte) (_ []byte, after time.Duration, err error) {
	r, err := http.NewRequestWithContext(ctx, method, c.Server+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	oidc := ""
	if c.OIDC != "" {
		if oidc, err = workloadToken(ctx, c.OIDC); err != nil {
			return nil, 0, err
		}
	}
	// Every attempt gets a new time and nonce, or the server would call it a replay.
	if err := Sign(r, c.Server, c.Key, id, body, oidc); err != nil {
		return nil, 0, err
	}
	res, err := h.Do(r)
	if err != nil {
		return nil, 0, down(err)
	}
	defer res.Body.Close()
	if res.StatusCode == 200 {
		b, err := io.ReadAll(io.LimitReader(res.Body, MaxFile+1))
		if err != nil {
			return nil, 0, down(err)
		}
		if len(b) > MaxFile {
			return nil, 0, errors.New("the server's answer is too large")
		}
		return b, 0, nil
	}
	after, err = statusError(res, c.Server)
	return nil, after, err
}

// statusError explains an answer other than 200, and says how long to wait.
func statusError(res *http.Response, server string) (time.Duration, error) {
	switch {
	case res.StatusCode == 403:
		if t, err := http.ParseTime(res.Header.Get("Date")); err == nil && time.Since(t).Abs() > Window-10*time.Second {
			return 0, fmt.Errorf("%w. This computer's clock and the server's differ by %s", ErrDenied, time.Since(t).Abs().Round(time.Second))
		}
		return 0, ErrDenied
	case res.StatusCode == 409:
		return 0, ErrConflict
	case res.StatusCode == 400:
		return 0, errors.New("the server says the file is not valid. Is the server's version older than yours?")
	case res.StatusCode == 413:
		return 0, errors.New("the server refused: the file is over the limits of this project")
	case res.StatusCode == 429 || res.StatusCode >= 500:
		s, _ := strconv.Atoi(res.Header.Get("Retry-After"))
		return time.Duration(min(max(s, 0), 60)) * time.Second, down(fmt.Errorf("status %d", res.StatusCode))
	}
	return 0, fmt.Errorf("unexpected status %d. Is %s a onceenv server?", res.StatusCode, server)
}

// workloadToken gets a short-lived token from the platform this program runs on:
// a file that the platform keeps fresh (Kubernetes), or GitHub Actions.
func workloadToken(ctx context.Context, audience string) (string, error) {
	if f := os.Getenv(EnvOIDCFile); f != "" {
		s, err := readSmall(f)
		if err != nil {
			return "", fmt.Errorf("cannot read the workload identity: %w", err)
		}
		return s, nil
	}
	raw, bearer := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if raw == "" || bearer == "" {
		return "", fmt.Errorf("this machine also needs a workload identity for %s: set %s, or in GitHub Actions give the job `id-token: write`", audience, EnvOIDCFile)
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Hostname() != "127.0.0.1") {
		return "", errors.New("the GitHub Actions token address is not https")
	}
	q := u.Query()
	q.Set("audience", audience)
	u.RawQuery = q.Encode()
	r, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return "", errors.New("bad GitHub Actions token address")
	}
	r.Header.Set("Authorization", "Bearer "+bearer)
	hc := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := hc.Do(r)
	if err != nil {
		return "", fmt.Errorf("%w: GitHub Actions gave no identity token", ErrUnreachable)
	}
	defer res.Body.Close()
	var v struct{ Value string }
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&v) != nil || v.Value == "" {
		return "", fmt.Errorf("%w: GitHub Actions gave no identity token (status %d)", ErrUnreachable, res.StatusCode)
	}
	return v.Value, nil
}
