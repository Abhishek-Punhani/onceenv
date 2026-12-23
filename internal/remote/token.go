package remote

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
)

// Variables that a deployed program is configured with. `run` removes them from
// the child's environment.
const (
	EnvToken     = "ONCEENV_TOKEN"
	EnvTokenFile = "ONCEENV_TOKEN_FILE"
	EnvOIDCFile  = "ONCEENV_OIDC_TOKEN_FILE"
	EnvCAFile    = "ONCEENV_SERVER_CA"
	EnvConnect   = "ONCEENV_CONNECT" // instead of what the token says
)

const tokenPrefix = "onceenv-machine1:"

// Token is everything a machine needs. It holds private keys.
type Token struct {
	Server  string            `json:"server"`
	Project string            `json:"project"` // hash of the first log entry
	Seq     int               `json:"seq"`     // the log must contain this entry
	Head    string            `json:"head"`
	OIDC    string            `json:"oidc,omitempty"`    // audience, if the server also wants a workload identity
	Connect string            `json:"connect,omitempty"` // see ParseConnect
	Key     *identity.Private `json:"key"`
}

func (t *Token) String() string {
	b, _ := json.Marshal(t)
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// ParseToken reads String's output. Its errors never repeat the input.
func ParseToken(s string) (*Token, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, tokenPrefix) {
		return nil, errors.New("this is not a onceenv machine token (it starts with " + tokenPrefix + ")")
	}
	bad := errors.New("the machine token is damaged or incomplete")
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, tokenPrefix))
	if err != nil {
		return nil, bad
	}
	t := &Token{}
	if json.Unmarshal(b, t) != nil || t.Key == nil || !IsHash(t.Project) || !IsHash(t.Head) || t.Seq < 1 {
		return nil, bad
	}
	if _, err := t.Key.Public(); err != nil {
		return nil, bad
	}
	if t.Server, err = ServerURL(t.Server); err != nil {
		return nil, err
	}
	if _, _, err := ParseConnect(t.Connect); err != nil {
		return nil, bad
	}
	return t, nil
}

// TokenFromEnv reads the token from the file named in ONCEENV_TOKEN_FILE, or
// from ONCEENV_TOKEN.
func TokenFromEnv() (*Token, error) {
	s, file := os.Getenv(EnvToken), os.Getenv(EnvTokenFile)
	switch {
	case s != "" && file != "":
		return nil, fmt.Errorf("set only one of %s and %s", EnvToken, EnvTokenFile)
	case file != "":
		b, err := readSmall(file)
		if err != nil {
			return nil, fmt.Errorf("cannot read the machine token: %w", err)
		}
		s = b
	case s == "":
		return nil, fmt.Errorf("no machine token: set %s to a file that holds it, or %s", EnvTokenFile, EnvToken)
	}
	return ParseToken(s)
}

func readSmall(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	return strings.TrimSpace(string(b)), err
}

// ServerURL checks and normalises a server address: scheme and host only, and
// plain http only for this computer.
func ServerURL(s string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return "", errors.New("the server address must look like https://secrets.example.com")
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	switch u.Scheme {
	case "https":
		if port == "443" {
			port = ""
		}
	case "http":
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", errors.New("the server address must use https. Plain http works only for localhost")
		}
	default:
		return "", errors.New("the server address must start with https://")
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return u.Scheme + "://" + host, nil
}
