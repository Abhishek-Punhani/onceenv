// Package server is onceenv-server: it stores signed, encrypted team files and
// decides who may fetch and extend them. It never holds a value or a private key.
package server

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"

	"github.com/Abhishek-Punhani/onceenv/internal/identity"
	"github.com/Abhishek-Punhani/onceenv/internal/oidc"
	"github.com/Abhishek-Punhani/onceenv/internal/remote"
	"github.com/BurntSushi/toml"
)

// Limits apply to one project. Zero means the default.
type Limits struct {
	FileBytes        int64 `toml:"file_bytes"`
	Changes          int   `toml:"changes"` // entries in the log
	Secrets          int   `toml:"secrets"`
	People           int   `toml:"people"`
	Machines         int   `toml:"machines"`
	RequestsPerMin   int   `toml:"requests_per_minute"`    // for each member
	ProjectsPerOwner int   `toml:"projects_per_owner"`     // only in [limits]
	IPRequestsPerMin int   `toml:"ip_requests_per_minute"` // only in [limits]
	Projects         int   `toml:"projects"`               // only in [limits]
}

var defaults = Limits{FileBytes: 4 << 20, Changes: 600, Secrets: 200, People: 25, Machines: 50, RequestsPerMin: 60,
	ProjectsPerOwner: 20, IPRequestsPerMin: 300, Projects: 1000}

func (l Limits) or(d Limits) Limits {
	n := func(a, b int) int {
		if a > 0 {
			return a
		}
		return b
	}
	if l.FileBytes <= 0 {
		l.FileBytes = d.FileBytes
	}
	l.Changes, l.Secrets, l.People, l.Machines = n(l.Changes, d.Changes), n(l.Secrets, d.Secrets), n(l.People, d.People), n(l.Machines, d.Machines)
	l.RequestsPerMin, l.ProjectsPerOwner = n(l.RequestsPerMin, d.RequestsPerMin), n(l.ProjectsPerOwner, d.ProjectsPerOwner)
	l.IPRequestsPerMin, l.Projects = n(l.IPRequestsPerMin, d.IPRequestsPerMin), n(l.Projects, d.Projects)
	return l
}

// Config is the server's configuration file.
type Config struct {
	Listen         string            `toml:"listen"`
	GRPCListen     string            `toml:"grpc_listen"` // also serve clusters over gRPC
	WireListen     string            `toml:"wire_listen"` // also serve clusters over the wire protocol
	PublicURL      string            `toml:"public_url"`  // what clients use; every signature names it
	DataDir        string            `toml:"data_dir"`
	TLSCert        string            `toml:"tls_cert"`
	TLSKey         string            `toml:"tls_key"`
	BehindProxy    bool              `toml:"behind_proxy"`    // something in front of this server does TLS
	TrustedProxies []string          `toml:"trusted_proxies"` // whose X-Forwarded-For to believe
	Owners         []string          `toml:"owners"`          // fingerprints that may create projects
	AnyoneCreates  bool              `toml:"anyone_can_create"`
	Limits         Limits            `toml:"limits"`
	ProjectLimits  map[string]Limits `toml:"project_limits"` // by project ID
	OIDC           []oidc.Issuer     `toml:"oidc"`

	proxies []netip.Prefix
}

// LoadConfig reads and checks a file.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{}
	md, err := toml.Decode(string(b), c)
	if err != nil {
		return nil, err
	}
	if u := md.Undecoded(); len(u) > 0 {
		return nil, fmt.Errorf("unknown setting %q", u[0].String())
	}
	return c, c.check()
}

func (c *Config) check() (err error) {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8787"
	}
	if c.DataDir == "" {
		return errors.New("data_dir is missing")
	}
	if c.PublicURL, err = remote.ServerURL(c.PublicURL); err != nil {
		return fmt.Errorf("public_url: %w", err)
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("tls_cert and tls_key belong together")
	}
	if (c.GRPCListen != "" || c.WireListen != "") && c.TLSCert == "" {
		return errors.New("grpc_listen and wire_listen need tls_cert and tls_key: clusters check the hub's own certificate, so a proxy must pass these connections through unopened")
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if ip := net.ParseIP(host); c.TLSCert == "" && !c.BehindProxy && (ip == nil || !ip.IsLoopback()) {
		return errors.New("this would serve plain http to the network. Set tls_cert and tls_key, or behind_proxy = true if a proxy in front does TLS")
	}
	c.proxies = nil
	for _, p := range c.TrustedProxies {
		n, err := netip.ParsePrefix(p)
		if err != nil {
			return fmt.Errorf("trusted_proxies: %q is not a range such as 10.0.0.0/8", p)
		}
		c.proxies = append(c.proxies, n.Masked())
	}
	if c.BehindProxy && len(c.proxies) == 0 {
		return errors.New("behind_proxy needs trusted_proxies, the addresses of the proxy. Without them every caller seems to have the proxy's address, and one stranger can use up the requests of all")
	}
	for _, o := range c.Owners {
		if len(o) != 29 {
			return fmt.Errorf("owners: %q is not a fingerprint (see `onceenv id`)", o)
		}
	}
	for id := range c.ProjectLimits {
		if !remote.IsHash(id) {
			return fmt.Errorf("project_limits: %q is not a project ID", id)
		}
	}
	c.Limits = c.Limits.or(defaults)
	return nil
}

func (c *Config) limits(project string) Limits { return c.ProjectLimits[project].or(c.Limits) }

func (c *Config) mayCreate(id string) bool {
	if c.AnyoneCreates {
		return true
	}
	for _, o := range c.Owners {
		if identity.MatchFingerprint(o, id) {
			return true
		}
	}
	return false
}
