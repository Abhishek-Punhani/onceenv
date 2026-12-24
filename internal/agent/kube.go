package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Kube is the small part of the Kubernetes API that the agent needs. The usual
// client library would be most of the code in a pod that holds production keys.
type Kube struct {
	URL   string
	Token func() (string, error)
	HTTP  *http.Client
}

const accountDir = "/var/run/secrets/kubernetes.io/serviceaccount/"

// InCluster uses the pod's service account.
func InCluster() (*Kube, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("this program runs inside a Kubernetes cluster. Install it with: onceenv cluster add")
	}
	pem, err := os.ReadFile(accountDir + "ca.crt")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("the cluster's CA file holds no certificate")
	}
	return &Kube{
		URL: "https://" + net.JoinHostPort(host, port),
		Token: func() (string, error) { // Kubernetes replaces it about every hour
			b, err := os.ReadFile(accountDir + "token")
			return strings.TrimSpace(string(b)), err
		},
		HTTP: &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

// Meta is an object's metadata.
type Meta struct {
	Name            string            `json:"name,omitempty"`
	Namespace       string            `json:"namespace,omitempty"`
	ResourceVersion string            `json:"resourceVersion,omitempty"`
	UID             string            `json:"uid,omitempty"`
	Labels          map[string]string `json:"labels,omitempty"`
	Annotations     map[string]string `json:"annotations,omitempty"`
}

// Secret is a Kubernetes Secret.
type Secret struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Meta       Meta              `json:"metadata"`
	Type       string            `json:"type,omitempty"`
	Data       map[string][]byte `json:"data,omitempty"`
}

// ConfigMap is a Kubernetes ConfigMap.
type ConfigMap struct {
	Data map[string]string `json:"data"`
}

// Deployment has the one part of a Deployment that a restart needs.
type Deployment struct {
	Spec struct {
		Template struct {
			Meta Meta `json:"metadata"`
		} `json:"template"`
	} `json:"spec"`
}

var (
	errNotFound = errors.New("not found")
	errChanged  = errors.New("someone else changed it at the same moment")
)

func path(group, ns, kind, name string) string {
	p := group + "/namespaces/" + url.PathEscape(ns) + "/" + kind
	if name != "" {
		p += "/" + url.PathEscape(name)
	}
	return p
}

func secretPath(ns, name string) string     { return path("/api/v1", ns, "secrets", name) }
func deploymentPath(ns, name string) string { return path("/apis/apps/v1", ns, "deployments", name) }

func (k *Kube) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, method, k.URL+path, body)
	if err != nil {
		return err
	}
	tok, err := k.Token()
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+tok)
	r.Header.Set("Accept", "application/json")
	switch {
	case method == "PATCH":
		r.Header.Set("Content-Type", "application/strategic-merge-patch+json")
	case in != nil:
		r.Header.Set("Content-Type", "application/json")
	}
	res, err := k.HTTP.Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
	if err != nil {
		return err
	}
	switch {
	case res.StatusCode == 404:
		return errNotFound
	case res.StatusCode == 409:
		return errChanged
	case res.StatusCode >= 300:
		// The body may repeat what was sent, so only the reason goes on.
		var st struct{ Reason string }
		json.Unmarshal(b, &st)
		return fmt.Errorf("Kubernetes refused to %s %s: %d %s", strings.ToLower(method), path, res.StatusCode, st.Reason)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}
