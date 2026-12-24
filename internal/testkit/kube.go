package testkit

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// Kube is a small Kubernetes API: enough to keep Secrets, ConfigMaps and
// Deployments, with the rules that an agent can run into.
type Kube struct {
	URL string

	mu      sync.Mutex
	objects map[string]map[string]any // by path
	n       int
	Writes  []string               // every change that arrived
	refuse  func(m, p string) bool // answers 403
}

// StartKube runs one.
func StartKube(t testing.TB) *Kube {
	k := &Kube{objects: map[string]map[string]any{}}
	s := httptest.NewServer(k)
	t.Cleanup(s.Close)
	k.URL = s.URL
	return k
}

// Refuse answers 403 to every request that f picks, also while an agent is connected.
func (k *Kube) Refuse(f func(method, path string) bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.refuse = f
}

func copied(o map[string]any) map[string]any {
	b, _ := json.Marshal(o)
	var n map[string]any
	json.Unmarshal(b, &n)
	return n
}

func meta(o map[string]any) map[string]any {
	m, _ := o["metadata"].(map[string]any)
	if m == nil {
		m = map[string]any{}
		o["metadata"] = m
	}
	return m
}

func (k *Kube) put(p string, o map[string]any) {
	k.n++
	m := meta(o)
	m["resourceVersion"] = fmt.Sprint(k.n)
	if m["uid"] == nil {
		m["uid"] = fmt.Sprint("uid-", k.n)
	}
	k.objects[p] = o
}

// Set stores an object as another program would. Get returns a copy, or nil.
func (k *Kube) Set(p string, o map[string]any) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.put(p, copied(o))
}

func (k *Kube) Get(p string) map[string]any {
	k.mu.Lock()
	defer k.mu.Unlock()
	if o := k.objects[p]; o != nil {
		return copied(o)
	}
	return nil
}

// Delete removes an object.
func (k *Kube) Delete(p string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.objects, p)
}

// Changes returns the changes so far.
func (k *Kube) Changes() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]string(nil), k.Writes...)
}

func merge(dst, src map[string]any) {
	for n, v := range src {
		if m, is := v.(map[string]any); is {
			d, _ := dst[n].(map[string]any)
			if d == nil {
				d = map[string]any{}
				dst[n] = d
			}
			merge(d, m)
		} else {
			dst[n] = v
		}
	}
}

func (k *Kube) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	fail := func(code int, reason string) {
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "reason": reason})
	}
	p := r.URL.Path
	if k.refuse != nil && k.refuse(r.Method, p) {
		fail(403, "Forbidden")
		return
	}
	if r.Method != "GET" {
		k.Writes = append(k.Writes, r.Method+" "+p)
	}
	var in map[string]any
	if r.Body != nil {
		json.NewDecoder(r.Body).Decode(&in)
	}
	old := k.objects[p]
	if sel, _ := url.QueryUnescape(r.URL.Query().Get("labelSelector")); r.Method == "GET" && sel != "" {
		name, want, _ := strings.Cut(sel, "=")
		items := []any{}
		for q, o := range k.objects {
			l, _ := meta(o)["labels"].(map[string]any)
			if strings.HasPrefix(q, p+"/") && l[name] == want {
				items = append(items, o)
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"items": items})
		return
	}
	if r.Method == "POST" {
		p += "/" + fmt.Sprint(meta(in)["name"])
		if k.objects[p] != nil {
			fail(409, "AlreadyExists")
			return
		}
		k.put(p, in)
		json.NewEncoder(w).Encode(in)
		return
	}
	if old == nil {
		fail(404, "NotFound")
		return
	}
	switch r.Method {
	case "PUT":
		if v := meta(in)["resourceVersion"]; v != nil && v != meta(old)["resourceVersion"] {
			fail(409, "Conflict")
			return
		}
		if old["type"] != nil && in["type"] != nil && old["type"] != in["type"] {
			fail(422, "Invalid")
			return
		}
		meta(in)["uid"] = meta(old)["uid"]
		k.put(p, in)
	case "PATCH":
		n := maps.Clone(copied(old))
		merge(n, in)
		k.put(p, n)
	case "DELETE":
		if c, _ := in["preconditions"].(map[string]any); c != nil && c["uid"] != meta(old)["uid"] {
			fail(409, "Conflict")
			return
		}
		delete(k.objects, p)
		json.NewEncoder(w).Encode(map[string]any{"kind": "Status"})
		return
	}
	json.NewEncoder(w).Encode(k.objects[p])
}
