package cli

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/Abhishek-Punhani/onceenv/internal/agent"
)

type obj = map[string]any

type install struct {
	namespace  string // the agent's own
	namespaces []string
	image      string
	pull       string
	restart    bool
}

const (
	agentName     = "onceenv-agent"
	annNamespaces = "onceenv.dev/namespaces" // charts/onceenv-agent writes both of these too
	annRestart    = "onceenv.dev/allow-restart"
)

func meta(ns, name string) obj {
	m := obj{"name": name, "labels": obj{"app.kubernetes.io/name": agentName}}
	if ns != "" {
		m["namespace"] = ns
	}
	return m
}

// objects are what the agent needs in a cluster. It has no right that covers the
// whole cluster, and none to read other objects in its own namespace.
func (i *install) objects() []obj {
	account := obj{"kind": "ServiceAccount", "name": agentName, "namespace": i.namespace}
	bind := func(ns string) obj {
		return obj{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": meta(ns, i.role()),
			"roleRef": obj{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": i.role()}, "subjects": []obj{account}}
	}
	role := func(ns string, rules ...obj) obj {
		return obj{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": meta(ns, i.role()), "rules": rules}
	}
	out := []obj{
		{"apiVersion": "v1", "kind": "Namespace", "metadata": obj{"name": i.namespace, "labels": obj{"pod-security.kubernetes.io/enforce": "restricted"}}},
		{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": meta(i.namespace, agentName)},
		// Empty: the agent puts its key in. So it needs no right to create Secrets here.
		{"apiVersion": "v1", "kind": "Secret", "metadata": meta(i.namespace, agent.StateSecret)},
		role(i.namespace,
			obj{"apiGroups": []string{""}, "resources": []string{"secrets"}, "resourceNames": []string{agent.StateSecret}, "verbs": []string{"get", "update", "patch"}},
			obj{"apiGroups": []string{""}, "resources": []string{"configmaps"}, "resourceNames": []string{agent.ConfigName}, "verbs": []string{"get"}}),
		bind(i.namespace),
	}
	for _, ns := range i.namespaces {
		rules := []obj{{"apiGroups": []string{""}, "resources": []string{"secrets"}, "verbs": []string{"get", "list", "create", "update", "delete"}}}
		if i.restart {
			rules = append(rules, obj{"apiGroups": []string{"apps"}, "resources": []string{"deployments"}, "verbs": []string{"get", "patch"}})
		}
		out = append(out, role(ns, rules...), bind(ns))
	}
	labels := obj{"app.kubernetes.io/name": agentName}
	m := meta(i.namespace, agentName)
	m["annotations"] = obj{annNamespaces: strings.Join(i.namespaces, ","), annRestart: strconv.FormatBool(i.restart)}
	return append(out, obj{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": m, "spec": obj{
		"replicas": 1, "strategy": obj{"type": "Recreate"}, "selector": obj{"matchLabels": labels},
		"template": obj{"metadata": obj{"labels": labels}, "spec": obj{
			"serviceAccountName":            agentName,
			"securityContext":               obj{"runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532, "seccompProfile": obj{"type": "RuntimeDefault"}},
			"terminationGracePeriodSeconds": 10,
			"containers": []obj{{"name": "agent", "image": i.image, "imagePullPolicy": i.pull,
				"env":             []obj{{"name": "POD_NAMESPACE", "valueFrom": obj{"fieldRef": obj{"fieldPath": "metadata.namespace"}}}},
				"securityContext": obj{"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": obj{"drop": []string{"ALL"}}},
				"resources":       obj{"requests": obj{"cpu": "10m", "memory": "32Mi"}, "limits": obj{"memory": "128Mi"}}}},
		}}}})
}

// role has the agent's namespace in it, so that two agents can share a target
// namespace.
func (i *install) role() string { return agentName + "-" + i.namespace }

func (i *install) config(c *agent.Config) (obj, error) {
	b, err := json.MarshalIndent(c, "", " ")
	return obj{"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta(i.namespace, agent.ConfigName), "data": obj{"config.json": string(b)}}, err
}

func list(o ...obj) []byte {
	b, _ := json.MarshalIndent(obj{"apiVersion": "v1", "kind": "List", "items": o}, "", "  ")
	return append(b, '\n')
}
