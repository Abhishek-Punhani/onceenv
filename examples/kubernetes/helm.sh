#!/usr/bin/env bash
# Both Helm charts in one real cluster: install, use, upgrade, uninstall. Fake values.
#
#   examples/kubernetes/helm.sh     needs go, docker, kubectl, helm and kind (0.32 or later)
#
# It makes and deletes only the cluster onceenv-helm, the container
# onceenv-helm-laptop and the images onceenv-helm-*.
set -euo pipefail
cd "$(dirname "$0")/../.."
NODE=${NODE:-kindest/node:v1.37.0}
P=onceenv-helm
tmp=$(mktemp -d)
export KUBECONFIG=$tmp/kubeconfig HELM_CONFIG_HOME=$tmp/h1 HELM_CACHE_HOME=$tmp/h2 HELM_DATA_HOME=$tmp/h3
began=$SECONDS
finish() {
  code=$?
  if [ $code != 0 ]; then
    echo "FAILED (exit $code)"
    kubectl get pods -A 2>&1 | grep onceenv || true
    kubectl -n hub describe pods 2>&1 | tail -12 || true
    for x in "hub deployment/onceenv-hub" "agent deployment/onceenv-agent"; do echo "--- $x"; kubectl -n "${x% *}" logs "${x#* }" --tail 8 2>&1 || true; done
  fi
  docker rm -f $P-laptop >/dev/null 2>&1 || true
  kind delete cluster --name $P >/dev/null 2>&1 || true
  docker image rm $P-hub:1 $P-agent:1 >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
step() { printf '%4ss  %s\n' $((SECONDS - began)) "$*"; }
die() { echo "  $*" >&2; exit 1; }
if kind get clusters 2>/dev/null | grep -qx $P; then die "the cluster $P exists already: kind delete cluster --name $P"; fi
trap finish EXIT
once() { docker exec -i $P-laptop onceenv "$@"; }
secret() { kubectl -n shop get secret app -o 'jsonpath={.data.DB_URL}' 2>/dev/null | base64 -d 2>/dev/null || true; }
until_() { local end=$((SECONDS + $1)) what=$2; shift 2; until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || die "never happened: $what"; sleep 0.3; done; }
is() { [ "$(secret)" = "$1" ]; }

step "building"
arch=$(docker version --format '{{.Server.Arch}}')
for x in onceenv onceenv-server onceenv-agent; do CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -o "$tmp/bin/$x" ./cmd/$x & done; wait
for x in "hub onceenv-server" "agent onceenv-agent"; do
  printf 'FROM scratch\nCOPY %s /%s\nUSER 65532:65532\nENTRYPOINT ["/%s"]\n' "${x#* }" "${x#* }" "${x#* }" >"$tmp/bin/df"
  docker build -q -t "$P-${x% *}:1" -f "$tmp/bin/df" "$tmp/bin" >/dev/null
done

step "a cluster ($NODE)"
docker save $P-hub:1 $P-agent:1 -o "$tmp/images.tar"
kind create cluster --name $P --image "$NODE" --wait 90s >"$tmp/kind" 2>&1 || { cat "$tmp/kind" >&2; exit 1; }
docker exec -i $P-control-plane ctr -n k8s.io images import - <"$tmp/images.tar" >/dev/null

step "the hub, from its chart"
url=https://$P-control-plane:30443
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=hub -addext "subjectAltName=DNS:$P-control-plane" -keyout "$tmp/tls.key" -out "$tmp/tls.crt" 2>/dev/null
docker run -d --name $P-laptop --network kind --entrypoint sleep -e ONCEENV_HOME=/home/v -e ONCEENV_PASSPHRASE=only-for-this-test -e ONCEENV_SERVER_CA=/etc/hub.crt \
  -e KUBECONFIG=/home/kubeconfig -w /work "$NODE" infinity >/dev/null
docker cp -q "$tmp/bin/onceenv" $P-laptop:/usr/local/bin/onceenv
docker cp -q "$tmp/tls.crt" $P-laptop:/etc/hub.crt
kind get kubeconfig --internal --name $P >"$tmp/in"; docker cp -q "$tmp/in" $P-laptop:/home/kubeconfig
once init --passphrase --name shop >/dev/null
fp=$(once id --name Asha 2>&1 | awk '/^Fingerprint:/{print $2}')
kubectl create namespace hub >/dev/null
kubectl label namespace hub pod-security.kubernetes.io/enforce=restricted >/dev/null
kubectl -n hub create secret tls hub-tls --cert "$tmp/tls.crt" --key "$tmp/tls.key" >/dev/null
hub=(charts/onceenv-hub -n hub --set "publicUrl=$url" --set "owners={$fp}" --set tls.secretName=hub-tls --set "image.repository=docker.io/library/$P-hub" --set-string image.tag=1 --set image.pullPolicy=Never)
helm install onceenv-hub "${hub[@]}" --wait --timeout 90s >/dev/null
# A fixed port, so that the laptop in this test can reach it. Yours has a load balancer.
kubectl apply -f - >/dev/null <<Y
{apiVersion: v1, kind: Service, metadata: {name: test-port, namespace: hub}, spec: {type: NodePort, selector: {app.kubernetes.io/name: onceenv-hub}, ports: [{name: https, port: 443, targetPort: https, nodePort: 30443}, {name: wire, port: 9444, targetPort: wire, nodePort: 30444}]}}
Y
once server set $url >/dev/null
once env create prod >/dev/null
until_ 15 "the hub answers" once server push --create --env prod

step "wrong settings are refused before anything happens"
no() { if helm install x "$@" >"$tmp/out" 2>&1; then die "no error: $*"; fi; }
no charts/onceenv-agent -n agent; grep -q namespaces "$tmp/out" || die "$(cat "$tmp/out")"
no charts/onceenv-agent -n agent --set 'namespaces={agent}'; grep -q "own key" "$tmp/out" || die "$(cat "$tmp/out")"
no charts/onceenv-hub -n hub --set publicUrl=http://x --set "owners={$fp}" --set tls.secretName=t; grep -q publicUrl "$tmp/out" || die "$(cat "$tmp/out")"
no charts/onceenv-hub -n hub --set publicUrl=https://x --set "owners={$fp}"; grep -q tls.secretName "$tmp/out" || die "$(cat "$tmp/out")"
no charts/onceenv-hub -n hub --set publicUrl=https://x --set "owners={$fp}" --set tls.behindProxy=true; grep -q trustedProxies "$tmp/out" || die "$(cat "$tmp/out")"

step "the agent, from its chart"
kubectl create namespace shop >/dev/null
kubectl create namespace agent >/dev/null
kubectl label namespace agent pod-security.kubernetes.io/enforce=restricted >/dev/null
agent=(charts/onceenv-agent -n agent --set 'namespaces={shop}' --set "image.repository=docker.io/library/$P-agent" --set-string image.tag=1 --set image.pullPolicy=Never)
helm install agent "${agent[@]}" --wait --timeout 60s >/dev/null
once cluster add here --installed --agent-namespace agent --env prod --ca /etc/hub.crt --connect "wire://$P-control-plane:30444" --no-wait >/dev/null
echo FAKE-one | once set DB_URL --env prod --no-wait >/dev/null
once target set app --cluster here --namespace shop --secret app --keys DB_URL --env prod >/dev/null
until_ 20 "the Secret" is FAKE-one

step "the chart gives the same rights as onceenv itself"
once cluster manifest --namespaces shop --image x --agent-namespace agent | python3 -c '
import json,sys
print(json.dumps(sorted([o["metadata"]["namespace"], sorted([sorted(r.get("resources",[])), sorted(r.get("resourceNames",[])), sorted(r["verbs"])] for r in o["rules"])] for o in json.load(sys.stdin)["items"] if o["kind"]=="Role")))' >"$tmp/a"
kubectl get roles -A -l app.kubernetes.io/name=onceenv-agent -o json | python3 -c '
import json,sys
print(json.dumps(sorted([o["metadata"]["namespace"], sorted([sorted(r.get("resources",[])), sorted(r.get("resourceNames",[])), sorted(r["verbs"])] for r in o["rules"])] for o in json.load(sys.stdin)["items"])))' >"$tmp/b"
cmp "$tmp/a" "$tmp/b" || { cat "$tmp/a" "$tmp/b"; die "different rights"; }
if kubectl auth can-i patch deployments.apps -n shop --as system:serviceaccount:agent:onceenv-agent >/dev/null; then die "it may restart without being allowed to"; fi

step "upgrade both: the key, the history and the Secrets stay"
key() { kubectl -n agent get secret onceenv-agent -o 'jsonpath={.data.public}'; }
before=$(key)
helm upgrade agent "${agent[@]}" --set allowRestart=true --set resources.limits.memory=100Mi --wait --timeout 60s >/dev/null
helm upgrade onceenv-hub "${hub[@]}" --set limits.changes=5000 --wait --timeout 90s >/dev/null
[ -n "$before" ] && [ "$(key)" = "$before" ] || die "the agent lost its key"
kubectl auth can-i patch deployments.apps -n shop --as system:serviceaccount:agent:onceenv-agent >/dev/null || die "allowRestart did nothing"
until_ 20 "the hub is back" once server pull --env prod
echo FAKE-two | once set DB_URL --env prod --no-wait >/dev/null
until_ 60 "the agent follows again" is FAKE-two

step "uninstall: apps keep their Secret, the hub keeps its history"
once cluster rm here --uninstall --agent-namespace agent --env prod >"$tmp/out"
grep -q "helm uninstall agent -n agent" "$tmp/out" || die "$(cat "$tmp/out")"
helm uninstall agent -n agent --wait >/dev/null
is FAKE-two || die "the app lost its Secret"
[ -z "$(kubectl get roles,rolebindings -A -l app.kubernetes.io/name=onceenv-agent -o name)" ] || die "rights are left"
helm uninstall onceenv-hub -n hub --wait >/dev/null
helm install onceenv-hub "${hub[@]}" --take-ownership --wait --timeout 90s >/dev/null
until_ 20 "the hub is back with its history" once server pull --env prod
echo FAKE-three | once set DB_URL --env prod >/dev/null

step "all passed"
