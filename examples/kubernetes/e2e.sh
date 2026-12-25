#!/usr/bin/env bash
# Two real Kubernetes clusters, one hub, and in each cluster three agents: one for
# each connection (https, grpc, wire). Every value is fake.
#
#   examples/kubernetes/e2e.sh        needs go, docker, kubectl and kind (0.32 or later for
#                                     this Kubernetes version)
#   KEEP=1 examples/kubernetes/e2e.sh leaves everything running, to look around
#
# It makes the clusters onceenv-e2e-a and onceenv-e2e-b and containers with names
# like onceenv-e2e-hub, and deletes only these. Your kubeconfig, your own clusters
# and your vault are not touched. The person's laptop is a container too.
set -euo pipefail
cd "$(dirname "$0")/../.."
NODE=${NODE:-kindest/node:v1.37.0}
APP=${APP:-alpine:3}
P=onceenv-e2e
tmp=$(mktemp -d)
export KUBECONFIG=$tmp/kubeconfig
began=$SECONDS
cleanup() {
  docker rm -f $P-hub $P-laptop >/dev/null 2>&1 || true
  kind delete cluster --name $P-a >/dev/null 2>&1 &
  kind delete cluster --name $P-b >/dev/null 2>&1 &
  wait
  docker volume rm $P-data >/dev/null 2>&1 || true
  docker image rm $P-hub $P-agent >/dev/null 2>&1 || true
}
finish() {
  code=$?
  if [ $code != 0 ]; then
    echo "FAILED (exit $code)"
    for c in a b; do for v in https grpc wire; do echo "--- agent $c-$v"; k $c -n onceenv-$v logs deployment/onceenv-agent --tail 6 2>&1 || true; done; done
    echo "--- hub"; docker logs --tail 10 $P-hub 2>&1 || true
  fi
  if [ -n "${KEEP:-}" ]; then echo "Still running. Kubeconfig: $KUBECONFIG"; else cleanup; rm -rf "$tmp"; fi
}
step() { printf '%4ss  %s\n' $((SECONDS - began)) "$*"; }
die() { echo "  $*" >&2; exit 1; }
k() { local c=$1; shift; kubectl --context kind-$P-$c "$@"; }
if ! command -v kubectl >/dev/null; then die "kubectl is missing"; fi
for n in $P-a $P-b; do if kind get clusters 2>/dev/null | grep -qx "$n"; then die "the cluster $n exists already: kind delete cluster --name $n"; fi; done
trap finish EXIT

VIAS="https grpc wire"
connect() { case $1 in https) echo https ;; grpc) echo "grpc://$P-hub:9443" ;; wire) echo "wire://$P-hub:9444" ;; esac; }
laptop() { docker exec -i $P-laptop "$@"; }
once() { laptop onceenv "$@"; }
secret() { k "$1" -n "app-$2" get secret "${3:-app}" -o "jsonpath={.data.${4:-DB_URL}}" 2>/dev/null | base64 -d 2>/dev/null || true; }
until_() { # until_ SECONDS WHAT COMMAND...
  local end=$((SECONDS + $1)) what=$2; shift 2
  until "$@" >/dev/null 2>&1; do [ $SECONDS -lt $end ] || die "never happened: $what"; sleep 0.3; done
}
is() { [ "$(secret "$1" "$2" "${4:-app}")" = "$3" ]; }
all_are() { for c in a b; do for v in $VIAS; do is $c $v "$1" || die "$c-$v has another value, not the expected one"; done; done; }

step "building"
arch=$(docker version --format '{{.Server.Arch}}')
for x in onceenv onceenv-server onceenv-agent; do CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -o "$tmp/bin/$x" ./cmd/$x & done; wait
printf 'FROM scratch\nCOPY onceenv-agent /onceenv-agent\nUSER 65532:65532\nENTRYPOINT ["/onceenv-agent"]\n' >"$tmp/bin/agent.docker"
printf 'FROM scratch\nCOPY onceenv-server /onceenv-server\nENTRYPOINT ["/onceenv-server","-config","/etc/onceenv/server.toml"]\n' >"$tmp/bin/hub.docker"
docker build -q -t $P-agent -f "$tmp/bin/agent.docker" "$tmp/bin" >/dev/null
docker build -q -t $P-hub -f "$tmp/bin/hub.docker" "$tmp/bin" >/dev/null

step "two clusters ($NODE)"
# Not `kind load`: it wants every platform of an image, and docker keeps only one.
docker save $P-agent $APP -o "$tmp/images.tar"
for c in a b; do
  (kind create cluster --name $P-$c --image "$NODE" --kubeconfig "$tmp/kc-$c" --wait 90s && docker exec -i $P-$c-control-plane ctr -n k8s.io images import - <"$tmp/images.tar") >"$tmp/kind-$c" 2>&1 ||
    { grep -iE "error" "$tmp/kind-$c" >&2; exit 1; } &
done
for j in $(jobs -p); do wait "$j"; done
KUBECONFIG=$tmp/kc-a:$tmp/kc-b kubectl config view --flatten >"$KUBECONFIG"
for c in a b; do kind get kubeconfig --internal --name $P-$c >"$tmp/in-$c"; done
mkdir "$tmp/laptop"
KUBECONFIG=$tmp/in-a:$tmp/in-b kubectl config view --flatten >"$tmp/laptop/kubeconfig"

step "a laptop and a hub"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=$P-hub -addext "subjectAltName=DNS:$P-hub" \
  -keyout "$tmp/tls.key" -out "$tmp/tls.crt" 2>/dev/null
docker run -d --name $P-laptop --network kind --entrypoint sleep -e ONCEENV_HOME=/home/v -e ONCEENV_PASSPHRASE=only-for-this-test -e ONCEENV_SERVER_CA=/etc/hub.crt \
  -e KUBECONFIG=/home/kubeconfig -w /work "$NODE" infinity >/dev/null
docker cp -q "$tmp/bin/onceenv" $P-laptop:/usr/local/bin/onceenv
docker cp -q "$tmp/tls.crt" $P-laptop:/etc/hub.crt
docker cp -q "$tmp/laptop/kubeconfig" $P-laptop:/home/kubeconfig
once init --passphrase --name shop >/dev/null
fp=$(once id --name Asha 2>&1 | awk '/^Fingerprint:/{print $2}')
[ -n "$fp" ] || die "no fingerprint"
cat >"$tmp/server.toml" <<TOML
public_url = "https://$P-hub:8443"
data_dir = "/data"
listen = "0.0.0.0:8443"
grpc_listen = "0.0.0.0:9443"
wire_listen = "0.0.0.0:9444"
tls_cert = "/etc/onceenv/tls.crt"
tls_key = "/etc/onceenv/tls.key"
owners = ["$fp"]
TOML
docker volume create $P-data >/dev/null
docker create --name $P-hub --network kind -v $P-data:/data $P-hub >/dev/null
mkdir "$tmp/etc"; cp "$tmp/tls.crt" "$tmp/tls.key" "$tmp/server.toml" "$tmp/etc/"
docker cp -q "$tmp/etc/." $P-hub:/etc/onceenv
docker start $P-hub >/dev/null
once server set https://$P-hub:8443 >/dev/null
once env create prod >/dev/null
until_ 15 "the hub starts" once server push --create --env prod

step "six agents"
for c in a b; do for v in $VIAS; do k $c create namespace app-$v >/dev/null; done; done
echo FAKE-one | once set DB_URL --env prod >/dev/null
for v in $VIAS; do for c in a b; do
  if [ $c-$v = b-wire ]; then both=,app-grpc; else both=; fi # two agents may work in one namespace
  once cluster add $c-$v --env prod --context kind-$P-$c --agent-namespace onceenv-$v --namespaces app-$v$both --image $P-agent --image-pull-policy Never \
    --connect "$(connect $v)" --ca /etc/hub.crt --allow-restart --no-wait >/dev/null
  once target set $c-$v --env prod --cluster $c-$v --namespace app-$v --secret app --keys DB_URL --restart web --no-wait >/dev/null
done; done
for c in a b; do for v in $VIAS; do until_ 40 "the first Secret in $c over $v" is $c $v FAKE-one; done; done

step "each agent may do only what it needs"
sa=system:serviceaccount:onceenv-wire:onceenv-agent
can() { k a auth can-i "$@" --as $sa >/dev/null 2>&1; }
can update secrets -n app-wire || die "it may not do its work"
for no in "get secrets -n app-grpc" "get secrets -n kube-system" "get secrets -n onceenv-grpc" "create pods -n app-wire" "get secrets/other -n onceenv-wire" "delete secrets -n onceenv-wire"; do
  # shellcheck disable=SC2086
  if can $no; then die "the agent may $no"; fi
done

step "change once: all six have it when the command returns"
for c in a b; do for v in $VIAS; do
  k $c -n app-$v create deployment web --image=$APP -- sh -c 'trap "exit 0" TERM; echo "app has $DB_URL"; sleep 86400 & wait' >/dev/null
  k $c -n app-$v set env deployment/web --from=secret/app >/dev/null
done; done
t=$(date +%s); echo FAKE-two | once set DB_URL --env prod >"$tmp/out" || die "$(cat "$tmp/out")"
all_are FAKE-two
[ "$(grep -c 'has this change' "$tmp/out")" = 6 ] || die "$(cat "$tmp/out")"
echo "       took $(($(date +%s) - t)) s, with signing and six confirmations"
for c in a b; do for v in $VIAS; do
  k $c -n app-$v rollout status deployment/web --timeout=60s >/dev/null
  until_ 30 "the app in $c-$v restarts with the new value" sh -c "kubectl --context kind-$P-$c -n app-$v logs -l app=web --tail=5 | grep -q 'app has FAKE-two'"
done; done

step "one cluster first, then the others, then back"
echo FAKE-three | once set DB_URL --env prod --first a-wire >/dev/null
is a wire FAKE-three || die "the first cluster does not have it"
for x in "a https" "a grpc" "b https" "b grpc" "b wire"; do
  # shellcheck disable=SC2086
  is $x FAKE-two || die "$x did not wait"
done
once cluster status --env prod | grep -c 'waiting: DB_URL' | grep -qx 5 || die "$(once cluster status --env prod)"
once release DB_URL --env prod >/dev/null; all_are FAKE-three
once undo DB_URL --env prod >/dev/null; all_are FAKE-two

step "someone edits a Secret by hand: put back"
k a -n app-grpc patch secret app -p '{"data":{"DB_URL":"aGFuZA=="}}' >/dev/null
until_ 75 "the edit is undone" is a grpc FAKE-two

step "a Secret from someone else is not overwritten, until told to"
for v in $VIAS; do k b -n app-$v create secret generic theirs --from-literal=DB_URL=FAKE-theirs >/dev/null; done
for v in $VIAS; do
  if once target set theirs-$v --env prod --cluster b-$v --namespace app-$v --secret theirs --keys DB_URL >"$tmp/out" 2>&1; then die "no error over $v"; fi
  grep -q 'not from this agent' "$tmp/out" || die "$(cat "$tmp/out")"
  is b $v FAKE-theirs theirs || die "it was overwritten"
done
once target set theirs-wire --env prod --cluster b-wire --namespace app-wire --secret theirs --keys DB_URL --take-over >/dev/null
is b wire FAKE-two theirs || die "it was not taken over"
for v in $VIAS; do once target rm theirs-$v --env prod >/dev/null; done
until_ 10 "the Secret of a removed target goes" sh -c "! kubectl --context kind-$P-b -n app-wire get secret theirs"
is b grpc FAKE-theirs theirs || die "someone else's Secret was deleted"

step "the hub is down: apps keep running and new pods start"
docker stop -t 12 $P-hub >/dev/null
all_are FAKE-two
for v in $VIAS; do k a -n app-$v delete pod -l app=web --wait=false >/dev/null; done
for v in $VIAS; do k a -n app-$v rollout status deployment/web --timeout=60s >/dev/null; done
if echo FAKE-x | once set DB_URL --env prod >/dev/null 2>&1; then die "a change without a hub"; fi
for v in $VIAS; do k b -n onceenv-$v rollout restart deployment/onceenv-agent >/dev/null; done # and agents that start now
docker start $P-hub >/dev/null
until_ 20 "the hub is back" once server pull --env prod
echo FAKE-four | once set DB_URL --env prod --no-wait >/dev/null
for c in a b; do for v in $VIAS; do until_ 75 "$c-$v catches up" is $c $v FAKE-four; done; done

step "remove a cluster: the hub refuses it, its apps keep running"
k b -n onceenv-grpc logs deployment/onceenv-agent >"$tmp/log-b-grpc"
once cluster rm b-grpc --env prod --uninstall --context kind-$P-b --agent-namespace onceenv-grpc >"$tmp/out"
grep -q DB_URL "$tmp/out" || die "nobody is told which keys it had"
echo FAKE-five | once set DB_URL --env prod >/dev/null
is b grpc FAKE-four || die "the removed cluster has a new value, or lost the old one"
for x in "a https" "a grpc" "a wire" "b https" "b wire"; do
  # shellcheck disable=SC2086
  is $x FAKE-five || die "$x does not have the last value"
done

may() { k b auth can-i update secrets -n app-grpc --as system:serviceaccount:onceenv-$1:onceenv-agent >/dev/null 2>&1; }
if may grpc; then die "the removed agent still has its rights"; fi
may wire || die "removing one agent took the rights of another"
if k b -n onceenv-grpc get deployment/onceenv-agent >/dev/null 2>&1; then die "the removed agent still runs"; fi

step "nothing readable on the hub, in its logs, or in the agents' logs"
docker cp -q $P-hub:/data "$tmp/data"
docker logs $P-hub >"$tmp/data/log" 2>&1
cp "$tmp/log-b-grpc" "$tmp/data/"
for x in "a https" "a grpc" "a wire" "b https" "b wire"; do
  # shellcheck disable=SC2086
  set -- $x; k $1 -n onceenv-$2 logs deployment/onceenv-agent >"$tmp/data/log-$1-$2"
done
[ -s "$tmp/data/log-a-wire" ] || die "no agent logs"
if grep -rqE "FAKE-(one|two|three|four|five)" "$tmp/data"; then die "a value is there"; fi

step "all passed"
