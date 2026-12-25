#!/usr/bin/env bash
# Checks the server image: no root, a read-only file system, no capabilities, and
# an app in a second container. Values are fake. It removes only what it makes.
set -euo pipefail
cd "$(dirname "$0")/../.."
d=$(mktemp -d "$PWD/.onceenv-test.XXXXXX") # here, because Docker may not see the system's temporary directory
id=onceenv-test-$$
finish() {
  docker rm -f "$id" >/dev/null 2>&1 || true
  docker volume rm "$id" >/dev/null 2>&1 || true
  docker rmi "$id" >/dev/null 2>&1 || true
  rm -rf "$d"
}
trap finish EXIT
docker build -q -f packaging/server/Dockerfile -t "$id" . >/dev/null
go build -o "$d/onceenv" ./cmd/onceenv
GOOS=linux CGO_ENABLED=0 go build -o "$d/onceenv-linux" ./cmd/onceenv
mkdir "$d/dev"
dev() { (cd "$d/dev" && ONCEENV_HOME="$d/home" ONCEENV_PASSPHRASE='fake-passphrase-docker' "$d/onceenv" "$@"); }
dev init --name shop --passphrase >/dev/null
dev id --name Asha 2>"$d/id.txt" >/dev/null
port=$((20000 + RANDOM)); url="http://127.0.0.1:$port"
cat >"$d/server.toml" <<EOF
listen = "0.0.0.0:$port"
public_url = "$url"
behind_proxy = true
trusted_proxies = ["172.16.0.0/12"] # Docker's own networks
data_dir = "/data"
owners = ["$(sed -n 's/^Fingerprint: *//p' "$d/id.txt")"]
EOF
docker run -d --name "$id" --read-only --cap-drop ALL --security-opt no-new-privileges -v "$id:/data" \
  -v "$d/server.toml:/etc/onceenv-server.toml:ro" -p "127.0.0.1:$port:$port" "$id" >/dev/null
up() { for _ in $(seq 50); do curl -fsS -o /dev/null "$url/healthz" 2>/dev/null && return 0; sleep 0.2; done; docker logs "$id"; exit 1; }
up
docker inspect "$id" --format 'server: user {{.Config.User}}, read-only {{.HostConfig.ReadonlyRootfs}}'
dev team create >/dev/null
echo 'FAKE-docker-value' | dev set DB_PASSWORD --team >/dev/null
dev server set "$url" >/dev/null
dev server push --create
dev machine add web --keys DB_PASSWORD --out "$d/token" 2>/dev/null
chmod 644 "$d/token" # the app's user in the container is not this one
got=$(docker run --rm --name "$id-app" --user 1000 --read-only --network "container:$id" -v "$d/onceenv-linux:/usr/local/bin/onceenv:ro" \
  -v "$d/token:/run/secrets/onceenv:ro" -e ONCEENV_TOKEN_FILE=/run/secrets/onceenv alpine:3 \
  onceenv run --remote -- sh -c 'echo "pid $$, $DB_PASSWORD, $(tr "\0" "\n" </proc/1/environ | grep -c ONCEENV) onceenv variables"' || true)
echo "app: $got"
[ "$got" = "pid 1, FAKE-docker-value, 0 onceenv variables" ]
docker restart "$id" >/dev/null; up
dev server push # the data is still there
echo "All checks passed."
