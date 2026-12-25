#!/usr/bin/env bash
# Runs a real onceenv-server and a real app as two processes, and checks from the
# outside what each of them can see. Every value is fake, everything lives in one
# temporary directory, and your own vault is not touched.
#
#   examples/remote/e2e.sh          needs go, node, python3 and curl
set -euo pipefail
cd "$(dirname "$0")/../.."
root=$PWD
tmp=$(mktemp -d)
pids=()
finish() {
  code=$?
  for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  [ $code = 0 ] || { echo "FAILED (exit $code)"; tail -n 20 "$tmp"/*.log 2>/dev/null || true; }
  rm -rf "$tmp"
}
trap finish EXIT
step() { printf -- '- %s\n' "$*"; }
die() { echo "  $*" >&2; exit 1; }
port() { node -e 'const s=require("net").createServer().listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close()})'; }
up() { for _ in $(seq 100); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 0.1; done; die "$1 did not start"; }
stop() { kill "$1"; wait "$1" 2>/dev/null || true; }
unset ONCEENV_TOKEN ONCEENV_TOKEN_FILE ONCEENV_PASSPHRASE_FILE ONCEENV_OIDC_TOKEN_FILE ONCEENV_SERVER_CA

go build -o "$tmp/bin/onceenv" ./cmd/onceenv
go build -o "$tmp/bin/onceenv-server" ./cmd/onceenv-server
export PATH="$tmp/bin:$PATH"
FAKE_DB='FAKE-db-pa55word-for-e2e'; FAKE_DB2='FAKE-db-second-value-e2e'; FAKE_OTHER='FAKE-other-secret-for-e2e'

# The developer's computer. Only these commands get a vault.
dev() { (cd "$tmp/dev" && ONCEENV_HOME="$tmp/home" ONCEENV_PASSPHRASE='fake-passphrase-e2e' onceenv "$@"); }
mkdir -p "$tmp/dev" "$tmp/app" "$tmp/data"
dev init --name shop --passphrase >/dev/null
dev id --name Asha 2>"$tmp/id.txt" >/dev/null
fp=$(sed -n 's/^Fingerprint: *//p' "$tmp/id.txt")

step "start the server"
sport=$(port); url="http://127.0.0.1:$sport"
cat >"$tmp/server.toml" <<EOF
listen = "127.0.0.1:$sport"
public_url = "$url"
data_dir = "$tmp/data"
owners = ["$fp"]
EOF
serve() { onceenv-server -config "$tmp/server.toml" >>"$tmp/server.log" 2>&1 & server=$!; pids+=("$server"); up "$url/healthz"; }
serve

step "share two values, push, and make a token for one of them"
dev team create >/dev/null
echo "$FAKE_DB" | dev set DB_PASSWORD --team >/dev/null
echo "$FAKE_OTHER" | dev set OTHER_KEY --team >/dev/null
dev server set "$url" >/dev/null
dev server push --create
dev machine add web --keys DB_PASSWORD --out "$tmp/app/web.token" 2>/dev/null
token=$(cat "$tmp/app/web.token")

step "start the app with its token in a variable, the harder case"
cp "$root/examples/remote/app.js" "$tmp/app/"
cat >"$tmp/app/onceenv.toml" <<EOF
project = "shop"
$(sed -n '/^\[team\]/,/^id/p' "$tmp/dev/onceenv.toml")
[env]
DB_PASSWORD = { inject = false }
DATABASE_URL = { template = "postgres://app:\${DB_PASSWORD|url}@db/shop" } # onceenv:allow
EOF
aport=$(port); app="http://127.0.0.1:$aport/"
start() { (cd "$tmp/app" && PORT=$aport ONCEENV_TOKEN=$token exec onceenv run --remote "$@" -- node app.js) >>"$tmp/app.log" 2>&1 & appid=$!; pids+=("$appid"); }
start --cache "$tmp/cache"; up "$app"
want="{\"url\":\"postgres://app:$FAKE_DB@db/shop\",\"raw\":null,\"onceenv_variables\":[],\"child_has_token\":false}"
got=$(curl -fsS "$app"); [ "$got" = "$want" ] || die "the app has: $got"

step "the token is not in the app's process, its environment or a log"
case "$(ps -o comm= -p "$appid")" in *node*) ;; *) die "onceenv did not hand over its process";; esac
environ() { if [ -r "/proc/$1/environ" ]; then tr '\0' '\n' <"/proc/$1/environ"; else ps eww -p "$1"; fi; }
environ "$appid" | grep -q "PORT=$aport" || die "this check cannot see the environment, so it proves nothing"
if environ "$appid" | grep -q 'onceenv-machine1:\|ONCEENV_'; then die "the token is in the process environment"; fi
if grep -Fq "${token:20:60}" "$tmp"/*.log "$tmp"/data/access.jsonl; then die "the token is in a log"; fi
stop "$appid"

step "the server's disk, the cache and the logs have no value and no private key"
for s in "$FAKE_DB" "$FAKE_OTHER" "$(printf %s "$FAKE_DB" | base64)" "${token:20:60}"; do
  if grep -rFq -- "$s" "$tmp/data" "$tmp/cache" "$tmp/server.log" "$tmp/home"; then die "found a secret on disk"; fi
done
grep -q '"name":"web".*"keys":\["DB_PASSWORD"\]' "$tmp/data/access.jsonl" || die "the access log misses the request"

step "the machine cannot get the other key"
sed 's/^\[env\]/[env]\nOTHER_KEY = {}/' "$tmp/app/onceenv.toml" >"$tmp/app/more.toml"
mkdir "$tmp/greedy" && mv "$tmp/app/more.toml" "$tmp/greedy/onceenv.toml"
if (cd "$tmp/greedy" && ONCEENV_TOKEN_FILE="$tmp/app/web.token" onceenv run --remote -- true) 2>"$tmp/greedy.log"; then die "it did"; fi
grep -q 'no value for OTHER_KEY' "$tmp/greedy.log" || die "unexpected error"

step "Node and Python helpers"
node -e 'const {load}=require(process.argv[1]); load({bin:process.argv[2]}); if(process.env.DB_PASSWORD!==process.argv[3]||process.env.ONCEENV_TOKEN) process.exit(1)' \
  "$root/packaging/npm/load.js" "$tmp/bin/onceenv" "$FAKE_DB" 2>/dev/null </dev/null && die "it worked without a token"
ONCEENV_TOKEN=$token node -e 'const {load}=require(process.argv[1]); load({bin:process.argv[2]}); if(process.env.DB_PASSWORD!==process.argv[3]||process.env.ONCEENV_TOKEN) process.exit(1)' \
  "$root/packaging/npm/load.js" "$tmp/bin/onceenv" "$FAKE_DB"
ONCEENV_TOKEN=$token PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$root/packaging/pypi" python3 -c 'import os,sys,onceenv
onceenv.load(binary=sys.argv[1]); assert os.environ["DB_PASSWORD"]==sys.argv[2] and "ONCEENV_TOKEN" not in os.environ' "$tmp/bin/onceenv" "$FAKE_DB"

step "a new value arrives at the next start"
echo "$FAKE_DB2" | dev set DB_PASSWORD --team >/dev/null
dev server push >/dev/null
start --cache "$tmp/cache"; up "$app"
curl -fsS "$app" | grep -q "$FAKE_DB2" || die "still the old value"
stop "$appid"

step "server down: no start by default, a start from the cache if asked"
stop "$server"
if (cd "$tmp/app" && ONCEENV_TOKEN_FILE=web.token onceenv run --remote --timeout 3s -- true) 2>"$tmp/down.log"; then die "it started"; fi
grep -q 'cannot be reached' "$tmp/down.log" || die "unexpected error"
start --timeout 3s --cache "$tmp/cache"; up "$app"
curl -fsS "$app" | grep -q "$FAKE_DB2" || die "the cache gave something else"
stop "$appid"
serve

step "a removed machine gets nothing, not even from its cache"
dev machine rm web >/dev/null
if (cd "$tmp/app" && ONCEENV_TOKEN_FILE=web.token onceenv run --remote --cache "$tmp/cache" -- true) 2>"$tmp/gone.log"; then die "it started"; fi
grep -q 'the server refused' "$tmp/gone.log" || die "unexpected error"

echo "All checks passed."
