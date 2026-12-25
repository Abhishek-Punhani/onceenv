#!/bin/bash
# Installs onceenv from the source in this folder with install.sh, as it does when
# there is no release, then updates and removes it. It needs git and Go. Nothing
# outside a temporary folder is touched.
#   examples/install/source.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
w=$(mktemp -d); web=; trap '[ -z "$web" ] || kill "$web"; rm -rf "$w"' EXIT
fail() { echo "FAILED: $*"; exit 1; }
mkdir "$w/web"; git archive --prefix=onceenv-main/ -o "$w/web/main.tar.gz" "${1:-HEAD}"
port=$((20000 + RANDOM % 20000)); python3 -m http.server "$port" --bind 127.0.0.1 --directory "$w/web" >/dev/null 2>&1 & web=$!
for _ in $(seq 50); do curl -fs -o /dev/null "http://127.0.0.1:$port/" && break; sleep .1; done
run() { # HOME [ARGS]
	local h=$1; shift; mkdir -p "$h"
	env -i HOME="$h" PATH="$(go env GOROOT)/bin:/usr/bin:/bin" SHELL=/bin/bash GOPATH="$(go env GOPATH)" GOCACHE="$(go env GOCACHE)" GOPROXY="$(go env GOPROXY)" \
		ONCEENV_NO_APP=1 ONCEENV_SOURCE_URL="${url:-http://127.0.0.1:$port/main.tar.gz}" sh -s -- "$@" <install.sh
}
h="$w/me"
run "$h" >"$w/out" 2>&1 || fail "$(cat "$w/out")"
! grep -q "Downloading Go" "$w/out" || fail "it did not use the Go that is here"
run "$h" >"$w/out" 2>&1 || fail "over itself: $(cat "$w/out")"
"$h/.local/bin/onceenv" version | grep -q dev || fail "the version"
[ -z "$(ls -A "$h/.cache")" ] || fail "it left something behind"
run "$h" --uninstall >/dev/null; [ ! -e "$h/.local/bin/onceenv" ] || fail "uninstall"
if url=http://127.0.0.1:$port/none.tar.gz run "$w/none" >"$w/out" 2>&1; then fail "a missing source was accepted"; fi
[ ! -e "$w/none/.local/bin/onceenv" ] || fail "a missing source installed something"
echo "source: installed, updated and removed"
