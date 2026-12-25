#!/bin/bash
# Installs a release that was built here, on this computer with every shell it has
# and in a bare Linux container, from a web server on localhost. Nothing outside a
# temporary folder is touched.
#
#   go run ./tools/release -version 0.1.0-rc.1 -out /tmp/dist
#   examples/install/e2e.sh /tmp/dist
set -euo pipefail
dist=$(cd "$1/github" && pwd); w=$(mktemp -d); web=
trap '[ -z "$web" ] || kill "$web"; chmod -R u+w "$w"; rm -rf "$w"' EXIT
fail() { echo "FAILED: $*"; exit 1; }
port=$((20000 + RANDOM % 20000))
cp -R "$dist" "$w/web"
python3 -m http.server "$port" --bind 127.0.0.1 --directory "$w/web" >/dev/null 2>&1 & web=$!
url=http://127.0.0.1:$port
for _ in $(seq 50); do curl -fs -o /dev/null "$url/install.sh" && break; sleep .1; done

# run SHELL HOME [NAME=VALUE...] -- [ARGS]: with nothing of this user's settings.
run() {
	local sh=$1 home=$2; shift 2; local set=()
	while [ "$1" != -- ]; do set+=("$1"); shift; done; shift
	mkdir -p "$home"
	curl -fsS "$url/${script:-install.sh}" | env -i HOME="$home" PATH=/usr/bin:/bin:/usr/sbin SHELL=/bin/zsh ONCEENV_BASE_URL="$url" ${set[@]+"${set[@]}"} "$sh" -s -- "$@"
}

for sh in sh dash bash zsh ksh; do
	command -v $sh >/dev/null || continue
	h="$w/home of $sh"
	run $sh "$h" -- >"$w/out" 2>&1 || fail "$sh: $(cat "$w/out")"
	run $sh "$h" -- >"$w/out" 2>&1 || fail "$sh, over itself: $(cat "$w/out")"
	[ "$(grep -c 'local/bin' "$h/.zshrc")" = 1 ] || fail "$sh wrote PATH more than once"
	env -i HOME="$h" zsh -c '. ~/.zshrc; onceenv version' >/dev/null 2>&1 || fail "$sh: a new terminal does not find it"
	[ -z "$(ls -A "$h/.local/bin" | grep -v '^onceenv$')" ] || fail "$sh left something behind"
	if [ "$(uname)" = Darwin ]; then
		grep -q "$h/.local/bin/onceenv" "$h/Applications/onceenv.app/Contents/MacOS/onceenv" || fail "$sh: no icon"
	fi
	run $sh "$h" -- --uninstall >/dev/null || fail "$sh: uninstall"
	[ ! -e "$h/.local/bin/onceenv" ] && [ ! -e "$h/Applications/onceenv.app" ] || fail "$sh: still there"
	echo "  $sh: installed, updated and removed"
done

refused() { # WHAT WORDS [NAME=VALUE...]
	local what=$1 words=$2 h="$w/refused"; shift 2
	rm -rf "$h"
	if run sh "$h" "$@" -- >"$w/out" 2>&1; then fail "$what was accepted"; fi
	grep -q "$words" "$w/out" || fail "$what: $(cat "$w/out")"
	[ ! -e "$h/.local/bin/onceenv" ] || fail "$what was installed"
	echo "  refused: $what"
}
a=$(ls "$w/web" | grep "^onceenv_.*_$(uname -s | tr A-Z a-z)_$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/').tar.gz")
mv "$w/web/$a" "$w/good"
(cat "$w/good"; echo x) >"$w/web/$a"; refused "an archive with one byte more" "not the file that was released"
rm "$w/web/$a"; refused "a missing archive" "download failed"
mv "$w/good" "$w/web/$a"
refused "an address without encryption" "must start with https" ONCEENV_BASE_URL=http://example.com
mkdir "$w/closed"; chmod 500 "$w/closed"; refused "a folder that is not mine to write" "may not write" ONCEENV_BIN_DIR="$w/closed"
mkdir "$w/link"; ln -s /usr/bin/true "$w/link/onceenv"; refused "a link that something else made" "is a link" ONCEENV_BIN_DIR="$w/link"
# Cut off anywhere, the script must do nothing.
n=$(wc -c <"$w/web/install.sh")
for i in 1 2 3 4 5 6 7 8 9; do
	head -c $((n * i / 10)) "$w/web/install.sh" >"$w/web/cut.sh"
	script=cut.sh run sh "$w/cut" -- >/dev/null 2>&1 || :
	[ ! -e "$w/cut/.local" ] && [ ! -e "$w/cut/Applications" ] || fail "cut off at $i/10, it did something"
done
for i in 2 3 4 5 6 7 8 9 10 11 12 13; do
	head -c $((n - i)) "$w/web/install.sh" >"$w/web/cut.sh"; script=cut.sh run sh "$w/cut" -- >/dev/null 2>&1 || :
	[ ! -e "$w/cut/.zshrc" ] || fail "cut off $i bytes before the end, it did something"
done
echo "  a download that was cut off does nothing"

if docker info >/dev/null 2>&1; then
	# busybox has no bash, no curl, no certificates and no home for this user.
	# The files go in through a pipe: not every Docker can see this folder.
	COPYFILE_DISABLE=1 tar -C "$w" -cf - $(cd "$w" && ls web/install.sh web/onceenv_*_linux_*) | docker run --rm -i --network none --user 1000:1000 busybox sh -euc '
		cd /tmp; tar -xf -; httpd -p 127.0.0.1:8000 -h /tmp/web; export HOME=/tmp/me SHELL=/bin/sh ONCEENV_BASE_URL=http://127.0.0.1:8000; mkdir $HOME
		sh /tmp/web/install.sh; . $HOME/.profile; onceenv version
		echo only-for-tests > /tmp/p; export ONCEENV_PASSPHRASE_FILE=/tmp/p
		mkdir /tmp/shop; cd /tmp/shop; onceenv init --passphrase; echo FAKE | onceenv set TOKEN; onceenv add TOKEN; onceenv allow --yes
		[ "$(onceenv run -- sh -c "echo \$TOKEN")" = FAKE ]
		onceenv app install; grep -q "Exec=\"/tmp/me/.local/bin/onceenv\" app" $HOME/.local/share/applications/dev.onceenv.app.desktop
		sh /tmp/web/install.sh --uninstall; [ ! -e $HOME/.local/bin/onceenv ]; [ ! -e $HOME/.local/share/applications/dev.onceenv.app.desktop ]' >"$w/out" 2>&1 || fail "Linux: $(cat "$w/out")"
	echo "  Linux, without a network: installed, used and removed"
fi
echo "all passed"
