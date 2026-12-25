#!/bin/sh
# Installs onceenv for the current user, on a Mac or on Linux. No administrator rights needed.
#
#   curl -fsSL https://raw.githubusercontent.com/Abhishek-Punhani/onceenv/main/install.sh | sh
#
# With a release, it downloads one archive and compares it with a checksum. Without
# one, it builds the program from the source on GitHub. If there is no Go for that,
# it fetches Go, compares it with the checksum below, and removes it afterwards.
# The program goes in a folder of yours, with an icon that opens it. To remove it:
#
#   curl -fsSL https://raw.githubusercontent.com/Abhishek-Punhani/onceenv/main/install.sh | sh -s -- --uninstall
#
# Settings: ONCEENV_BIN_DIR (where to), ONCEENV_NO_APP=1 (no icon),
# ONCEENV_NO_PATH=1 (do not touch your shell's settings).
set -eu

REPO='https://github.com/Abhishek-Punhani/onceenv'
VERSION='' # tools/release fills this and the checksums for a release
SUMS=''
BASE="${ONCEENV_BASE_URL:-$REPO/releases/download/v$VERSION}"

# For building from source: the Go version in go.mod, with the checksums from go.dev/dl.
GO=1.27.5
GO_SUMS='
830cfc7aa9cac957f03908131bee2a0e0e5d5b22f1596e2b5dcdd8740e1ee597 go1.27.5.darwin-amd64.tar.gz
fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0 go1.27.5.darwin-arm64.tar.gz
174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91 go1.27.5.linux-amd64.tar.gz
6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb go1.27.5.linux-arm64.tar.gz
'

say() { printf '%s\n' "$*"; }
die() { printf 'onceenv was not installed: %s\n' "$*" >&2; exit 1; }
has() { command -v "$1" >/dev/null 2>&1; }

# on_path says whether a folder is in PATH.
on_path() { case ":$PATH:" in *":$1:"*) return 0 ;; esac; return 1; }

fetch() { # URL FILE
	case "$1" in
	https://*) secure=1 ;;
	http://localhost:* | http://127.0.0.1:*) secure= ;; # for tests
	*) die "the address must start with https://" ;;
	esac
	if has curl; then
		if [ -n "$secure" ]; then curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$2" "$1"; else curl -fsSL -o "$2" "$1"; fi
	elif has wget; then
		wget -q -O "$2" "$1"
	else
		die "it needs curl or wget"
	fi
}

sum() {
	if has sha256sum; then sha256sum "$1"
	elif has shasum; then shasum -a 256 "$1"
	elif has openssl; then openssl dgst -sha256 -r "$1"
	else die "it needs sha256sum, shasum or openssl to check the download"; fi | cut -d ' ' -f 1
}

platform() {
	os=$(uname -s) arch=$(uname -m)
	case "$os" in
	Darwin) os=darwin ;;
	Linux) os=linux ;;
	*) die "there is no build for $os here. On Windows, use a zip from $REPO/releases" ;;
	esac
	case "$arch" in
	x86_64 | amd64) arch=amd64 ;;
	arm64 | aarch64) arch=arm64 ;;
	*) die "there is no build for a $arch processor" ;;
	esac
	# A terminal under Rosetta says x86_64 on a Mac that is not.
	if [ "$os$arch" = darwinamd64 ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || :)" = 1 ]; then arch=arm64; fi
}

# folder picks one that is in PATH already, if there is one that belongs to the user.
folder() {
	if [ -n "${ONCEENV_BIN_DIR:-}" ]; then printf '%s\n' "$ONCEENV_BIN_DIR"; return; fi
	for d in "$HOME/.local/bin" "$HOME/bin"; do
		if on_path "$d"; then printf '%s\n' "$d"; return; fi
	done
	printf '%s\n' "$HOME/.local/bin"
}

# settings names the file that the user's shell reads.
settings() {
	case "${SHELL:-}" in
	*/zsh) printf '%s\n' "${ZDOTDIR:-$HOME}/.zshrc" ;;
	*/bash) if [ "$os" = darwin ]; then printf '%s\n' "$HOME/.bash_profile"; else printf '%s\n' "$HOME/.bashrc"; fi ;;
	*/fish) ;;
	*) printf '%s\n' "$HOME/.profile" ;;
	esac
}

remove() {
	d=$(folder)
	if [ -f "$d/onceenv" ]; then
		"$d/onceenv" app uninstall >/dev/null 2>&1 || :
		rm -f "$d/onceenv"
		say "Removed $d/onceenv. Your vault is still there. To see where: it is the folder onceenv in"
		say "~/Library/Application Support on a Mac, and in ~/.config on Linux."
	else
		say "There is no onceenv in $d."
	fi
}

# check compares a file with the line for its name in a list of checksums.
check() { # FILE NAME LIST
	want=$(printf '%s\n' "$3" | awk -v n="$2" '$2 == n { print $1 }')
	[ -n "$want" ] || die "this script has no checksum for $2"
	got=$(sum "$1")
	[ "$got" = "$want" ] || die "the download is not the file that was released (checksum $got, expected $want)"
}

# source_build makes $tmp/onceenv from the main branch.
source_build() {
	say "There is no release yet, so this builds onceenv from its source."
	fetch "${ONCEENV_SOURCE_URL:-$REPO/archive/refs/heads/main.tar.gz}" "$tmp/source.tar.gz" || die "the source cannot be downloaded"
	mkdir "$tmp/source" && tar -xzf "$tmp/source.tar.gz" -C "$tmp/source" --strip-components 1 || die "the source cannot be opened"
	go=go home=$HOME
	case "$(GOTOOLCHAIN=local go env GOVERSION 2>/dev/null || :)" in
	go1.27.[5-9]* | go1.27.[1-9][0-9]* | go1.2[89]* | go1.[3-9][0-9]*) ;;
	*)
		name="go$GO.$os-$arch.tar.gz"
		say "Downloading Go $GO to build it (about 70 MB, removed afterwards)"
		fetch "https://go.dev/dl/$name" "$tmp/$name" || die "Go cannot be downloaded"
		check "$tmp/$name" "$name" "$GO_SUMS"
		tar -xzf "$tmp/$name" -C "$tmp" || die "Go cannot be unpacked"
		go="$tmp/go/bin/go"
		# HOME too, because Go keeps notes of its own there.
		home="$tmp/home"
		export GOROOT="$tmp/go" GOPATH="$tmp/gopath" GOCACHE="$tmp/gocache" GOFLAGS=-modcacherw GOENV=off
		;;
	esac
	say "Building, which can take a few minutes the first time"
	(cd "$tmp/source" && HOME="$home" CGO_ENABLED=0 GOTOOLCHAIN=local "$go" build -trimpath \
		-ldflags "-s -w -X github.com/Abhishek-Punhani/onceenv/internal/cli.Version=0.1.0-dev" -o "$tmp/onceenv" ./cmd/onceenv) || die "it could not be built"
}

main() {
	[ -n "${HOME:-}" ] || die "HOME is not set"
	case "${1:-}" in
	--uninstall) platform; remove; return ;;
	'') ;;
	*) die "unknown option $1" ;;
	esac
	platform
	dir=$(folder)
	[ ! -L "$dir/onceenv" ] || die "$dir/onceenv is a link that something else made, such as Homebrew. Update it there"
	mkdir -p "$dir" || die "$dir cannot be made"
	[ -w "$dir" ] || die "you may not write to $dir. Choose another folder with ONCEENV_BIN_DIR"

	# Not in /tmp: that is often kept in memory, and building needs some room.
	cache="${XDG_CACHE_HOME:-$HOME/.cache}"
	mkdir -p "$cache" && tmp=$(mktemp -d "$cache/onceenv.XXXXXX") || die "no temporary folder"
	new="$dir/.onceenv.new.$$"
	trap 'rm -rf "$tmp"; rm -f "$new"' EXIT
	trap 'exit 1' HUP INT TERM

	if [ -z "$VERSION" ]; then
		# The script of a release knows the checksums of that release.
		if [ -z "${ONCEENV_SOURCE_URL:-}" ] && fetch "$REPO/releases/latest/download/install.sh" "$tmp/release.sh" 2>/dev/null; then
			sh "$tmp/release.sh"
			return
		fi
		source_build
	else
		name="onceenv_${VERSION}_${os}_${arch}.tar.gz"
		say "Downloading onceenv $VERSION for $os/$arch"
		fetch "$BASE/$name" "$tmp/$name" || die "the download failed: $BASE/$name"
		check "$tmp/$name" "$name" "$SUMS"
		tar -xzf "$tmp/$name" -C "$tmp" onceenv || die "the archive cannot be opened"
	fi
	cp "$tmp/onceenv" "$new" && chmod 755 "$new" || die "$dir cannot be written to"
	"$new" version >/dev/null || die "the program does not start on this computer"
	mv -f "$new" "$dir/onceenv"
	say "Installed $dir/onceenv"

	again=
	if ! on_path "$dir"; then
		line="export PATH=\"$dir:\$PATH\""
		file=$(settings)
		if [ -n "${ONCEENV_NO_PATH:-}" ] || [ -z "$file" ]; then
			say "Add $dir to your PATH to start it by name."
		else
			if ! grep -qsF "$line" "$file"; then
				printf '\n# onceenv\n%s\n' "$line" >>"$file"
				say "Added $dir to PATH in $file"
			fi
			again="Open a new terminal, then: "
		fi
	fi
	other=$(command -v onceenv 2>/dev/null || :)
	if [ -n "$other" ] && [ "$other" != "$dir/onceenv" ]; then say "Note: $other comes first in your PATH, and is another copy."; fi

	icon=
	if [ -z "${ONCEENV_NO_APP:-}" ] && { [ "$os" = darwin ] || [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; }; then
		if PATH="$dir:$PATH" "$dir/onceenv" app install; then icon=1; fi
	fi
	say ""
	if [ -n "$icon" ]; then say "Open onceenv from your apps. Or in a terminal: ${again}onceenv app"; else say "Start with: ${again}onceenv init"; fi
	say "This is a preview that no outside expert has checked. Use it with test secrets only."
}

# On the last line and in braces, so that a download that was cut off does nothing.
{ main "$@"; }
