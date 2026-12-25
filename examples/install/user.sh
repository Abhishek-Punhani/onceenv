#!/bin/sh
# Run by a normal user on a system without Go: installs from source, uses and removes onceenv.
#   sh user.sh URL     where URL serves install.sh and main.tar.gz
set -eu
cd; export ONCEENV_SOURCE_URL="$1/main.tar.gz" ONCEENV_PASSPHRASE_FILE="$HOME/p"; echo only-for-tests >p
no() { echo "FAILED: $1"; exit 1; }
! command -v go >/dev/null || no "this system has Go already"
curl -fsSL "$1/install.sh" | sh
[ -z "$(ls -A .cache)" ] || no "it left something behind"
[ ! -e go ] && [ ! -e .config/go ] || no "Go left something behind"
PATH="$HOME/.local/bin:$PATH"; onceenv version
mkdir shop; cd shop; onceenv init --passphrase; echo 'DB_PASSWORD=FAKE-user-51' >.env; onceenv import --delete
[ ! -e .env ] || no ".env is still there"
[ "$(onceenv run -- sh -c 'echo "$DB_PASSWORD"')" = FAKE-user-51 ] || no "the value did not arrive"
! grep -rq FAKE- "$HOME/.config/onceenv" . || no "a value in plain text"
cd; curl -fsSL "$1/install.sh" | sh -s -- --uninstall
[ ! -e .local/bin/onceenv ] || no "it is still there"
echo "installed from source, used and removed"
