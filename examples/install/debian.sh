#!/usr/bin/env bash
# Installs, uses and removes onceenv on Debian 13, as a normal user, without a network.
#   examples/install/debian.sh <folder with a built release>
# It needs Docker and an image that is Debian. The default is kind's node image.
set -euo pipefail
rel=$(cd "$1" && pwd); image=${DEBIAN_IMAGE:-kindest/node:v1.37.0}
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
mkdir "$t/web"; cp "$rel"/install.sh "$rel"/onceenv_*_linux_* "$t/web/"
docker run --rm --network none --entrypoint cat busybox /bin/busybox > "$t/busybox"; chmod 755 "$t/busybox"
cat > "$t/user.sh" <<'U'
set -eu
export HOME=/home/me SHELL=/bin/bash ONCEENV_BASE_URL=http://127.0.0.1:8000; cd ~
ok() { echo "ok  $1"; }; no() { echo "FAILED  $1"; exit 1; }
get() { curl -fsSL http://127.0.0.1:8000/install.sh; }
get | sh >/dev/null; get | sh >/dev/null; ok "installed, twice"
[ "$(grep -c 'local/bin' .bashrc)" = 1 ] || no "PATH line is there once"
env -i HOME="$HOME" TERM=dumb PATH=/usr/bin:/bin bash -ic 'command -v onceenv' >/dev/null 2>&1 || no "found in a new terminal"; ok "found in a new terminal"
export PATH=$HOME/.local/bin:$PATH ONCEENV_PASSPHRASE_FILE=$HOME/p; echo only-for-tests > p
mkdir shop; cd shop; onceenv init --passphrase >/dev/null 2>&1
printf 'DB_PASSWORD=FAKE-deb-31\nPORT=3000\n' > .env; onceenv import --delete >/dev/null; [ ! -e .env ] || no ".env is gone"
onceenv run -- sh -c '[ "$DB_PASSWORD" = FAKE-deb-31 ]' || no "value arrives"; ok "a program gets its value"
echo FAKE-deb-32 | onceenv rotate DB_PASSWORD --yes >/dev/null
onceenv run -- sh -c '[ "$DB_PASSWORD" = FAKE-deb-32 ]' || no "new value arrives"; ok "replaced"
! grep -rq FAKE- ~/.config/onceenv . || no "no value in plain text"; ok "no value in plain text"
onceenv app install >/dev/null; [ -f ~/.local/share/applications/dev.onceenv.app.desktop ] || no "icon"; ok "icon"
get | sh -s -- --uninstall >/dev/null; [ ! -e ~/.local/bin/onceenv ] && [ -d ~/.config/onceenv ] || no "removed, vault kept"; ok "removed, vault kept"
U
cat > "$t/root.sh" <<'R'
. /etc/os-release; [ "$ID" = debian ] || { echo "FAILED  this image is $ID, not Debian"; exit 1; }; echo "$PRETTY_NAME, $(uname -m)"
/t/busybox httpd -p 127.0.0.1:8000 -h /t/web; useradd -m -s /bin/bash me; chmod -R a+rX /t; exec su me -c 'bash /t/user.sh'
R
COPYFILE_DISABLE=1 tar -C "$t" -cf - . | docker run --rm -i --network none --entrypoint bash "$image" -c 'mkdir /t && tar -C /t -xf - 2>/dev/null; exec bash /t/root.sh'
echo "All passed."
