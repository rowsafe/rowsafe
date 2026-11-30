#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Tests the rowsafe .deb (make deb) and the signed APT repository
# (scripts/apt-repo.sh) the way people use them, in Docker: two releases are
# built and published to a repository served over HTTP; a server adds the key
# and the source (the commands of the docs), runs apt install, gets the next
# release with apt upgrade, goes back with apt install rowsafe=VERSION, and
# removes it. A changed Packages file and a key that doesn't match must stop
# apt; publishing a version again with other contents must be refused.
#
#   sh scripts/test-apt.sh
#
# Environment:
#   ROWSAFE_TEST_APT_IMAGES     default "debian:12 ubuntu:24.04"
#   ROWSAFE_TEST_APT_PLATFORMS  default linux/amd64, plus linux/arm64 on an
#                               arm64 machine
#   ROWSAFE_TEST_APT_RELEASE_KEY  the real release public key: the packaged
#                               installer then downloads and verifies the real
#                               stable agent from releases.rowsafe.sh
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
IMAGES=${ROWSAFE_TEST_APT_IMAGES:-debian:12 ubuntu:24.04}
case $(uname -m) in
  arm64 | aarch64) DEFAULT_PLATFORMS="linux/amd64 linux/arm64" ;;
  *) DEFAULT_PLATFORMS=linux/amd64 ;;
esac
PLATFORMS=${ROWSAFE_TEST_APT_PLATFORMS:-$DEFAULT_PLATFORMS}
V1=1.0.0
V2=1.0.1
NAME=rowsafe-apt-test-$$
BUILDER=rowsafe-apt-test-builder
REPO_URL=http://$NAME-repo:8080
GO=${GO:-go}

# Docker on macOS shares /Users and /private: keep the work folder there.
WORK=$(mktemp -d "${TMPDIR:-/tmp}/rowsafe-test-apt.XXXXXX")
WORK=$(cd "$WORK" && pwd -P)
CLIENTS=''
cleanup() {
  for c in $CLIENTS; do docker rm -f "$c" >/dev/null 2>&1 || true; done
  docker rm -f "$NAME-repo" >/dev/null 2>&1 || true
  docker network rm "$NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
# Containers that write into $WORK run as this user, so cleanup can remove what they wrote.
ME="$(id -u):$(id -g)"
trap 'exit 1' INT TERM

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}
pass() { printf 'ok   %s\n' "$*"; }

# 1. Two releases: the CLI for both architectures, a rendered installer, the
#    .debs (make deb, as make release builds them).
for v in $V1 $V2; do
  d=$WORK/dist/$v
  mkdir -p "$d"
  for arch in amd64 arm64; do
    (cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch $GO build -trimpath -buildvcs=false \
      -ldflags "-s -w -X main.version=$v" -o "$d/rowsafe-linux-$arch" ./cmd/rowsafe) || fail "build $v $arch"
  done
  sed "s|@RELEASE_PUBLIC_KEY@|${ROWSAFE_TEST_APT_RELEASE_KEY:-test-key}|" "$ROOT/scripts/install.sh" >"$d/install.sh"
  make -s -C "$ROOT" deb VERSION="$v" DIST="$d" >"$WORK/deb-$v.log" 2>&1 || { cat "$WORK/deb-$v.log"; fail "make deb $v"; }
  [ -f "$d/rowsafe_${v}_amd64.deb" ] && [ -f "$d/rowsafe_${v}_arm64.deb" ] || fail "make deb $v made no .debs"
done
# The same version built at another time: other bytes.
d=$WORK/dist/$V1-again
mkdir -p "$d"
cp "$WORK/dist/$V1/rowsafe-linux-"* "$WORK/dist/$V1/install.sh" "$d/"
make -s -C "$ROOT" deb VERSION=$V1 DIST="$d" SOURCE_DATE_EPOCH=1 >"$WORK/deb-again.log" 2>&1 || { cat "$WORK/deb-again.log"; fail "make deb again"; }
cmp -s "$d/rowsafe_${V1}_amd64.deb" "$WORK/dist/$V1/rowsafe_${V1}_amd64.deb" && fail "a rebuild with another date gave the same .deb"
d=$WORK/dist/$V1-same
mkdir -p "$d"
cp "$WORK/dist/$V1/rowsafe-linux-"* "$WORK/dist/$V1/install.sh" "$d/"
make -s -C "$ROOT" deb VERSION=$V1 DIST="$d" >"$WORK/deb-same.log" 2>&1 || { cat "$WORK/deb-same.log"; fail "make deb same"; }
cmp -s "$d/rowsafe_${V1}_amd64.deb" "$WORK/dist/$V1/rowsafe_${V1}_amd64.deb" || fail "two builds of $V1 differ (not reproducible)"
pass "make deb: rowsafe_${V1} and rowsafe_${V2} for amd64 and arm64, reproducible"

# 2. A container with the repository tools, two throwaway signing keys and the
#    web server the repository is published to.
docker build -q -t "$BUILDER" - >/dev/null <<'EOF' || fail "docker build"
FROM debian:12-slim
RUN apt-get update -qq && apt-get install -qq -y --no-install-recommends gnupg gpgv curl ca-certificates >/dev/null && rm -rf /var/lib/apt/lists/*
EOF
mkdir -p "$WORK/keys" "$WORK/served"
for k in good other; do
  docker run --rm --user "$ME" -e HOME=/tmp -v "$WORK/keys:/k" "$BUILDER" sh -c "
    export GNUPGHOME=\$(mktemp -d)
    gpg --batch --quiet --passphrase '' --quick-gen-key 'Rowsafe APT test $k <apt-test@rowsafe.invalid>' ed25519 sign never 2>/dev/null
    gpg --batch --armor --export-secret-keys > /k/$k.asc
    gpg --batch --export > /k/$k.gpg" || fail "key $k"
done
docker network create "$NAME" >/dev/null
docker run -d --name "$NAME-repo" --network "$NAME" -v "$WORK/served:/www:ro" busybox:1.36 httpd -f -p 8080 -h /www >/dev/null

# publish KEY OUT DEB...: scripts/apt-repo.sh against the served repository.
publish() {
  key=$1 out=$2
  shift 2
  ROWSAFE_APT_SIGNING_KEY=$(cat "$WORK/keys/$key.asc") ROWSAFE_APT_BASE_URL=$REPO_URL \
    docker run --rm --user "$ME" -e HOME=/tmp --network "$NAME" -e ROWSAFE_APT_SIGNING_KEY -e ROWSAFE_APT_BASE_URL \
    -v "$ROOT:/src:ro" -v "$WORK:/w" "$BUILDER" sh /src/scripts/apt-repo.sh "/w/$out" "$@"
}
# upload OUT: what the maintainer uploads to R2, pool/ first.
upload() {
  mkdir -p "$WORK/served/pool" "$WORK/served/dists"
  cp -R "$WORK/$1/pool/." "$WORK/served/pool/"
  cp -R "$WORK/$1/dists/." "$WORK/served/dists/"
  cp "$WORK/$1/rowsafe.gpg" "$WORK/$1/rowsafe.asc" "$WORK/served/"
}

publish good out1 /w/dist/$V1/rowsafe_${V1}_amd64.deb /w/dist/$V1/rowsafe_${V1}_arm64.deb >"$WORK/pub1.log" 2>&1 ||
  { cat "$WORK/pub1.log"; fail "publish $V1"; }
grep -q 'starting a new one' "$WORK/pub1.log" || { cat "$WORK/pub1.log"; fail "publish $V1 didn't start a new repository"; }
upload out1
pass "apt-repo.sh: a new signed repository with $V1"

# The same files again: fine. Other bytes under the same version: refused.
publish good same /w/dist/$V1/rowsafe_${V1}_amd64.deb >"$WORK/same.log" 2>&1 || { cat "$WORK/same.log"; fail "publishing the same file again"; }
grep -q 'already published (same file)' "$WORK/same.log" || fail "same file: no note"
if publish good again /w/dist/$V1-again/rowsafe_${V1}_amd64.deb >"$WORK/again.log" 2>&1; then fail "published $V1 again with other contents"; fi
grep -q 'releases are immutable' "$WORK/again.log" || { cat "$WORK/again.log"; fail "immutable: wrong reason"; }
# Another key can't add to the repository.
if publish other otherkey /w/dist/$V2/rowsafe_${V2}_amd64.deb >"$WORK/otherkey.log" 2>&1; then fail "another key published"; fi
grep -q "isn't signed by" "$WORK/otherkey.log" || { cat "$WORK/otherkey.log"; fail "other key: wrong reason"; }
pass "apt-repo.sh refuses a version with other contents, and another key"

# 3. Servers: the docs' commands, then apt install.
n=0
for image in $IMAGES; do
  for platform in $PLATFORMS; do
    n=$((n + 1))
    c=$NAME-client-$n
    CLIENTS="$CLIENTS $c"
    docker run -d --name "$c" --network "$NAME" --platform "$platform" -e DEBIAN_FRONTEND=noninteractive \
      "$image" sleep 3600 >/dev/null || fail "start $image $platform"
    # Mirrors time out now and then: retry downloads.
    docker exec "$c" sh -c 'echo "Acquire::Retries \"5\";" > /etc/apt/apt.conf.d/80retries
      apt-get update -qq && apt-get install -qq -y --no-install-recommends curl ca-certificates >/dev/null' ||
      fail "$image $platform: curl"
  done
done

# on CLIENT SCRIPT: runs SCRIPT on the client as root, output kept.
on() {
  docker exec -e REPO_URL="$REPO_URL" "$1" sh -ec "$2" >"$WORK/on.log" 2>&1 || { cat "$WORK/on.log"; return 1; }
}

for c in $CLIENTS; do
  what="$(docker inspect -f '{{.Config.Image}}' "$c") $(docker exec "$c" dpkg --print-architecture)"
  # The docs (https://rowsafe.sh/docs/reference/cli#install-with-apt), with $REPO_URL for
  # https://releases.rowsafe.sh/apt.
  on "$c" '
    install -d -m 0755 /etc/apt/keyrings
    curl -fsSL "$REPO_URL/rowsafe.gpg" -o /etc/apt/keyrings/rowsafe.gpg
    echo "deb [signed-by=/etc/apt/keyrings/rowsafe.gpg] $REPO_URL stable main" > /etc/apt/sources.list.d/rowsafe.list
    apt-get update -q
    apt-get install -y -q rowsafe
  ' || fail "$what: apt install"
  on "$c" "
    rowsafe version | grep -F '$V1'
    [ \"\$(command -v rowsafe)\" = /usr/bin/rowsafe ]
    rowsafe help local | grep -q 'rowsafe add'
    sh -n /usr/share/rowsafe/install.sh
    grep -q '${ROWSAFE_TEST_APT_RELEASE_KEY:-test-key}' /usr/share/rowsafe/install.sh
    [ -f /usr/share/doc/rowsafe/copyright ]
    dpkg -s rowsafe | grep -q '^Status: install ok installed'
  " || fail "$what: rowsafe $V1 not installed as expected"
  pass "$what: apt install rowsafe ($V1, /usr/bin/rowsafe and the installer)"
  if [ -n "${ROWSAFE_TEST_APT_RELEASE_KEY:-}" ]; then
    on "$c" 'sh /usr/share/rowsafe/install.sh --download-only /tmp/agent && [ -x /tmp/agent/rowsafe-agent ]' ||
      fail "$what: the packaged installer didn't download the agent"
    pass "$what: the packaged installer downloads and verifies the real stable agent"
  fi
done

# 4. The next release: published, then apt upgrade.
publish good out2 /w/dist/$V2/rowsafe_${V2}_amd64.deb /w/dist/$V2/rowsafe_${V2}_arm64.deb >"$WORK/pub2.log" 2>&1 ||
  { cat "$WORK/pub2.log"; fail "publish $V2"; }
grep -q 'merging with' "$WORK/pub2.log" || fail "publish $V2 didn't merge"
upload out2
for c in $CLIENTS; do
  what="$(docker inspect -f '{{.Config.Image}}' "$c") $(docker exec "$c" dpkg --print-architecture)"
  on "$c" "apt-get update -q && apt-get upgrade -y -q && rowsafe version | grep -F '$V2'" || fail "$what: apt upgrade to $V2"
  on "$c" "[ \"\$(apt-cache madison rowsafe | wc -l)\" = 2 ]
    apt-get install -y -q --allow-downgrades rowsafe=$V1 && rowsafe version | grep -F '$V1'
    apt-get install -y -q rowsafe && rowsafe version | grep -F '$V2'" || fail "$what: both versions listed, back and forth"
  pass "$what: apt upgrade to $V2; $V1 still installable"
done

# 5. A changed index or another key stops apt (first server only). apt
#    downloads the index again only when InRelease changed: forget it first,
#    like a new server.
FRESH_UPDATE='find /var/lib/apt/lists -name "*_dists_stable_*" -delete
  apt-get update -q 2>&1 | tee /tmp/u.log; ! grep -q "^[EW]:" /tmp/u.log'
c=${CLIENTS# }
c=${c%% *}
# Every index file of its architecture (also the by-hash ones) gets one more byte.
idx=$WORK/served/dists/stable/main/binary-$(docker exec "$c" dpkg --print-architecture)
cp -R "$idx" "$WORK/index.saved"
find "$idx" -type f | while read -r f; do printf '\n' >>"$f"; done
if on "$c" "$FRESH_UPDATE"; then fail "apt accepted a changed Packages file"; fi
grep -Eqi 'hash sum mismatch|unexpected size|does not match|mirror sync' "$WORK/on.log" || { cat "$WORK/on.log"; fail "changed Packages: wrong error"; }
rm -r "$idx"
cp -R "$WORK/index.saved" "$idx"
on "$c" "$FRESH_UPDATE" || fail "apt update after putting Packages back"
docker cp "$WORK/keys/other.gpg" "$c:/etc/apt/keyrings/rowsafe.gpg"
if on "$c" "$FRESH_UPDATE"; then fail "apt accepted a repository signed by another key"; fi
grep -Eq 'NO_PUBKEY|not signed|public key is not available|signatures were invalid|Missing key' "$WORK/on.log" || { cat "$WORK/on.log"; fail "other key: wrong error"; }
docker cp "$WORK/served/rowsafe.gpg" "$c:/etc/apt/keyrings/rowsafe.gpg"
on "$c" "$FRESH_UPDATE" || fail "apt update with the right key again"
pass "apt refuses a changed Packages file and a repository signed by another key"

# 6. An older CLI in /usr/local/bin is pointed out; then remove and purge.
for c in $CLIENTS; do
  what="$(docker inspect -f '{{.Config.Image}}' "$c") $(docker exec "$c" dpkg --print-architecture)"
  on "$c" 'printf "#!/bin/sh\necho old\n" > /usr/local/bin/rowsafe && chmod 0755 /usr/local/bin/rowsafe
    apt-get install -y -q --reinstall rowsafe 2>&1 | grep -q "sudo rm /usr/local/bin/rowsafe"
    rm /usr/local/bin/rowsafe' || fail "$what: no note about /usr/local/bin/rowsafe"
  on "$c" 'apt-get remove -y -q rowsafe
    [ ! -e /usr/bin/rowsafe ] && [ ! -e /usr/share/rowsafe/install.sh ]
    apt-get purge -y -q rowsafe
    ! dpkg -s rowsafe >/dev/null 2>&1' || fail "$what: apt remove"
  pass "$what: note about an older /usr/local/bin/rowsafe; apt remove and purge"
done

printf 'all apt tests passed\n'
