#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Builds the signed APT repository update for new rowsafe .deb packages
# (make deb), merged with what is already published:
#
#   ROWSAFE_APT_SIGNING_KEY="$(...)" sh scripts/apt-repo.sh OUT DEB...
#
# OUT gets only the files to upload, in this layout (served at
# https://releases.rowsafe.sh/apt):
#
#   pool/main/r/rowsafe/rowsafe_<version>_<arch>.deb    new packages (immutable)
#   dists/stable/main/binary-<arch>/Packages[.gz]       every version published
#   dists/stable/main/binary-<arch>/by-hash/SHA256/...  the same, by content
#   dists/stable/{Release,Release.gpg,InRelease}        signed index
#   rowsafe.gpg, rowsafe.asc                            the public key
#
# Upload pool/ first, then by-hash/, then the rest of dists/ with Release,
# Release.gpg and InRelease last (the order this script prints; see
# docs/apt-repository.md). Nothing here uploads anything. apt fetches the
# index files by their hash (Acquire-By-Hash), so a cache still serving the
# previous Packages file can't break apt update while the CDN catches up.
#
# The published index is fetched from ROWSAFE_APT_BASE_URL (default
# https://releases.rowsafe.sh/apt), its InRelease signature checked with the
# signing key and its Packages files checked against InRelease, so a version
# published before stays listed. A missing InRelease (HTTP 404) starts a new
# repository. Releases are immutable: a version already published with other
# contents is refused.
#
# Environment:
#   ROWSAFE_APT_SIGNING_KEY   the ASCII-armored OpenPGP private key (no
#                             passphrase). Pipe it in from the secret store;
#                             never put it on a command line.
#   ROWSAFE_APT_KEY_FINGERPRINT  refuse any other key (optional)
#   ROWSAFE_APT_BASE_URL      where the repository is published
#
# Needs dpkg-deb, gpg, gpgv, curl, gzip and sha256sum (Debian or Ubuntu;
# make apt-repo runs it in a Debian container).
set -eu

BASE_URL=${ROWSAFE_APT_BASE_URL:-https://releases.rowsafe.sh/apt}
BASE_URL=${BASE_URL%/}
SUITE=stable
COMPONENT=main
ARCHES="amd64 arm64"
POOL=pool/main/r/rowsafe

die() {
  printf 'apt-repo: %s\n' "$*" >&2
  exit 1
}
say() { printf '%s\n' "$*"; }

[ $# -ge 2 ] || die "usage: ROWSAFE_APT_SIGNING_KEY=... sh scripts/apt-repo.sh OUT DEB..."
OUT=$1
shift
for t in dpkg-deb gpg gpgv curl gzip sha256sum md5sum sha1sum; do
  command -v "$t" >/dev/null 2>&1 || die "$t is missing (run it on Debian or Ubuntu, or with make apt-repo)"
done
[ -n "${ROWSAFE_APT_SIGNING_KEY:-}" ] || die "ROWSAFE_APT_SIGNING_KEY is not set"
[ ! -e "$OUT" ] || [ -z "$(ls -A "$OUT")" ] || die "$OUT is not empty"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
trap 'exit 1' INT TERM HUP

# The key lives only in a throwaway keyring.
export GNUPGHOME="$WORK/gnupg"
mkdir -m 0700 "$GNUPGHOME"
printf '%s\n' "$ROWSAFE_APT_SIGNING_KEY" | gpg --batch --quiet --import 2>"$WORK/gpg.log" ||
  { cat "$WORK/gpg.log" >&2; die "could not import ROWSAFE_APT_SIGNING_KEY"; }
FPR=$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1 == "fpr" { print $10; exit }')
[ -n "$FPR" ] || die "ROWSAFE_APT_SIGNING_KEY holds no private key"
[ "$(gpg --batch --with-colons --list-secret-keys | grep -c '^sec:')" = 1 ] || die "ROWSAFE_APT_SIGNING_KEY must hold exactly one key"
if [ -n "${ROWSAFE_APT_KEY_FINGERPRINT:-}" ]; then
  want=$(printf '%s' "$ROWSAFE_APT_KEY_FINGERPRINT" | tr -d ' ' | tr '[:lower:]' '[:upper:]')
  [ "$FPR" = "$want" ] || die "the signing key is $FPR, not $want"
fi
gpg --batch --export "$FPR" >"$OUT/rowsafe.gpg"
gpg --batch --armor --export "$FPR" >"$OUT/rowsafe.asc"
say "signing key $FPR"

# fetch URL FILE: 0 when downloaded, 1 on HTTP 404, dies otherwise.
fetch() {
  code=$(curl -sS --retry 3 --connect-timeout 20 --max-time 300 -o "$2" -w '%{http_code}' "$1") ||
    die "could not download $1"
  case $code in
    200) return 0 ;;
    404) rm -f "$2" && return 1 ;;
    *) die "$1: HTTP $code" ;;
  esac
}

# hash_in_release FILE PATH: the SHA256 the Release file lists for PATH.
hash_in_release() {
  awk -v p="$2" '
    /^[^ ]/ { in256 = ($0 == "SHA256:") }
    in256 && $3 == p { print $1; exit }
  ' "$1"
}

# The published index, verified.
PREV=$WORK/prev
mkdir -p "$PREV"
if fetch "$BASE_URL/dists/$SUITE/InRelease" "$PREV/InRelease"; then
  gpgv --keyring "$OUT/rowsafe.gpg" --output "$PREV/Release" "$PREV/InRelease" 2>"$WORK/gpgv.log" ||
    { cat "$WORK/gpgv.log" >&2; die "the published InRelease isn't signed by $FPR"; }
  for arch in $ARCHES; do
    rel=$COMPONENT/binary-$arch/Packages
    want=$(hash_in_release "$PREV/Release" "$rel")
    : >"$PREV/Packages-$arch"
    [ -n "$want" ] || continue
    fetch "$BASE_URL/dists/$SUITE/$rel" "$PREV/Packages-$arch" || die "$rel is listed in InRelease but missing"
    got=$(sha256sum "$PREV/Packages-$arch" | awk '{ print $1 }')
    [ "$got" = "$want" ] || die "the published $rel doesn't match InRelease (upload in progress? try again)"
  done
  say "merging with $BASE_URL"
else
  for arch in $ARCHES; do : >"$PREV/Packages-$arch"; done
  say "no repository at $BASE_URL yet: starting a new one"
fi

# stanza_keys FILE: prints "Package Version Architecture SHA256" per stanza.
stanza_keys() {
  awk '
    function flush() { if (p != "") print p, v, a, s; p = v = a = s = "" }
    /^$/ { flush(); next }
    /^Package: / { p = $2 } /^Version: / { v = $2 } /^Architecture: / { a = $2 } /^SHA256: / { s = $2 }
    END { flush() }
  ' "$1"
}

# The new packages.
mkdir -p "$OUT/$POOL"
: >"$WORK/new"
for deb in "$@"; do
  [ -f "$deb" ] || die "$deb: no such file"
  pkg=$(dpkg-deb -f "$deb" Package)
  ver=$(dpkg-deb -f "$deb" Version)
  arch=$(dpkg-deb -f "$deb" Architecture)
  [ "$pkg" = rowsafe ] || die "$deb: package $pkg, want rowsafe"
  printf '%s\n' "$ver" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || die "$deb: version $ver isn't MAJOR.MINOR.PATCH"
  case " $ARCHES " in *" $arch "*) ;; *) die "$deb: architecture $arch isn't one of $ARCHES" ;; esac
  name=${pkg}_${ver}_${arch}.deb
  sum=$(sha256sum "$deb" | awk '{ print $1 }')
  old=$(stanza_keys "$PREV/Packages-$arch" | awk -v p="$pkg" -v v="$ver" '$1 == p && $2 == v { print $4; exit }')
  if [ -n "$old" ]; then
    [ "$old" = "$sum" ] || die "$name is already published with other contents; releases are immutable, tag a new version"
    say "$name is already published (same file)"
  fi
  grep -q "^$arch $name\$" "$WORK/new" && die "$name given twice"
  printf '%s %s\n' "$arch" "$name" >>"$WORK/new"
  cp "$deb" "$OUT/$POOL/$name"
  {
    dpkg-deb -f "$deb"
    printf 'Filename: %s/%s\n' "$POOL" "$name"
    printf 'Size: %s\n' "$(wc -c <"$deb" | tr -d ' ')"
    printf 'MD5sum: %s\n' "$(md5sum "$deb" | awk '{ print $1 }')"
    printf 'SHA1: %s\n' "$(sha1sum "$deb" | awk '{ print $1 }')"
    printf 'SHA256: %s\n' "$sum"
    printf '\n'
  } >>"$WORK/stanzas-$arch"
  say "added $name"
done

# Packages: what was published, without the versions given again, plus the
# new ones.
DIST=$OUT/dists/$SUITE
for arch in $ARCHES; do
  dir=$DIST/$COMPONENT/binary-$arch
  mkdir -p "$dir"
  awk -v drop="$(awk -v a="$arch" '$1 == a { print $2 }' "$WORK/new" | tr '\n' ' ')" '
    BEGIN { n = split(drop, d, " "); for (i = 1; i <= n; i++) skip[d[i]] = 1 }
    function flush() { if (buf != "" && !(file in skip)) printf "%s\n", buf; buf = file = "" }
    /^$/ { flush(); next }
    { buf = buf $0 "\n" }
    /^Filename: / { file = $2; sub(/.*\//, "", file) }
    END { flush() }
  ' "$PREV/Packages-$arch" >"$dir/Packages"
  [ ! -f "$WORK/stanzas-$arch" ] || cat "$WORK/stanzas-$arch" >>"$dir/Packages"
  gzip -9n <"$dir/Packages" >"$dir/Packages.gz"
  mkdir -p "$dir/by-hash/SHA256"
  for f in Packages Packages.gz; do
    cp "$dir/$f" "$dir/by-hash/SHA256/$(sha256sum "$dir/$f" | awk '{ print $1 }')"
  done
done

# Release, signed twice: InRelease (inline) for current apt, Release.gpg
# (detached) for older clients.
{
  printf 'Origin: Rowsafe\n'
  printf 'Label: Rowsafe\n'
  printf 'Suite: %s\n' "$SUITE"
  printf 'Codename: %s\n' "$SUITE"
  printf 'Date: %s\n' "$(LC_ALL=C date -u '+%a, %d %b %Y %H:%M:%S UTC')"
  printf 'Architectures: %s\n' "$ARCHES"
  printf 'Components: %s\n' "$COMPONENT"
  printf 'Description: Rowsafe (https://rowsafe.sh)\n'
  printf 'Acquire-By-Hash: yes\n'
  for algo in MD5Sum:md5sum SHA1:sha1sum SHA256:sha256sum; do
    printf '%s:\n' "${algo%%:*}"
    for arch in $ARCHES; do
      for f in Packages Packages.gz; do
        rel=$COMPONENT/binary-$arch/$f
        printf ' %s %16s %s\n' "$(${algo#*:} "$DIST/$rel" | awk '{ print $1 }')" "$(wc -c <"$DIST/$rel" | tr -d ' ')" "$rel"
      done
    done
  done
} >"$DIST/Release"
gpg --batch --yes --quiet --local-user "$FPR" --digest-algo SHA512 --clearsign --output "$DIST/InRelease" "$DIST/Release"
gpg --batch --yes --quiet --local-user "$FPR" --digest-algo SHA512 --armor --detach-sign --output "$DIST/Release.gpg" "$DIST/Release"
gpgv --keyring "$OUT/rowsafe.gpg" "$DIST/InRelease" 2>/dev/null || die "InRelease doesn't verify"
gpgv --keyring "$OUT/rowsafe.gpg" "$DIST/Release.gpg" "$DIST/Release" 2>/dev/null || die "Release.gpg doesn't verify"

say "done: upload $OUT, pool/ first, then dists/:"
(cd "$OUT" && find pool -type f | sort && find dists -path '*/by-hash/*' -type f | sort &&
  find dists -type f ! -path '*/by-hash/*' ! -name 'InRelease' ! -name 'Release*' | sort &&
  printf '%s\n' "dists/$SUITE/Release" "dists/$SUITE/Release.gpg" "dists/$SUITE/InRelease" rowsafe.gpg rowsafe.asc) | sed 's/^/  /'
