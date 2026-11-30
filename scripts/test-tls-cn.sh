#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Tests the installer's certificate names (tls_cn) on this computer, in a
# second: OpenSSL refuses a common name over 64 characters, and Google
# Cloud's server names are longer. The full name stays in subjectAltName.
# With an OpenSSL that has -addext, a certificate is made for each name the
# way scripts/install.sh makes it.

set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

sed -n '/^tls_cn() {$/,/^}$/p' "$root/scripts/install.sh" >"$W/tls_cn.sh"
grep -q '^tls_cn() {$' "$W/tls_cn.sh" || { echo "test-tls-cn: tls_cn not found in scripts/install.sh" >&2; exit 1; }
# shellcheck disable=SC1091
. "$W/tls_cn.sh"

fails=0
# check NAME WANT: tls_cn NAME prints WANT.
check() {
  got=$(tls_cn "$1")
  if [ "$got" = "$2" ]; then
    echo "  ok   $1 -> $got"
  else
    echo "  FAIL $1 -> $got (want $2)"
    fails=$((fails + 1))
  fi
}

gcp=canary-nc-gcp-ynyp0n-cs-fsadhhn8s7c4w.europe-west3-a.c.rowsafe-cloud.internal
label63=$(printf 'a%.0s' $(seq 1 62))b
check db-1 db-1
check db-1.example.com db-1.example.com
check "$(printf 'x%.0s' $(seq 1 60)).com" "$(printf 'x%.0s' $(seq 1 60)).com" # 64: kept
check "$gcp" canary-nc-gcp-ynyp0n-cs-fsadhhn8s7c4w
check "$label63.example.com" "$label63"
check "$(printf 'y%.0s' $(seq 1 63))-zzzzzz" "$(printf 'y%.0s' $(seq 1 63))" # no dots: cut, trailing hyphen dropped
check "$(printf 'z%.0s' $(seq 1 70))" "$(printf 'z%.0s' $(seq 1 64))"

# A 90-character name, as the installer makes its certificate.
long=$label63.zone-1a.c.my-proj.internal
[ "${#long}" = 90 ] || { echo "test-tls-cn: the long name is ${#long} characters, not 90" >&2; exit 1; }
if command -v openssl >/dev/null 2>&1 && openssl req -help 2>&1 | grep -q -- -addext; then
  for name in db-1.example.com "$gcp" "$long"; do
    if openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
      -subj "/CN=$(tls_cn "$name")" -addext "subjectAltName=DNS:$name" \
      -keyout "$W/k" -out "$W/c" >"$W/log" 2>&1 &&
      openssl x509 -in "$W/c" -noout -text | grep -q "DNS:$name\$"; then
      echo "  ok   certificate for $name (${#name} characters), the full name in subjectAltName"
    else
      echo "  FAIL certificate for $name: $(tail -n 1 "$W/log")"
      fails=$((fails + 1))
    fi
  done
else
  echo "  skip certificates: no OpenSSL with -addext here"
fi

[ "$fails" = 0 ] || { echo "test-tls-cn: $fails failed" >&2; exit 1; }
echo "test-tls-cn: ok"
