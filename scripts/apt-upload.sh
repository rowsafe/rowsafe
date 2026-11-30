#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Uploads a repository update made by scripts/apt-repo.sh to the releases
# bucket under apt/ (served at https://releases.rowsafe.sh/apt), in the order
# that keeps apt working while it happens: the packages, the index files by
# hash, the index files, then Release, Release.gpg and InRelease. Each file is
# then checked on the public URL (size), since an upload tool can say it
# finished when it didn't.
#
#   BUCKET=... sh scripts/apt-upload.sh DIR
#
# Environment:
#   BUCKET             the releases bucket
#   ROWSAFE_UPLOADER   aws (default; needs R2_ENDPOINT and the AWS_* keys) or
#                      wrangler (npx wrangler, logged in to Cloudflare)
#   ROWSAFE_APT_BASE_URL  the public URL (default https://releases.rowsafe.sh/apt)
set -eu

die() {
  printf 'apt-upload: %s\n' "$*" >&2
  exit 1
}
[ $# = 1 ] || die "usage: BUCKET=... sh scripts/apt-upload.sh DIR"
DIR=$1
[ -f "$DIR/dists/stable/InRelease" ] || die "$DIR has no dists/stable/InRelease (make it with scripts/apt-repo.sh)"
[ -n "${BUCKET:-}" ] || die "BUCKET is not set"
UPLOADER=${ROWSAFE_UPLOADER:-aws}
BASE_URL=${ROWSAFE_APT_BASE_URL:-https://releases.rowsafe.sh/apt}
BASE_URL=${BASE_URL%/}
case $UPLOADER in
  aws) [ -n "${R2_ENDPOINT:-}" ] || die "R2_ENDPOINT is not set" ;;
  wrangler) ;;
  *) die "ROWSAFE_UPLOADER is aws or wrangler, not $UPLOADER" ;;
esac

IMMUTABLE="public, max-age=31536000, immutable"
SHORT="public, max-age=60"

# put FILE CACHE-CONTROL CONTENT-TYPE
put() {
  case $UPLOADER in
    aws)
      aws s3 cp "$DIR/$1" "s3://$BUCKET/apt/$1" --endpoint-url "$R2_ENDPOINT" \
        --cache-control "$2" --content-type "$3" --only-show-errors </dev/null
      ;;
    wrangler)
      npx --yes wrangler r2 object put "$BUCKET/apt/$1" --file "$DIR/$1" --remote \
        --cache-control "$2" --content-type "$3" </dev/null >/dev/null
      ;;
  esac
  printf 'uploaded %s\n' "$1"
}

cd "$DIR"
LIST=$(mktemp)
trap 'rm -f "$LIST"' EXIT
{
  find pool -type f -name '*.deb' | sort | sed "s|\$|	$IMMUTABLE	application/vnd.debian.binary-package|"
  find dists -path '*/by-hash/*' -type f | sort | sed "s|\$|	$IMMUTABLE	application/octet-stream|"
  find dists -type f ! -path '*/by-hash/*' ! -name '*Release*' | sort | sed "s|\$|	$SHORT	application/octet-stream|"
  for f in dists/stable/Release dists/stable/Release.gpg dists/stable/InRelease; do printf '%s\t%s\ttext/plain\n' "$f" "$SHORT"; done
  for f in rowsafe.gpg rowsafe.asc; do printf '%s\tpublic, max-age=3600\tapplication/pgp-keys\n' "$f"; done
} >"$LIST"

TAB=$(printf '\t')
while IFS=$TAB read -r f cc ct; do
  put "$f" "$cc" "$ct"
done <"$LIST"

# The public URL serves every file at its size (InRelease may lag behind a
# cache for a minute: checked last, with retries).
bad=0
while IFS=$TAB read -r f cc ct; do
  want=$(wc -c <"$f" | tr -d ' ')
  i=0
  while :; do
    got=$(curl -fsS -o /dev/null -w '%{size_download}' "$BASE_URL/$f?check=$(date +%s)" 2>/dev/null || echo error)
    [ "$got" = "$want" ] && break
    i=$((i + 1))
    if [ $i -ge 10 ]; then
      printf 'NOT SERVED: %s (%s bytes, want %s)\n' "$f" "$got" "$want" >&2
      bad=1
      break
    fi
    sleep 6
  done
done <"$LIST"
[ $bad = 0 ] || die "some files aren't served as uploaded: upload them again"
printf 'all %s files are served at %s\n' "$(wc -l <"$LIST" | tr -d ' ')" "$BASE_URL"
