# The APT repository

Debian and Ubuntu servers can install the `rowsafe` CLI with apt from
Rowsafe's own signed repository, the way Docker, Tailscale and PostgreSQL
(PGDG) publish theirs:

```sh
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL https://releases.rowsafe.sh/apt/rowsafe.gpg -o /etc/apt/keyrings/rowsafe.gpg
echo "deb [signed-by=/etc/apt/keyrings/rowsafe.gpg] https://releases.rowsafe.sh/apt stable main" | sudo tee /etc/apt/sources.list.d/rowsafe.list
sudo apt update && sudo apt install rowsafe
```

`make test-apt` runs exactly these commands on Debian 12 and Ubuntu 24.04
containers against a local copy of the repository, then `apt upgrade` to a
newer release, a downgrade, and `apt remove`.

## What the package holds

`rowsafe_<version>_<arch>.deb` (amd64 and arm64, built by `make deb`, part of
`make release`, from `deploy/deb/nfpm.yaml`):

| Path | |
| --- | --- |
| `/usr/bin/rowsafe` | the CLI |
| `/usr/share/rowsafe/install.sh` | the release's agent installer (rendered with the release key) |
| `/usr/share/doc/rowsafe/copyright` | Apache-2.0 |

The agent is not in the package. It lives in `/opt/rowsafe` and updates
itself from signed releases, with a health check and an automatic rollback
(`internal/agent/update.go`); dpkg owning the same files would fight that.
`rowsafe hosts add` on a server with the package runs
`/usr/share/rowsafe/install.sh` (checked by apt) instead of downloading the
installer, and the installer then downloads and verifies the agent as
`curl -fsSL https://rowsafe.sh | sudo sh` does. The installer doesn't put a
second CLI in `/usr/local/bin` when the package's is there, and the package
says so when an older one in `/usr/local/bin` comes first on `PATH`.

The .debs are reproducible (file times are the tagged commit's), attested
with the other release files, and rebuilt and compared by the release
workflow's `reproducible` job.

## Layout

Served from the releases bucket under `apt/`:

```
apt/rowsafe.gpg, rowsafe.asc                       the public key (binary, armored)
apt/pool/main/r/rowsafe/rowsafe_<v>_<arch>.deb    every published version, never removed
apt/dists/stable/main/binary-<arch>/Packages[.gz] every published version
apt/dists/stable/main/binary-<arch>/by-hash/SHA256/<sha256>
apt/dists/stable/{Release, Release.gpg, InRelease}
```

There is one suite, `stable`, for every Debian and Ubuntu release: the CLI is
a static Go binary. `Acquire-By-Hash: yes` makes apt fetch index files by
their hash, so a cache serving the previous `Packages` file for a minute
can't break `apt update` during a publish. Versions are immutable:
`scripts/apt-repo.sh` refuses a version already published with other
contents.

## The signing key

An OpenPGP key used only for this repository, without a passphrase (CI signs
with it), kept as the secret `ROWSAFE_APT_SIGNING_KEY` in the secret store
and in the GitHub `release` environment; its fingerprint is the `release`
environment variable `ROWSAFE_APT_KEY_FINGERPRINT`, and `scripts/apt-repo.sh`
refuses any other key. The public key is committed as
`deploy/deb/rowsafe-archive-keyring.asc`.

The current key (RSA 4096, made 2026-12-02, no expiry) has the fingerprint
`D993 AC20 A219 BA72 C5F4  63DD BB3C D658 A912 3BE1`.

Made once by a maintainer, piped straight into the stores (never printed):

```sh
export GNUPGHOME="$(mktemp -d)"
gpg --batch --passphrase '' --quick-gen-key 'Rowsafe APT repository <hello@rowsafe.sh>' rsa4096 sign never
gpg --batch --armor --export-secret-keys | gh secret set ROWSAFE_APT_SIGNING_KEY --env release -R rowsafe/rowsafe
gpg --batch --armor --export-secret-keys | doppler secrets set ROWSAFE_APT_SIGNING_KEY --silent   # or your secret store
gh variable set ROWSAFE_APT_KEY_FINGERPRINT --env release -R rowsafe/rowsafe \
  --body "$(gpg --with-colons --list-secret-keys | awk -F: '$1 == "fpr" { print $10; exit }')"
gpg --armor --export > deploy/deb/rowsafe-archive-keyring.asc
rm -rf "$GNUPGHOME"
```

Changing the key later means every server must fetch the new public key, so
it is a planned change: sign with both keys for a while (publish both in
`rowsafe.gpg`) before dropping the old one.

## Publishing a release

Only stable releases go into the repository, when they are promoted.

- **With the `promote` workflow** (needs the R2 credentials and the key in
  the `release` environment): promoting to `stable` downloads the release's
  .debs, checks them against `SHA256SUMS` and their build provenance, runs
  `scripts/apt-repo.sh` and `scripts/apt-upload.sh`, then installs from the
  repository in a Debian container.
- **By hand**, from a clean checkout of the tag:

  ```sh
  v=1.2.3
  gh release download "v$v" -R rowsafe/rowsafe -D "dist/$v" -p 'rowsafe_*.deb' -p SHA256SUMS
  (cd "dist/$v" && shasum -a 256 -c --ignore-missing SHA256SUMS)
  for f in dist/$v/rowsafe_*.deb; do gh attestation verify "$f" -R rowsafe/rowsafe; done
  doppler run -- make apt-repo VERSION=$v      # ROWSAFE_APT_SIGNING_KEY from the secret store; Docker
  BUCKET=<releases bucket> ROWSAFE_UPLOADER=wrangler sh scripts/apt-upload.sh dist/apt-$v
  ```

  `scripts/apt-upload.sh` uploads one file at a time in a safe order and then
  checks each one's size on https://releases.rowsafe.sh/apt.

`scripts/apt-repo.sh` reads the published index first (its `InRelease`
signature and the `Packages` hashes are checked), so earlier versions stay
listed and `apt install rowsafe=<older>` keeps working.
