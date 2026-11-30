# Verifying releases

The Rowsafe agent runs as the `postgres` user on your database servers, so you should be able to prove that the binary you run is the one built from this repository. Every release carries four independent proofs. You don't need any of them for normal use: the installer and the agent check the first one automatically.

| Proof | What it shows | Checked by |
|---|---|---|
| **Ed25519 manifest signature** (`manifest.json.sig`) | Rowsafe published this release | the installer and the agent, before installing or updating, using a public key compiled into them |
| **SLSA build provenance** (Sigstore) | GitHub Actions built each file from this repository, at this tag, with this workflow | you, with `gh` or `cosign` |
| **SBOM** (SPDX, attested) | every dependency compiled into the binaries | you, or your vulnerability scanner |
| **Reproducible build** | the published binaries are exactly what the source produces | you, by rebuilding; CI does it on every release |

Provenance and SBOM attestations are signed keylessly with [Sigstore](https://www.sigstore.dev) and recorded in its public transparency log (Rekor), so they can't be quietly replaced.

## 1. Build provenance (quickest)

With the [GitHub CLI](https://cli.github.com):

```sh
gh release download v1.2.3 -R rowsafe/rowsafe -p 'rowsafe-agent-linux-amd64'
gh attestation verify rowsafe-agent-linux-amd64 --repo rowsafe/rowsafe
```

The output names the workflow (`.github/workflows/release.yml`), the tag and the commit that produced the file.

## 2. Checksums

```sh
gh release download v1.2.3 -R rowsafe/rowsafe -p SHA256SUMS -p 'rowsafe-*'
gh attestation verify SHA256SUMS --repo rowsafe/rowsafe
sha256sum --check --ignore-missing SHA256SUMS
```

## 3. The Ed25519 manifest signature

This is the check the agent itself makes before every update. The public key is published with each release (and compiled into every agent):

```sh
curl -fsSLO https://releases.rowsafe.sh/agent/1.2.3/manifest.json
curl -fsSLO https://releases.rowsafe.sh/agent/1.2.3/manifest.json.sig
rowsafe-release verify --public-key <RELEASE_PUBLIC_KEY> manifest.json manifest.json.sig
```

The manifest lists the agent builds (`linux/amd64`, `linux/arm64`) and, from the
release that added `sudo rowsafe-allow` on, the rendered installer (`install.sh`)
with its SHA-256 and size. The installer keeps a copy of itself on each server
(`/usr/local/lib/rowsafe/install.sh`, which `rowsafe-allow` runs as root) only
after checking it against this signed entry; when it was piped from `curl`, it
downloads that copy from the release and checks it the same way.

## 4. Docker images

Images are signed with cosign (keyless) and carry provenance and an SBOM:

```sh
cosign verify ghcr.io/rowsafe/agent:1.2.3-pg17 \
  --certificate-identity-regexp '^https://github.com/rowsafe/rowsafe/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

gh attestation verify oci://ghcr.io/rowsafe/agent:1.2.3-pg17 --repo rowsafe/rowsafe
```

The floating tags (`pg17`, `pg17-alpine`, `clickhouse26.8`, `redis8.2`, `valkey8.1`,
`docker-control:latest`) point to the same signed images as the newest
release's exact tags.

Each release also publishes `images.json`: the digest of every agent image
(`pg14` to `pg18`, with and without `-alpine`, `clickhouse25.8`,
`clickhouse26.3`, `clickhouse26.8`, `redis7.2` to `redis8.10` and `valkey7.2` to `valkey9.2`), listed only after cosign
verified it as built by this workflow at this tag, and signed with the same
Ed25519 release key (`images.json.sig`). `rowsafe-docker-control` checks that
signature with the key compiled into it before it updates an agent container
("Update now" for Docker sidecars), and pulls only those digests:

```sh
curl -fsSLO https://releases.rowsafe.sh/agent/1.2.3/images.json
curl -fsSLO https://releases.rowsafe.sh/agent/1.2.3/images.json.sig
rowsafe-release verify-images --public-key <RELEASE_PUBLIC_KEY> images.json images.json.sig
```

## 5. Rebuild it yourself

Release builds are reproducible: CGO is off, paths are trimmed, there is no VCS stamp or build ID, and the Go toolchain is pinned in `go.mod`.

```sh
git clone https://github.com/rowsafe/rowsafe && cd rowsafe
git checkout v1.2.3
make dist VERSION=1.2.3 RELEASE_PUBLIC_KEY=<RELEASE_PUBLIC_KEY>
gh release download v1.2.3 -p SHA256SUMS
(cd dist/1.2.3 && sha256sum --check --ignore-missing ../../SHA256SUMS)
```

Every binary should report `OK`. The `release` workflow runs the same comparison on a fresh machine for every tag and fails the release if a single byte differs.

The Debian packages (`rowsafe_1.2.3_amd64.deb`, `rowsafe_1.2.3_arm64.deb`, also served by the [APT repository](apt-repository.md)) are covered by `SHA256SUMS` and the build provenance too, and rebuild the same way (they hold the rendered installer, so render it first):

```sh
sed 's|@RELEASE_PUBLIC_KEY@|<RELEASE_PUBLIC_KEY>|' scripts/install.sh > dist/1.2.3/install.sh
make deb VERSION=1.2.3
(cd dist/1.2.3 && sha256sum --check --ignore-missing ../../SHA256SUMS)
```

## Reporting a problem

If any check fails for an official release, don't run the binary, and report it privately through [GitHub security advisories](https://github.com/rowsafe/rowsafe/security/advisories/new).
