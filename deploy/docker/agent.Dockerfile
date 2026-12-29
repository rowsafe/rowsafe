# syntax=docker/dockerfile:1
# SPDX-License-Identifier: Apache-2.0
#
# Rowsafe agent as a Docker sidecar for the official postgres:NN images,
# which stay unmodified. One image per PostgreSQL major version and image
# flavour: it carries pgBackRest and that major's server binaries (for
# restore drills) from apt.postgresql.org, and runs as the postgres image's
# postgres uid/gid. Published as ghcr.io/rowsafe/agent:pg<major> and
# ...:pg<major>-alpine (floating: the newest release), and
# ...:<version>-pg<major>[-alpine] (exact: pins a release).
#
#   docker build -f deploy/docker/agent.Dockerfile --build-arg PG_MAJOR=17 -t rowsafe-agent:pg17 .
#   # for postgres:NN-alpine (postgres is uid/gid 70 there):
#   docker build -f deploy/docker/agent.Dockerfile --build-arg PG_MAJOR=17 \
#       --build-arg PG_UID=70 --build-arg PG_GID=70 -t rowsafe-agent:pg17-alpine .
#
# See docs/docker.md and deploy/docker/compose.example.yml.

ARG DEBIAN_SUITE=trixie

# The agent is a static Go binary, cross-compiled on the build machine.
FROM --platform=$BUILDPLATFORM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY protocol ./protocol
COPY release ./release
COPY collect ./collect
COPY client ./client
COPY mcp ./mcp
COPY masking ./masking
COPY pglog ./pglog
COPY preview ./preview
COPY tune ./tune
COPY pulse ./pulse
COPY pgprobe ./pgprobe
COPY local ./local
COPY pulse ./pulse
ARG VERSION=dev
ARG TARGETOS=linux
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X github.com/rowsafe/rowsafe/internal/agent.Version=${VERSION}" \
      -o /out/rowsafe-agent ./cmd/rowsafe-agent && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags "-s -w -X main.version=${VERSION}" \
      -o /out/rowsafe ./cmd/rowsafe

FROM debian:${DEBIAN_SUITE}-slim
ARG DEBIAN_SUITE
ARG PG_MAJOR=17
# The image's variant, its floating tag: pg17, pg17-alpine (set by the
# release workflow). rowsafe-docker-control picks the same variant of a new
# release when it updates the agent's container.
ARG IMAGE_VARIANT=
# Must match the postgres user of the PostgreSQL image: 999 in the Debian
# images, 70 in the Alpine ones. The agent checks this at startup. For a
# PostgreSQL container with a `user:` of its own (10002:10002), run the agent
# as that user too: it names the uid with libnss-wrapper
# (internal/agent/container_user.go), so no image has to be built.
ARG PG_UID=999
ARG PG_GID=999
# restic backs up the folders that go with a database (Files): the pinned
# official release, checked against the SHA-256 in its signed SHA256SUMS
# (the same pins as scripts/install.sh).
ARG RESTIC_VERSION=0.19.1
ARG RESTIC_SHA256_AMD64=f415415624dcc452f2a02b8c33641791a8c6d6d3b65bbb3543fcf9a25151585c
ARG RESTIC_SHA256_ARM64=a5f64aaab53d51e311fa3829124c5b703f2d14cf187d8640b6be3b2b49376465
ARG TARGETARCH
ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8

# The postgres user first, so the packages below reuse it; no default
# cluster; then PostgreSQL server binaries and pgBackRest from PGDG, and the
# en_US.UTF-8 locale the official images initialise databases with (a drill
# cannot connect to a database whose locale the OS lacks).
RUN set -eux; \
    groupadd --system --gid "${PG_GID}" postgres; \
    useradd --system --uid "${PG_UID}" --gid postgres --home-dir /var/lib/rowsafe --shell /usr/sbin/nologin postgres; \
    mkdir -p /etc/postgresql-common/createcluster.d; \
    echo 'create_main_cluster = false' > /etc/postgresql-common/createcluster.d/rowsafe.conf; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl locales procps util-linux; \
    install -d /usr/share/postgresql-common/pgdg; \
    curl -fsSL -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc https://www.postgresql.org/media/keys/ACCC4CF8.asc; \
    echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt ${DEBIAN_SUITE}-pgdg main" \
      > /etc/apt/sources.list.d/pgdg.list; \
    apt-get update; \
    apt-get install -y --no-install-recommends "postgresql-${PG_MAJOR}" pgbackrest bzip2 libnss-wrapper; \
    case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
      amd64) restic_sum="${RESTIC_SHA256_AMD64}"; restic_arch=amd64 ;; \
      arm64) restic_sum="${RESTIC_SHA256_ARM64}"; restic_arch=arm64 ;; \
      *) echo "no pinned restic for ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/restic.bz2 "https://github.com/restic/restic/releases/download/v${RESTIC_VERSION}/restic_${RESTIC_VERSION}_linux_${restic_arch}.bz2"; \
    echo "${restic_sum}  /tmp/restic.bz2" | sha256sum -c -; \
    bunzip2 -c /tmp/restic.bz2 >/usr/local/bin/restic; rm -f /tmp/restic.bz2; chmod 0755 /usr/local/bin/restic; \
    localedef -i en_US -c -f UTF-8 -A /usr/share/locale/locale.alias en_US.UTF-8; \
    apt-get purge -y --auto-remove curl; \
    # JIT is never used here (drills only count tables). Up to PostgreSQL 17 \
    # the server package pulls in LLVM, most of the image: remove it, which \
    # breaks the package dependency on purpose (install further packages in \
    # a derived image with `apt-get -f install` first). 18+ packages JIT \
    # separately. \
    rm -rf "/usr/lib/postgresql/${PG_MAJOR}/lib/bitcode" "/usr/lib/postgresql/${PG_MAJOR}/lib/llvmjit"*; \
    jit="$(dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' 'libllvm*' 'libz3-*' 2>/dev/null | awk '$1 == "ii" {print $2}')"; \
    if [ -n "$jit" ]; then dpkg --purge --force-depends $jit; fi; \
    rm -rf /var/lib/apt/lists/* /usr/share/doc/* /usr/share/man/*; \
    test "$(id -u postgres):$(id -g postgres)" = "${PG_UID}:${PG_GID}"; \
    pgbackrest version; "/usr/lib/postgresql/${PG_MAJOR}/bin/postgres" --version; restic version

# /var/lib/rowsafe: identity, generated pgBackRest configs, drills (a volume).
# /rowsafe-spool: WAL handed over by archive_command (a volume shared with
# PostgreSQL; a new, empty volume takes this directory's owner, so
# PostgreSQL can write to it). /var/run/postgresql: PostgreSQL's socket (a
# shared volume).
# A container may run as any user (AdoptContainerUser): pgBackRest makes its
# lock directory /tmp/pgbackrest itself, and its spool and log directories and
# the agent's logs are open like /tmp, for the one user in the container.
# /rowsafe-files: mount the volumes whose files go with the database here
# (read-only is enough to back them up; see compose.example.yml).
RUN install -d -o postgres -g postgres -m 0700 /var/lib/rowsafe /var/log/rowsafe /rowsafe-spool \
 && install -d -m 0755 /rowsafe-files \
 && install -d -o postgres -g postgres -m 2775 /var/run/postgresql \
 && rm -rf /tmp/pgbackrest \
 && chmod 1777 /var/log/rowsafe /var/spool/pgbackrest /var/log/pgbackrest /var/lib/pgbackrest

COPY --from=build /out/rowsafe-agent /usr/local/bin/rowsafe-agent
# The rowsafe CLI, for a server without an account (ROWSAFE_URL=unix://...,
# compose.no-account.yml): docker compose exec rowsafe rowsafe status shop.
COPY --from=build /out/rowsafe /usr/local/bin/rowsafe

LABEL org.opencontainers.image.title="Rowsafe agent (PostgreSQL ${PG_MAJOR} sidecar)" \
      org.opencontainers.image.source="https://github.com/rowsafe/rowsafe" \
      org.opencontainers.image.licenses="Apache-2.0" \
      sh.rowsafe.agent.variant="${IMAGE_VARIANT}"

# HOME: what the image's own user has; set for a container that runs as another
# uid (docker compose exec ... rowsafe keeps its settings there).
ENV ROWSAFE_MODE=docker-sidecar \
    HOME=/var/lib/rowsafe \
    ROWSAFE_STATE_DIR=/var/lib/rowsafe \
    ROWSAFE_CONFIG_DIR=/var/lib/rowsafe/pgbackrest \
    ROWSAFE_DRILL_DIR=/var/lib/rowsafe/drills \
    ROWSAFE_LOG_DIR=/var/log/rowsafe \
    ROWSAFE_SPOOL_DIR=/rowsafe-spool \
    ROWSAFE_PG_BIN_DIR=/usr/lib/postgresql/%d/bin \
    ROWSAFE_PGBACKREST_BIN=/usr/bin/pgbackrest \
    ROWSAFE_AUTO_UPDATE=false \
    ROWSAFE_RESTIC_BIN=/usr/local/bin/restic \
    ROWSAFE_FILES_MOUNT_DIR=/rowsafe-files \
    ROWSAFE_IMAGE_VARIANT=${IMAGE_VARIANT} \
    PG_MAJOR=${PG_MAJOR}

USER ${PG_UID}:${PG_GID}
WORKDIR /var/lib/rowsafe
VOLUME ["/var/lib/rowsafe"]
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
  CMD ["/usr/local/bin/rowsafe-agent", "health"]
ENTRYPOINT ["/usr/local/bin/rowsafe-agent"]
CMD ["run"]
