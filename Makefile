# Rowsafe agent and CLI: build, test and release.
#
#   make build                 host binaries into bin/
#   make test                  unit tests
#   make test-race             unit tests with the race detector (-short: no Docker databases)
#   make lint                  go vet, gofmt, shellcheck, installer consistency
#   make staticcheck           staticcheck's bug checks (SA*), pinned
#   make test-installer        scripts/install.sh in Debian/Ubuntu containers (Docker)
#   make test-cli-installer    scripts/cli.sh (rowsafe.sh/cli) on this computer, macOS or Linux
#   make test-npm              the npm package (npx rowsafe) against a fake release (Node.js, Go)
#   make test-installer-cloud  --install-postgres and --listen-public for real, as cloud-init runs them (Docker, network)
#   make test-mongodb          the MongoDB engine on real mongo 7.0/8.0 containers (Docker)
#   make test-clickhouse       the ClickHouse engine on real ClickHouse 26.8/26.3/25.8/24.8 containers (Docker)
#   make test-redis            the Redis and Valkey engine on real redis and valkey/valkey containers (Docker)
#   make test-opensearch       the OpenSearch engine on the opensearchproject/opensearch image (Docker)
#   make test-qdrant           the Qdrant engine on Qdrant's image, native and as a Docker sidecar (Docker)
#   make test-rewind           a real Rewind (copy, rows, in place, undo) on a systemd Debian container (Docker)
#   make test-pooling          real PgBouncer through the root helper on a systemd Debian container (Docker)
#   make test-no-account-logs    logs on a server on its own: rowsafe logs --errors, rowsafe logs forward to a webhook (Docker)
#   make test-no-account-pooler  rowsafe pulse postgres://... through a real PgBouncer in transaction mode (Docker)
#   make test-no-account-ssh   a server without an account used from another computer over SSH only (Docker) test-no-account-standby standby on second account: switchover, fences test-no-account-guard previews full copy, guard and masked copies its own test-no-account-security rowsafe security fixes own, for real test-no-account-files folders Docker volume own: back up, restore, compare
#   make test-permissions      passkey-signed permission changes through root's helper on a systemd Debian container (Docker)
#   make test-secondcopy       a real second backup copy (two storages, one going away) in a Debian container (Docker)
#   make test-no-account-secondcopy  sudo rowsafe secondcopy add on a server on its own; restore with the first bucket deleted (Docker)
#   make test-sftp             backups to a real SFTP server: the installer's setup and the agent (Docker)
#   make test-mysql            the MySQL/MariaDB engine against real MySQL 8.4 and MariaDB 11.4 (Docker)
#   make test-no-account-mysql MySQL 8.4 and MariaDB 11.4 on a server on its own: rowsafe add, backups, Proof, Marks, Rewind (Docker)
#   make test-no-account-mongodb MongoDB 8.0 on a server on its own: rowsafe add, backups, Proof, Marks, Rewind (Docker)
#   make test-no-account-redis   Redis 7 and Valkey 8 on a server on its own: rowsafe add, backups, Proof, Marks, Rewind (Docker)
#   make test-no-account-sqlite  a SQLite file on a server on its own: backups, Proof, Marks, Rewind (Docker)
#   make test-no-account-clickhouse ClickHouse 26.8 on a server on its own: backups, Proof, Marks, Rewind (Docker)
#   make test-no-account-search  Qdrant, Meilisearch and OpenSearch on a server on its own: snapshots, Proof, Marks, Rewind (Docker)
#   make test-upgrade          real PostgreSQL updates and upgrades (16 -> 18, undo) on a systemd Debian container (Docker)
#   make test-action           the GitHub Action (integrations/github-action) against a mock API
#   make openai-plugin-zip     the OpenAI plugin directory ZIP (integrations/codex without the hook) in dist/
#   make mcp-registry VERSION=1.2.3   server.json to the MCP Registry (release.yml does it for each tag)
#   make dist VERSION=1.2.3 RELEASE_PUBLIC_KEY=...    reproducible release binaries in dist/1.2.3/
#                              (the CLI for Linux, macOS and Windows; the agent for Linux)
#   make release VERSION=1.2.3 RELEASE_PUBLIC_KEY=... (needs ROWSAFE_RELEASE_PRIVATE_KEY)
#                              dist + rendered install.sh + Ed25519-signed manifest (covering both) + .debs + SHA256SUMS
#   make deb VERSION=1.2.3     rowsafe_1.2.3_{amd64,arm64}.deb (the CLI and the installer) in dist/1.2.3/
#   make apt-repo VERSION=1.2.3 (needs ROWSAFE_APT_SIGNING_KEY)
#                              the signed APT repository update for those .debs in dist/apt-1.2.3/ (Docker)
#   make test-apt              apt install, upgrade and remove from a local signed repository (Docker)
#
# Release builds are reproducible: CGO off, -trimpath, no VCS stamping, no
# build ID, the Go toolchain pinned in go.mod. Rebuilding a tag with the same
# VERSION and RELEASE_PUBLIC_KEY gives byte-identical binaries (see
# docs/verifying-releases.md).

SHELL := /bin/sh
GO ?= go
PKG := github.com/rowsafe/rowsafe

VERSION ?= dev
RELEASE_PUBLIC_KEY ?=
RELEASE_BASE_URL ?= https://releases.rowsafe.sh/agent

DIST := dist/$(VERSION)
AGENT_LDFLAGS := -s -w -buildid= -X $(PKG)/internal/agent.Version=$(VERSION) -X $(PKG)/internal/agent.ReleasePublicKey=$(RELEASE_PUBLIC_KEY)
MAIN_LDFLAGS := -s -w -buildid= -X main.version=$(VERSION)
GOBUILD := CGO_ENABLED=0 GOFLAGS=-mod=readonly $(GO) build -trimpath -buildvcs=false
# Builds the .debs (deploy/deb/nfpm.yaml); the module checksum database pins it.
NFPM ?= $(GO) run github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.48.0
# File times inside the .debs: the last commit's, so rebuilds are identical.
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 0)

.PHONY: all build test test-race staticcheck lint check-installer test-installer test-cli-installer test-npm test-installer-cloud test-mongodb test-clickhouse test-redis test-qdrant check-qdrant-pins test-sqlite test-rewind test-secondcopy test-sftp test-mysql test-no-account-mysql test-no-account-mongodb test-no-account-redis test-no-account-sqlite test-no-account-clickhouse test-no-account-search test-upgrade test-pooling test-no-account-pooler test-permissions test-action openai-plugin-zip dist release check-release-env clean test-opensearch mcp-registry test-no-account-secondcopy test-no-account-ssh test-no-account-standby test-no-account-guard test-no-account-logs test-no-account-files deb apt-repo test-apt

all: lint test build

build:
	$(GOBUILD) -ldflags '$(MAIN_LDFLAGS)' -o bin/rowsafe ./cmd/rowsafe
	$(GOBUILD) -ldflags '$(AGENT_LDFLAGS)' -o bin/rowsafe-agent ./cmd/rowsafe-agent
	$(GOBUILD) -ldflags '$(MAIN_LDFLAGS)' -o bin/rowsafe-release ./cmd/rowsafe-release
	$(GOBUILD) -ldflags '$(MAIN_LDFLAGS)' -o bin/rowsafe-docker-control ./cmd/rowsafe-docker-control

test:
	$(GO) test ./...

test-race:
	$(GO) test -race -short ./...

STATICCHECK ?= honnef.co/go/tools/cmd/staticcheck@v0.8.2
staticcheck:
	$(GO) run $(STATICCHECK) -checks 'SA*' ./...

lint: check-installer
	$(GO) vet ./...
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed:"; gofmt -l .; exit 1; }
	@# The CLI builds for Windows: code it reaches that is Unix-only goes behind
	@# a build tag (a _windows.go counterpart); it never imports internal/agent.
	@GOOS=windows GOARCH=amd64 $(GO) build -o /dev/null ./cmd/rowsafe || { echo "the rowsafe CLI no longer builds for Windows (see the CLI on Windows in CLAUDE.md)"; exit 1; }
	@GOOS=windows GOARCH=amd64 $(GO) vet ./cmd/rowsafe ./local ./internal/maintenance || { echo "the rowsafe CLI's tests no longer build for Windows"; exit 1; }
	@# The agent builds for Windows too (the preview: Unix-only code behind internal/sysx
	@# and _windows.go counterparts; see Windows in README.md).
	@GOOS=windows GOARCH=amd64 $(GO) vet ./... || { echo "the code no longer builds (or vets) for Windows"; exit 1; }
	@GOOS=windows GOARCH=arm64 $(GO) build -o /dev/null ./cmd/rowsafe-agent || { echo "the agent no longer builds for windows/arm64"; exit 1; }
	@# The agent images copy only listed folders: each one the agent needs must be listed.
	@for d in $$($(GO) list -deps ./cmd/rowsafe-agent | sed -n 's#^github.com/rowsafe/rowsafe/\([^/]*\).*#\1#p' | sort -u); do \
		for f in deploy/docker/agent*.Dockerfile; do \
			grep -q "^COPY $$d " $$f || { echo "$$f: add COPY $$d ./$$d (the agent imports it)"; exit 1; }; \
		done; \
	done
	@if command -v shellcheck >/dev/null 2>&1; then \
		shellcheck -S warning -s sh scripts/install.sh scripts/cli.sh scripts/test-cli.sh scripts/test-install.sh scripts/test-rewind.sh scripts/test-pooling.sh scripts/test-no-account-pooler.sh scripts/test-secondcopy.sh scripts/test-sftp.sh scripts/test-mysql.sh scripts/test-no-account-mysql.sh scripts/test-no-account-mongodb.sh scripts/test-no-account-redis.sh scripts/test-no-account-sqlite.sh scripts/test-no-account-clickhouse.sh scripts/test-no-account-search.sh scripts/test-upgrade.sh scripts/test-permissions.sh scripts/rowsafe-agent-guard scripts/rowsafe-pg-restart scripts/rowsafe-firewall scripts/rowsafe-pg-create-cluster scripts/rowsafe-allow scripts/check-qdrant-pins.sh scripts/publish-mcp-registry.sh scripts/test-no-account-secondcopy.sh scripts/test-no-account-ssh.sh scripts/test-no-account-standby.sh scripts/test-no-account-guard.sh scripts/test-no-account-logs.sh scripts/test-no-account-files.sh scripts/test-tls-cn.sh scripts/apt-repo.sh scripts/apt-upload.sh scripts/test-apt.sh deploy/deb/postinst; \
		shellcheck -S warning -s bash integrations/github-action/scripts/*.sh integrations/github-action/test/*.sh integrations/github-action/export.sh; \
	else echo "shellcheck not installed; skipping"; fi

# install.sh is fetched on its own with curl, so it embeds the guard, the
# systemd units, the restart helper and the logrotate config; they must stay
# identical to the files in the repository.
check-installer:
	@sed -n "/<<'ROWSAFE_GUARD_EOF'; then\$$/,/^ROWSAFE_GUARD_EOF\$$/p" scripts/install.sh | sed '1d;$$d' | \
		diff -u scripts/rowsafe-agent-guard - || { echo "scripts/install.sh: embedded guard differs from scripts/rowsafe-agent-guard"; exit 1; }
	@sed -n "/<<'ROWSAFE_UNIT_EOF'; then\$$/,/^ROWSAFE_UNIT_EOF\$$/p" scripts/install.sh | sed '1d;$$d' | \
		diff -u deploy/systemd/rowsafe-agent.service - || { echo "scripts/install.sh: embedded unit differs from deploy/systemd/rowsafe-agent.service"; exit 1; }
	@sed -n "/<<'ROWSAFE_LOGROTATE_EOF' || true\$$/,/^ROWSAFE_LOGROTATE_EOF\$$/p" scripts/install.sh | sed '1d;$$d' | \
		diff -u deploy/logrotate/rowsafe - || { echo "scripts/install.sh: embedded logrotate config differs from deploy/logrotate/rowsafe"; exit 1; }
	@sed -n "/<<'ROWSAFE_RESTART_HELPER_EOF'; then\$$/,/^ROWSAFE_RESTART_HELPER_EOF\$$/p" scripts/install.sh | sed '1d;$$d' | \
		diff -u scripts/rowsafe-pg-restart - || { echo "scripts/install.sh: embedded restart helper differs from scripts/rowsafe-pg-restart"; exit 1; }
	@# Automatic security updates: the installer's own copy of the setup is the helper's.
	@a=$$(sed -n '/^# >>> auto-security-updates$$/,/^# <<< auto-security-updates$$/p' scripts/rowsafe-pg-restart); \
	b=$$(sed "/<<'ROWSAFE_RESTART_HELPER_EOF'; then\$$/,/^ROWSAFE_RESTART_HELPER_EOF\$$/d" scripts/install.sh | \
		sed -n '/^# >>> auto-security-updates$$/,/^# <<< auto-security-updates$$/p'); \
	[ -n "$$a" ] && [ "$$a" = "$$b" ] || { echo "scripts/install.sh: the auto-security-updates block differs from scripts/rowsafe-pg-restart's"; exit 1; }
	@sed -n "/<<'ROWSAFE_RESTART_SERVICE_EOF'; then\$$/,/^ROWSAFE_RESTART_SERVICE_EOF\$$/p" scripts/install.sh | sed '1d;$$d' | \
		diff -u deploy/systemd/rowsafe-pg-restart.service - || { echo "scripts/install.sh: embedded unit differs from deploy/systemd/rowsafe-pg-restart.service"; exit 1; }
	@sed -n "/<<'ROWSAFE_RESTART_PATH_EOF'; then\$$/,/^ROWSAFE_RESTART_PATH_EOF\$$/p" scripts/install.sh | sed '1d;$$d' | \
		diff -u deploy/systemd/rowsafe-pg-restart.path - || { echo "scripts/install.sh: embedded unit differs from deploy/systemd/rowsafe-pg-restart.path"; exit 1; }
	@sed -n "/<<'ROWSAFE_CREATE_CLUSTER_EOF'; then\$$/,/^ROWSAFE_CREATE_CLUSTER_EOF\$$/p" scripts/install.sh | sed '1d;$$d' | \
		diff -u scripts/rowsafe-pg-create-cluster - || { echo "scripts/install.sh: embedded cluster creator differs from scripts/rowsafe-pg-create-cluster"; exit 1; }
	@sed -n "/<<'ROWSAFE_CREATE_UNIT_EOF'; then\$$/,/^ROWSAFE_CREATE_UNIT_EOF\$$/p" scripts/install.sh | sed '1d;$$d' | \
		diff -u deploy/systemd/rowsafe-pg-create-cluster@.service - || { echo "scripts/install.sh: embedded unit differs from deploy/systemd/rowsafe-pg-create-cluster@.service"; exit 1; }
	@sed -n "/<<'ROWSAFE_POOLER_SERVICE_EOF'; then\$$/,/^ROWSAFE_POOLER_SERVICE_EOF\$$/p" scripts/install.sh | sed '1d;$$d' | \
		diff -u deploy/systemd/rowsafe-pooler.service - || { echo "scripts/install.sh: embedded unit differs from deploy/systemd/rowsafe-pooler.service"; exit 1; }
	@sed -n "/<<'ROWSAFE_POOLER_PATH_EOF'; then\$$/,/^ROWSAFE_POOLER_PATH_EOF\$$/p" scripts/install.sh | sed '1d;$$d' | \
		diff -u deploy/systemd/rowsafe-pooler.path - || { echo "scripts/install.sh: embedded unit differs from deploy/systemd/rowsafe-pooler.path"; exit 1; }
	@sed -n "/<<'ROWSAFE_POOLER_APT_EOF'; then\$$/,/^ROWSAFE_POOLER_APT_EOF\$$/p" scripts/install.sh | sed '1d;$$d' | \
		diff -u deploy/systemd/rowsafe-pooler-apt@.service - || { echo "scripts/install.sh: embedded unit differs from deploy/systemd/rowsafe-pooler-apt@.service"; exit 1; }
	@sed -n "/<<'ROWSAFE_FILES_SERVICE_EOF' || true\$$/,/^ROWSAFE_FILES_SERVICE_EOF\$$/p" scripts/install.sh | sed '1d;$$d' | \
		diff -u deploy/systemd/rowsafe-files-helper.service - || { echo "scripts/install.sh: embedded unit differs from deploy/systemd/rowsafe-files-helper.service"; exit 1; }
	@sed -n "/<<'ROWSAFE_FILES_PATH_EOF' || true\$$/,/^ROWSAFE_FILES_PATH_EOF\$$/p" scripts/install.sh | sed '1d;$$d' | \
		diff -u deploy/systemd/rowsafe-files-helper.path - || { echo "scripts/install.sh: embedded unit differs from deploy/systemd/rowsafe-files-helper.path"; exit 1; }
	@sed -n "/<<'ROWSAFE_UPDATE_SERVICE_EOF'; then\$$/,/^ROWSAFE_UPDATE_SERVICE_EOF\$$/p" scripts/install.sh | sed '1d;$$d' | \
		diff -u deploy/systemd/rowsafe-pg-update.service - || { echo "scripts/install.sh: embedded unit differs from deploy/systemd/rowsafe-pg-update.service"; exit 1; }
	@sed -n "/<<'ROWSAFE_UPDATE_PATH_EOF'; then\$$/,/^ROWSAFE_UPDATE_PATH_EOF\$$/p" scripts/install.sh | sed '1d;$$d' | \
		diff -u deploy/systemd/rowsafe-pg-update.path - || { echo "scripts/install.sh: embedded unit differs from deploy/systemd/rowsafe-pg-update.path"; exit 1; }
	@sed -n "/<<'ROWSAFE_FIREWALL_HELPER_EOF'; then\$$/,/^ROWSAFE_FIREWALL_HELPER_EOF\$$/p" scripts/install.sh | sed '1d;$$d' | \
		diff -u scripts/rowsafe-firewall - || { echo "scripts/install.sh: embedded firewall helper differs from scripts/rowsafe-firewall"; exit 1; }
	@sed -n "/<<'ROWSAFE_FIREWALL_SERVICE_EOF'; then\$$/,/^ROWSAFE_FIREWALL_SERVICE_EOF\$$/p" scripts/install.sh | sed '1d;$$d' | \
		diff -u deploy/systemd/rowsafe-firewall.service - || { echo "scripts/install.sh: embedded unit differs from deploy/systemd/rowsafe-firewall.service"; exit 1; }
	@sed -n "/<<'ROWSAFE_FIREWALL_PATH_EOF'; then\$$/,/^ROWSAFE_FIREWALL_PATH_EOF\$$/p" scripts/install.sh | sed '1d;$$d' | \
		diff -u deploy/systemd/rowsafe-firewall.path - || { echo "scripts/install.sh: embedded unit differs from deploy/systemd/rowsafe-firewall.path"; exit 1; }
	@sed -n "/<<'ROWSAFE_FIREWALL_RESTORE_EOF'; then\$$/,/^ROWSAFE_FIREWALL_RESTORE_EOF\$$/p" scripts/install.sh | sed '1d;$$d' | \
		diff -u deploy/systemd/rowsafe-firewall-restore.service - || { echo "scripts/install.sh: embedded unit differs from deploy/systemd/rowsafe-firewall-restore.service"; exit 1; }
	@sed -n "/<<'ROWSAFE_ALLOW_EOF' || true\$$/,/^ROWSAFE_ALLOW_EOF\$$/p" scripts/install.sh | sed '1d;$$d' | \
		diff -u scripts/rowsafe-allow - || { echo "scripts/install.sh: embedded rowsafe-allow differs from scripts/rowsafe-allow"; exit 1; }
	@sh -n scripts/install.sh
	@# Certificate names: OpenSSL refuses a common name over 64 characters.
	@out=$$(sh scripts/test-tls-cn.sh 2>&1) || { echo "$$out"; exit 1; }

test-installer:
	sh scripts/test-install.sh

test-cli-installer:
	sh scripts/test-cli.sh

test-installer-cloud:
	sh scripts/test-install.sh --cloud

test-mongodb:
	bash scripts/test-mongodb.sh

test-clickhouse:
	bash scripts/test-clickhouse.sh

test-redis:
	bash scripts/test-redis.sh

test-qdrant:
	bash scripts/test-qdrant.sh

# The Qdrant release Rowsafe pins, against GitHub's own file digests and the
# registry's image digest (network; TestPinsAgree checks the copies agree).
check-qdrant-pins:
	sh scripts/check-qdrant-pins.sh

test-sqlite:
	bash scripts/test-sqlite.sh

test-opensearch:
	bash scripts/test-opensearch.sh

test-rewind:
	sh scripts/test-rewind.sh

test-pooling:
	sh scripts/test-pooling.sh
test-permissions:
	sh scripts/test-permissions.sh
test-secondcopy:
	sh scripts/test-secondcopy.sh

test-no-account-secondcopy:
	sh scripts/test-no-account-secondcopy.sh

test-no-account-pooler:
	sh scripts/test-no-account-pooler.sh

test-no-account-ssh:
	sh scripts/test-no-account-ssh.sh test-no-account-standby:
	sh scripts/test-no-account-standby.sh test-no-account-guard:
	sh scripts/test-no-account-guard.sh test-no-account-logs:
	sh scripts/test-no-account-logs.sh test-no-account-security:
	sh scripts/test-no-account-security.sh test-no-account-files:
	sh scripts/test-no-account-files.sh

test-sftp:
	sh scripts/test-sftp.sh

# MySQL 8.4 and MariaDB 11.4 in Docker: backups, binary log shipping, Proof,
# Rewind copies and rows, Marks, Pulse and fixes against real servers.
test-mysql:
	sh scripts/test-mysql.sh

test-no-account-mysql:
	sh scripts/test-no-account-mysql.sh

test-no-account-mongodb:
	sh scripts/test-no-account-mongodb.sh

test-no-account-redis:
	sh scripts/test-no-account-redis.sh

test-no-account-sqlite:
	sh scripts/test-no-account-sqlite.sh

test-no-account-clickhouse:
	sh scripts/test-no-account-clickhouse.sh

test-no-account-search:
	sh scripts/test-no-account-search.sh

test-upgrade:
	sh scripts/test-upgrade.sh

.PHONY: test-no-account-upgrade
test-no-account-upgrade:
	sh scripts/test-no-account-upgrade.sh

.PHONY: test-no-account-restore
test-no-account-restore:
	sh scripts/test-no-account-restore.sh

test-action:
	integrations/github-action/test/test-action.sh

# The agent ships for linux/amd64 and linux/arm64 (the names the release
# manifest expects) and, as a preview, windows/amd64 and windows/arm64
# (.exe); the CLI for Linux, macOS and Windows; the release tool for Linux
# and macOS.
openai-plugin-zip:
	scripts/openai-plugin-zip.sh

dist:
	@rm -rf $(DIST) && mkdir -p $(DIST)
	@for arch in amd64 arm64; do \
		echo "rowsafe-agent linux/$$arch"; \
		GOOS=linux GOARCH=$$arch $(GOBUILD) -ldflags '$(AGENT_LDFLAGS)' -o $(DIST)/rowsafe-agent-linux-$$arch ./cmd/rowsafe-agent || exit 1; \
	done
	@for os in linux darwin; do for arch in amd64 arm64; do \
		echo "rowsafe, rowsafe-release $$os/$$arch"; \
		GOOS=$$os GOARCH=$$arch $(GOBUILD) -ldflags '$(MAIN_LDFLAGS)' -o $(DIST)/rowsafe-$$os-$$arch ./cmd/rowsafe || exit 1; \
		GOOS=$$os GOARCH=$$arch $(GOBUILD) -ldflags '$(MAIN_LDFLAGS)' -o $(DIST)/rowsafe-release-$$os-$$arch ./cmd/rowsafe-release || exit 1; \
	done; done
	@# The CLI and the agent (preview) on Windows (the release tool stays Unix-only).
	@for arch in amd64 arm64; do \
		echo "rowsafe, rowsafe-agent windows/$$arch"; \
		GOOS=windows GOARCH=$$arch $(GOBUILD) -ldflags '$(MAIN_LDFLAGS)' -o $(DIST)/rowsafe-windows-$$arch.exe ./cmd/rowsafe || exit 1; \
		GOOS=windows GOARCH=$$arch $(GOBUILD) -ldflags '$(AGENT_LDFLAGS)' -o $(DIST)/rowsafe-agent-windows-$$arch.exe ./cmd/rowsafe-agent || exit 1; \
	done

check-release-env:
	@echo "$(VERSION)" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$$' || \
		{ echo "VERSION must be MAJOR.MINOR.PATCH (got '$(VERSION)')" >&2; exit 1; }
	@test -n "$(RELEASE_PUBLIC_KEY)" || \
		{ echo "RELEASE_PUBLIC_KEY is not set: agents built without it can never self-update" >&2; exit 1; }
	@test -n "$$ROWSAFE_RELEASE_PRIVATE_KEY" || \
		{ echo "ROWSAFE_RELEASE_PRIVATE_KEY is not set in the environment" >&2; exit 1; }

# A release is immutable once published: agents and the installer verify the
# manifest signature with the public key compiled into them, and never
# downgrade. The private key never leaves the protected release environment.
release: check-release-env
	$(MAKE) dist VERSION=$(VERSION) RELEASE_PUBLIC_KEY=$(RELEASE_PUBLIC_KEY)
	$(GOBUILD) -ldflags '$(MAIN_LDFLAGS)' -o bin/rowsafe-release ./cmd/rowsafe-release
	@# The rendered installer goes in first: the signed manifest lists its
	@# SHA-256, so the copy each server keeps (/usr/local/lib/rowsafe/install.sh,
	@# run by `sudo rowsafe-allow`) is checked like the agent itself.
	sed 's|@RELEASE_PUBLIC_KEY@|$(RELEASE_PUBLIC_KEY)|' scripts/install.sh > $(DIST)/install.sh
	@grep -q '@RELEASE_PUBLIC_KEY@' $(DIST)/install.sh && { echo "install.sh was not rendered" >&2; exit 1; } || true
	@# The Windows installer (preview) checks the same signed manifest with the
	@# same key; it is published next to install.sh, not listed in the manifest.
	sed 's|@RELEASE_PUBLIC_KEY@|$(RELEASE_PUBLIC_KEY)|' scripts/install.ps1 > $(DIST)/install.ps1
	@grep -q '@RELEASE_PUBLIC_KEY@' $(DIST)/install.ps1 && { echo "install.ps1 was not rendered" >&2; exit 1; } || true
	bin/rowsafe-release manifest --version $(VERSION) --base-url $(RELEASE_BASE_URL) --dist $(DIST) > $(DIST)/manifest.json
	bin/rowsafe-release sign --key-env ROWSAFE_RELEASE_PRIVATE_KEY $(DIST)/manifest.json
	bin/rowsafe-release verify --public-key '$(RELEASE_PUBLIC_KEY)' $(DIST)/manifest.json $(DIST)/manifest.json.sig
	$(MAKE) deb VERSION=$(VERSION)
	cd $(DIST) && if command -v sha256sum >/dev/null 2>&1; then sha256sum -- * > SHA256SUMS; else shasum -a 256 -- * > SHA256SUMS; fi

# The rowsafe .deb for each architecture: the CLI (/usr/bin/rowsafe) and the
# rendered installer (/usr/share/rowsafe/install.sh), which make release puts
# in $(DIST) first. The agent isn't packaged: it updates itself (see
# deploy/deb/nfpm.yaml).
deb:
	@test -f $(DIST)/install.sh || { echo "$(DIST)/install.sh is missing (make release renders it)" >&2; exit 1; }
	@mkdir -p dist
	@for arch in amd64 arm64; do \
		test -f $(DIST)/rowsafe-linux-$$arch || { echo "$(DIST)/rowsafe-linux-$$arch is missing (make dist)" >&2; exit 1; }; \
		sed -e 's|@VERSION@|$(VERSION)|g' -e "s|@ARCH@|$$arch|g" -e 's|@DIST@|$(DIST)|g' deploy/deb/nfpm.yaml > dist/.nfpm-$$arch.yaml && \
		SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) $(NFPM) package -f dist/.nfpm-$$arch.yaml -p deb -t $(DIST)/ || exit 1; \
		rm -f dist/.nfpm-$$arch.yaml; \
	done

# The signed APT repository update for $(DIST)'s .debs, merged with what
# https://releases.rowsafe.sh/apt already lists, in dist/apt-$(VERSION)/ (to
# upload as docs/apt-repository.md says). The key comes from the environment
# and stays in the container.
apt-repo:
	@test -n "$$ROWSAFE_APT_SIGNING_KEY" || { echo "ROWSAFE_APT_SIGNING_KEY is not set in the environment" >&2; exit 1; }
	@test ! -e dist/apt-$(VERSION) || { echo "dist/apt-$(VERSION) exists: remove it first" >&2; exit 1; }
	docker run --rm -e ROWSAFE_APT_SIGNING_KEY -e ROWSAFE_APT_KEY_FINGERPRINT -e ROWSAFE_APT_BASE_URL \
		-e OWNER="$$(id -u):$$(id -g)" -v "$(CURDIR):/src" -w /src debian:12-slim sh -c '\
		apt-get update -qq && apt-get install -qq -y --no-install-recommends gnupg gpgv curl ca-certificates >/dev/null && \
		sh scripts/apt-repo.sh dist/apt-$(VERSION) $(DIST)/rowsafe_$(VERSION)_amd64.deb $(DIST)/rowsafe_$(VERSION)_arm64.deb && \
		chown -R "$$OWNER" dist/apt-$(VERSION)'

test-apt:
	sh scripts/test-apt.sh

mcp-registry:
	sh scripts/publish-mcp-registry.sh $(VERSION)

test-npm:
	cd integrations/npm && node --test test/wrapper.test.js

clean:
	rm -rf bin dist
