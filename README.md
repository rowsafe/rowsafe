# Rowsafe

**The database admin you never hired.** Backups you can restore to any second, a restore test every week, monitoring with one-click fixes and a safety net for AI coding agents, for the databases you run on your own servers. Open source, no account needed.

[![Release](https://img.shields.io/github/v/release/rowsafe/rowsafe)](https://github.com/rowsafe/rowsafe/releases/latest)
[![CI](https://github.com/rowsafe/rowsafe/actions/workflows/ci.yml/badge.svg)](https://github.com/rowsafe/rowsafe/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/rowsafe/rowsafe?style=social)](https://github.com/rowsafe/rowsafe/stargazers)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-rowsafe-rowsafe-97db810e/badge.svg)](https://www.tensorblock.co/mcp/servers/github-rowsafe-rowsafe-97db810e)

![rowsafe add saves the database once; rowsafe pulse finds a session idle in a transaction and 200 thousand dead rows; rowsafe fix ends the session and cleans up; the score goes from 88 to 98](docs/demo/rowsafe-demo.gif)

## Try it in 30 seconds

From your laptop, on any database you can connect to (managed ones too):

```sh
curl -fsSL https://rowsafe.sh/cli | sh
rowsafe pulse postgres://user@host:5432/dbname   # a 0–100 health score and what to fix (mysql:// works too)
```

No account, no agent on the server, nothing sent to Rowsafe. The recording above is [real](docs/demo). If Rowsafe helps you, a ⭐ helps others find it.

**Docs:** [rowsafe.sh/docs](https://rowsafe.sh/docs) · **Databases:** PostgreSQL, MySQL, MariaDB, MongoDB, ClickHouse, Redis/Valkey, SQLite and [more](#databases)

## Protect a server

This repository is the open-source part of [Rowsafe](https://rowsafe.sh): the agent, the `rowsafe` CLI, the installer and the MCP server. Everything that touches your data is here, under Apache-2.0.

On your database server (Linux, or [Docker](https://rowsafe.sh/docs/guides/no-account-server#docker)):

```sh
curl -fsSL https://rowsafe.sh | sudo sh
sudo rowsafe status shop                  # protected? backups, the change log, the last restore test
sudo rowsafe mark shop before-migration   # a restore point (a Mark)
sudo rowsafe restore shop --to "10m ago"  # a copy as it was then, next to production; rewind rows brings rows back
sudo rowsafe channels add --type slack --name ops --url https://hooks.slack.com/...   # alerts, and the weekly Pulse
sudo rowsafe upgrade shop --to 18         # a new PostgreSQL major: a test on a copy, a Mark, then the upgrade (undo for 7 days)
```

Every engine above, with nothing sent to Rowsafe: continuous backups to your own bucket (encrypted on the server, with a passphrase only you have), Marks, a weekly restore test, restore to any second (or rewind the whole database, with undo), a second copy, alerts, Pulse with history, logs, security fixes, file backups, standbys and Prometheus metrics. From your laptop or an AI agent, over SSH: `rowsafe add shop ssh://root@db1`. All of it: [Rowsafe on your server](https://rowsafe.sh/docs/guides/no-account-server).

### Windows servers (preview)

PostgreSQL on Windows Server, free and without an account. In a PowerShell opened as Administrator:

```powershell
irm https://rowsafe.sh/install.ps1 | iex
rowsafe status shop    # from a prompt opened as Administrator; mark, backups, proofs, restore work the same
```

The installer checks the release's signature, finds PostgreSQL, asks for its superuser password once (hidden, never stored or sent) to set up Rowsafe's own role, asks for your S3-compatible bucket (keys and passphrase kept on the server with DPAPI), shows the plan, and after your yes runs the agent as the `RowsafeAgent` service, takes the first backup and restore-tests it.

Checked on every change, on a real Windows Server 2025 (x64) with PostgreSQL 17 ([`scripts/test-windows.ps1`](scripts/test-windows.ps1)): the install, continuous backups to an S3-compatible bucket (encrypted on the server), a Mark, the restore test, a copy restored to the Mark with the exact rows, host metrics (CPU, memory, disk), PostgreSQL's log across a rotation, the service coming back after a crash, and an uninstall that leaves nothing behind. Not yet: backups to a folder or Rowsafe Storage, rewind in place and bringing back rows, restarts from Rowsafe, standbys, pooling, file backups, upgrades, self-updates (run the installer again), other engines. Connecting to the dashboard (`-Token rse_...`) isn't tested on Windows yet.

## From your laptop

On a database you can connect to (managed ones too):

```sh
rowsafe add shop postgres://user@host:5432/dbname   # once: checks it connects, saves it on this computer
rowsafe pulse shop                                  # a 0–100 health score and what to fix
rowsafe fix shop                                    # apply a fix, after you confirm
rowsafe insights | top | activity | settings | tune shop
rowsafe schema shop [TABLE…]                        # tables, columns, keys, indexes (used or not): compact for an AI agent
rowsafe explain shop "SELECT …"                     # why a query is slow, and the index that would likely help
rowsafe preview shop 0042.sql                       # check a migration first: locks, rewrites, a verdict
rowsafe mcp shop --allow-writes                     # the same as MCP tools for Claude Code, Codex or Cursor
rowsafe use shop                                    # in a project: then just `rowsafe pulse`
```

Pulse checks cleanup falling behind, bloat, duplicate and unused indexes, stuck sessions, locks, connections, replication slots, transaction ID wraparound and settings. The connection string stays in your config folder, readable only by you; `rowsafe pulse postgres://…` works once without saving, and `rowsafe use shop` makes it a project's database. Through a pooler, everything works but the fixes that run inside the database. Nothing is sent to Rowsafe. `rowsafe help local` has the rest.

MySQL and MariaDB work the same way (`rowsafe add shop mysql://user@host:3306/dbname`), and so do MongoDB (`mongodb://`), Redis and Valkey (`redis://`). MySQL and MariaDB: stuck sessions and locks, long transactions, InnoDB's old row versions, the buffer pool, free space inside tables, unused and duplicate indexes, tables without a primary key and the slow query log, with fixes to end a session, drop an index, turn on the slow log and rebuild a table. Not yet: `schema`, `explain`, `preview`, replication checks, and MariaDB settings changes (they live in its configuration file).

On Windows, download `rowsafe-windows-amd64.exe` (or `-arm64.exe`) from the [latest release](https://github.com/rowsafe/rowsafe/releases/latest); the commands from your laptop work there, fixes included, except MySQL for now.

## Databases

On Linux servers and in Docker:

- PostgreSQL 13–18, MySQL 8.0/8.4, MariaDB 10.6–11.4, MongoDB 6.0–8.0, ClickHouse 24.8–26.8
- Redis 7.0+ and Valkey 7.2+ (standalone servers)
- SQLite (restore to any second needs WAL mode)
- OpenSearch 2.x/3.x (single node; snapshots every 5 minutes: restores go back to a snapshot or a Mark, not to any second)
- Qdrant 1.13+ (single servers; snapshots every 15 minutes, only of the collections that changed: restores go back to a snapshot or a Mark, not to any second)
- Meilisearch 1.12+, Community Edition, on Linux servers (snapshots every 15 minutes when something changed: restores go back to a snapshot or a Mark, not to any second)

Features per database: `protocol.EngineCapabilities`.

## Link it to the dashboard

[The dashboard](https://app.rowsafe.sh) adds every server and database in one place, alerts from outside when a server is down, email, charts, teams and Rowsafe Storage. Free for one server.

```sh
sudo rowsafe login                    # on a server set up above: keeps its backups, Marks and restore tests
rowsafe login                         # on your computer
rowsafe hosts add root@203.0.113.10   # then add more servers: installs the agent over SSH
```

Or install on a new server already linked: `curl -fsSL https://rowsafe.sh | sudo sh -s -- --account`.

**Rewind**: continuous backups, restore to any second.

```sh
rowsafe mark before-drop                  # a named restore point (a Mark)
rowsafe rewind copy app --at "14:04"      # a copy as of 14:04, next to production
rowsafe rewind compare app                # rows missing or changed in production
rowsafe rewind rows app public.orders     # bring the missing rows back
rowsafe rewind database app --at "14:04"  # rewind in place, with undo
```

**Proof**: a weekly automatic restore test (`rowsafe proof app`).

**Pulse**: a 0–100 health score with fixes you apply (`rowsafe pulse`, `rowsafe fix app`), slow queries (`rowsafe top app`), insights and tuning.

**Guard**: `rowsafe mcp`, the Claude Code and Codex plugins and the GitHub Action save a Mark before migrations, destructive SQL and deploys. AI agents act as the person who connected them, right away, with exactly that person's rights, like a CLI token; what that person can't do, Rowsafe refuses and says why. Owners can set a monthly budget for agents (Settings → AI agents). Every agent action is in the audit log.

**Rowsafe Cloud**: PostgreSQL servers Rowsafe runs for you, billed by the hour (never more than the monthly price), with all of the above on from the first minute.

```sh
rowsafe cloud sizes                         # clouds, regions, sizes, prices, what is sold out
rowsafe cloud create shop-db --wait         # the cheapest size free now; only this computer may connect
rowsafe env --on shop-db                    # the app's database and login, DATABASE_URL in .env
rowsafe connect shop-db                     # psql, as a temporary user removed when you quit
rowsafe cloud allow shop-db 203.0.113.4     # let the app's server connect
rowsafe cloud resize shop-db medium         # a Mark first; asks before the restart
rowsafe cloud clone shop-db shop-test --at "10m ago" --delete-after 1d
rowsafe cloud passphrase shop-db --file shop-db-passphrase.txt
rowsafe cloud delete shop-db                # asks you to type the name
```

The first server billed by the hour gives you a link to add a card, once. Database passwords never pass through Rowsafe: `rowsafe env` makes the password on your computer and sends only its SCRAM verifier, and other passwords are made on the database server and encrypted for your terminal. `rowsafe help cloud` has the details.

**The CLI does what the dashboard does**, as the person behind the key and with that person's rights: security (`rowsafe security fix app restrict_access --allow 10.0.0.0/16`), the server's security updates and reboots, alert rules, logs and log forwarding, the maintenance window, standbys, moves, upgrades and more. Every change asks first on a terminal; scripts and AI agents pass `--yes`, and `--json` prints JSON. `rowsafe help all` lists everything.

Full guide: [Quickstart](https://rowsafe.sh/docs/quickstart).

## What's in this repository

| Path | What it is |
|---|---|
| `cmd/rowsafe-agent`, `internal/agent` | The agent: outbound HTTPS only, a fixed set of tasks, no arbitrary commands or SQL. |
| `cmd/rowsafe`, `client` | The CLI. |
| `mcp`, `integrations/` | Guard: the MCP server, Claude Code and Codex plugins, and the GitHub Action (`rowsafe/action`). |
| `collect`, `tune` | Monitoring, and settings recommendations. |
| `pulse`, `local` | The health score and its fixes, and Rowsafe on a connection string (`rowsafe pulse postgres://…`). |
| `protocol` | API types shared by the agent, the CLI and the control plane. |
| `internal/pgbackrest`, `internal/pginspect` | PostgreSQL. |
| `internal/engine` | MySQL/MariaDB, MongoDB, ClickHouse, Redis/Valkey, SQLite, Qdrant, Meilisearch. |
| `scripts/install.sh` | The installer served at `https://rowsafe.sh`. |
| `scripts/cli.sh` | The CLI installer served at `https://rowsafe.sh/cli` (macOS and Linux). |
| `integrations/npm` | The `rowsafe` npm package: downloads the release's CLI for the platform (checked against `SHA256SUMS`) on first run. |
| `release`, `cmd/rowsafe-release` | Release signing and verification. |

## Safety

- **Never restarts or changes production on its own.** Restarts, fixes, rewinds and settings changes run only when a person confirms them, or when an AI agent they connected asks with their rights (audited; Rowsafe saves a Mark first for risky ones).
- **Fixes come from a fixed list** and are re-checked on the server right before they run.
- **Restore tests and copies are isolated** from production and its backups.
- **Your data and secrets stay on your server.** Backups are encrypted before upload; Rowsafe sees table names and counts, not rows.
- **Signed, reproducible releases** with automatic rollback. See [verifying releases](docs/verifying-releases.md).
- **Monitoring is read-only.** `ROWSAFE_COLLECT_QUERY_TEXT=false` keeps query text on your server; `ROWSAFE_MONITORING=false` turns it off.
- **No usage tracking unless you turn it on.** The CLI sends nothing about how you use it by default. `rowsafe telemetry on` sends, after each command, its name (`cloud create`, never its arguments), the CLI version, OS, exit code, a duration range, whether a terminal or an AI agent ran it, whether you're logged in, and a random ID made on this computer. `rowsafe telemetry status` shows exactly what goes out; `rowsafe telemetry off`, `ROWSAFE_TELEMETRY=0` or `DO_NOT_TRACK=1` stop it. The schema is [`protocol/telemetry.go`](protocol/telemetry.go).

## Build

`make build`. Locally built agents never auto-update.

## Contributing and security

[CONTRIBUTING.md](CONTRIBUTING.md) · docs in [rowsafe/docs](https://github.com/rowsafe/docs) · report vulnerabilities through [security advisories](https://github.com/rowsafe/rowsafe/security/advisories/new) ([SECURITY.md](SECURITY.md)).

## License

[Apache License 2.0](LICENSE). Copyright 2026 Adraa Labs.
