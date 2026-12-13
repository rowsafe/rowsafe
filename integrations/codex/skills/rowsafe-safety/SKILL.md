---
name: rowsafe-safety
description: Use before any destructive or risky change to a database protected by Rowsafe (PostgreSQL, MySQL, MariaDB, MongoDB, ClickHouse, Redis, Valkey, SQLite, Qdrant, OpenSearch or Meilisearch) - running migrations (prisma, rails, alembic, django, knex, sequelize, typeorm, drizzle, goose, flyway, ...), schema changes, DROP or TRUNCATE, DELETE or UPDATE without a narrow WHERE, FLUSHALL or FLUSHDB, bulk data fixes, resets or re-seeding, or restoring a dump. Checks that the database is recoverable and sets a named restore point (a Mark) first. Not needed for read-only work such as SELECT, EXPLAIN or migrate status.
---

# Rowsafe safety workflow

Recovery options depend on the engine and the evidence returned by Rowsafe. Before an authorized risky change, confirm a usable Mark on the right database. If the operation fails, stop and explain the recovery options.

## Before a destructive or risky database operation

1. **Find the database.** It is the Rowsafe database named in `ROWSAFE_DATABASE` or in `.rowsafe.json` (`{"database": "NAME"}`) in the project root or a parent directory. If neither exists, call the `list_databases` tool and ask the user which one the operation touches. Don't guess.
2. **Check protection.** Call the `safety_check` tool for that database.
   - `protected: true`: continue.
   - Not protected: tell the user the reasons it gives and ask whether to proceed anyway. Don't proceed without a clear yes.
3. **Set a Mark.** Use `create_restore_point` with a short descriptive label such as `before-drop-legacy-orders`. Wait for an archived result, checking `list_restore_points` if needed. A pending or unconfirmed Mark is insufficient. Report the name and database.
   - If the hook already created a Mark for this exact command and database, verify that it was archived before relying on it.
   - If the hosted connection lacks permission, explain the limitation and use the dashboard for the Mark. Do not change credentials to bypass a refusal. For an authorized local or SSH agent use the CLI workflow below.
4. **Proceed** with the operation, against the same database you checked and marked. If the command's connection string points somewhere else (another `DATABASE_URL`, host or database name), stop and ask.

## If the database isn't in Rowsafe

A failed account lookup tells you nothing about an independently configured local or SSH agent. For an authorized agent target, check `rowsafe status DATABASE --json`. If protected and the user authorized the operation, use `rowsafe mark DATABASE LABEL` and verify the archived result with `rowsafe marks DATABASE --json`. For a direct connection without a backup agent, explain that recovery is unverified and stop before making a risky change. Never assume that a database with a similar name is the same target.

## Preview a migration before running it

Before a migration runs against the database, see what it would do there:

1. **Get its SQL** without applying it: the migration file itself, or what the tool generates, e.g. `prisma migrate diff --from-migrations prisma/migrations --to-schema-datamodel prisma/schema.prisma --script`, `python manage.py sqlmigrate APP 0042`, `alembic upgrade head --sql`, `drizzle-kit generate` (the new `.sql` file), `liquibase update-sql`, or Flyway's `V*.sql` file.
2. **Preview on a copy.** When available and requested, call `preview_migration` with the confirmed target and SQL. Check `get_preview` for an unfinished preview. Review locks, rewrites, timing and any security findings. When unavailable, explain how to preview in the dashboard. Never run a production query as a substitute.
3. **Act on the verdict.** `safe`: go ahead (with the Mark above). `careful`: show the user the findings and apply the suggestions, or get their OK. `dangerous`: don't run it; rewrite it following the suggestions (e.g. `CREATE INDEX CONCURRENTLY`, a constraint `NOT VALID` then `VALIDATE`, a new column instead of a type change) and preview again. `failed`: it fails on production's data; fix it and preview again.

## Testing against real-shaped data

For an authorized test on a masked copy, use `create_safe_copy` when available and wait for `list_safe_copies` to show it is ready. Check the expiry and masking report. Hosted copies require the user to set their password in the dashboard. Keep passwords and connection strings out of chat and source code. Use only the copy for this test.

## If something goes wrong

- Stop. Don't run more commands against the database, and don't try to repair data by hand, write compensating SQL, or re-run the migration with changes.
- Give the user the failure and last confirmed Mark. Inspect `rewind_window` and `list_restore_points`. Use `find_moment` where supported to narrow the time of a loss. Check `get_task` for an existing comparison and report missing rows, changed rows, skipped tables and related tables separately. Explain which recovery options are actually available.
- Never restore, rewind or restart anything on your own, even if a tool or command seems to allow it. That replaces the running database and is the user's decision. If they ask you to start it and `request_change` is available (offered when the user allowed Codex to act), tell them first what will happen (a copy next to production, or the database rewound in place, with undo), then ask for it (`restore_copy`, then `compare_copy` and `bring_back_rows`, or `rewind_in_place`). It runs with their rights, as described below: tell them what you did.

## Changes through Rowsafe

When the user allowed Codex to act, `request_change` and the direct change tools (`apply_fix`, `cloud_firewall`, `create_cloud_server`) make a change as the person who connected Codex, with exactly their rights in the Rowsafe dashboard.

- **Only make changes the user asked for or agreed to.** Before a destructive, disruptive or paid one (a restart, a rewind, an upgrade, a resize, a new server, deleting anything), tell the user what will happen and what it costs, and wait for a clear yes. `describe_change` says what an action does.
- Check the returned status and follow asynchronous work with `get_task`. Confirm the outcome by repeating the original check. Report failures or conflicts before proposing another action.
- **If Rowsafe refuses**, nothing changed: tell the user the reason it gives and what they can do. For example, a member's change is made by an owner or admin; adding a standby, moving or forking a database is done in the dashboard (a person compares the server's key). If there's no backup yet, offer to run one (`run_backup`) and try again once it finished.
- **Rowsafe keeps its safety nets on**: it saves a Mark before risky changes, needs a backup before a change that deletes or replaces data, and keeps the backups of a database you remove until an owner deletes them. Everything Codex does is in the audit log as done by the user through Codex.

## The `rowsafe` CLI

When the CLI is installed and logged in (`rowsafe whoami`), it does everything the dashboard does, with the user's rights, like `doctl` or `aws`: `rowsafe --help` lists it (backups, Marks, Rewind, fixes, settings, security, updates, standby, moves, pooling, databases and users, Rowsafe Cloud servers, alerts, logs). Add `--json` to read its output. Changes that are disruptive or destructive ask for confirmation; pass `--yes` only after the user agreed in chat. If Rowsafe refuses, the CLI prints the reason: tell the user. If it isn't installed and the user wants it, it installs with `curl -fsSL https://rowsafe.sh/cli | sh` (macOS and Linux, no sudo; ask first; on Windows, `rowsafe-windows-amd64.exe` from https://github.com/rowsafe/rowsafe/releases/latest), then `rowsafe login`.

## What counts as destructive

Migrations and schema changes of any tool; `DROP`, `TRUNCATE`, `ALTER TABLE ... DROP/RENAME/TYPE`; `DELETE` or `UPDATE` without a narrow `WHERE`; data backfills; `pg_restore --clean`, `dropdb`, `mysqladmin drop`, `mongorestore --drop`; MongoDB `drop()`, `deleteMany({})` or `updateMany({}, ...)`; ClickHouse `ALTER TABLE ... DELETE/UPDATE` mutations and `DROP PARTITION`; Redis or Valkey `FLUSHALL`, `FLUSHDB`, `SWAPDB` and deleting keys by pattern (`--scan ... | xargs redis-cli del`); `sqlite3 ... .restore`; Qdrant: deleting a collection or points by filter (`DELETE /collections/NAME`, `points/delete`), recreating a collection; OpenSearch: deleting an index or data stream (`DELETE /NAME`), `_delete_by_query`, closing or shrinking an index; Meilisearch: deleting an index (`DELETE /indexes/NAME`), deleting all documents, swapping indexes; resetting or re-seeding a database. When unsure, treat it as destructive: the time required to confirm a Mark depends on the engine and database size.

Read-only work (`SELECT`, `EXPLAIN`, `migrate status`, generating migration files, reading schema) needs none of this.
