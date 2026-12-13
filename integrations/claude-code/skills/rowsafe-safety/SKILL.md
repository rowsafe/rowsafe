---
name: rowsafe-safety
description: Use when the user plans a migration, schema change, bulk data update, deletion or recovery on a database connected to Rowsafe. Checks recovery protection and saves a named restore point through Rowsafe's hosted MCP tools before the authorized operation.
---

# Rowsafe safety workflow

Use the Rowsafe MCP connection and the organization the user selected through OAuth. This workflow checks and prepares recovery for an operation the user has requested; it does not authorize or execute that operation by itself.

## Before a risky change

1. **Identify the database.** Use the database the user named, or call `list_databases` and ask which one the operation affects. Do not guess the target.
2. **Check recovery protection.** Call `safety_check`. If it reports that the database is not protected, explain the reasons and stop before the risky change. The user can address the missing protection in Rowsafe or explicitly decide how to proceed with that risk.
3. **Save a restore point.** When `create_restore_point` is available, use a descriptive name such as `before-remove-legacy-orders`. Check the returned status and, if necessary, `list_restore_points` until the point is confirmed as archived. If the tool is missing or the point is not confirmed, explain that recovery has not been established; ask the user to create and verify a Mark in the dashboard.
4. **Report readiness.** Give the restore point's name and the relevant protection status. The original operation still needs its own authorization and execution path; do not claim that it has run.

If the database is not connected to Rowsafe, say that Rowsafe cannot establish its recovery protection. Ask the user to connect it through the dashboard before using this workflow.

## Preview a migration

When the user supplies migration SQL and asks to assess it, call `preview_migration` if the connected tool is available. It evaluates the migration on a restored copy. Follow an unfinished preview with `get_preview`.

- **Safe:** report the findings; a preview does not replace a confirmed restore point or authorization to run the migration.
- **Careful:** explain the warnings and proposed changes before proceeding.
- **Dangerous or failed:** stop, explain the findings, and review a corrected migration before another attempt.

If preview is unavailable, explain the limitation and direct the user to the Rowsafe dashboard. Do not substitute a production query for a preview.

## Changes through Rowsafe

For a change the user requested, inspect the available tool definition and use `describe_change` when applicable. Explain the target, impact, downtime and cost before a destructive, disruptive or paid change, and wait for a clear confirmation. Call only operations exposed by the connected MCP tools. Rowsafe enforces the user's current organization role and safety checks.

If Rowsafe refuses the request, report its reason and do not retry with broader access or a different target. If the result queues a task, follow it with `get_task` before claiming completion.

## If something goes wrong

Stop further changes and explain the failure. Use `find_moment` when supported to narrow the time of a loss. For a restored copy, inspect its status and follow its task ID with `get_task`. For a comparison, report missing and changed row counts, related tables and any tables skipped or omitted. A skipped comparison leaves the difference unknown. After an authorized recovery, check the result for conflicts and rollback before reporting success. Show the available restore points or recovery window using `list_restore_points` or `rewind_window`. Let the user decide the recovery method. A rewind can replace current data; explain that consequence and obtain explicit confirmation before any recovery tool call. If the necessary tool is unavailable, the user can perform recovery in the Rowsafe dashboard.
