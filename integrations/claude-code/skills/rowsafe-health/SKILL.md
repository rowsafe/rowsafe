---
name: rowsafe-health
description: Use when the user asks about the health, performance, backups, restore tests, alerts or settings of a database connected to Rowsafe. Reads database status through Rowsafe's hosted MCP tools after OAuth sign-in.
---

# Database health with Rowsafe

Use the tools from the Rowsafe MCP connection for the organization the user selected at sign-in. A Rowsafe account and a connected database are required. If the connection is missing, ask the user to connect Rowsafe through Claude's MCP connection settings.

## Identify the database

Use the database the user explicitly named. Otherwise call `list_databases` and ask which database they mean when there is more than one plausible match. For a question about the whole organization, start with `fleet_health`. If no database is connected, explain that the user must connect one in the Rowsafe dashboard before health information is available.

## Inspect the relevant evidence

Choose the tools that answer the user's question:

- Overall condition and alerts: `database_health`, `fleet_health`, `list_alerts`.
- Slow queries or blocked sessions: `query_trends`, `live_activity`, `database_metrics`.
- Tables, indexes and capacity: `database_insights`, `recommendations`, `disk_forecast`.
- Configuration and protection: `database_settings`, `security_status`, `updates_status`.
- Backups and recoverability: `safety_check`, `list_backups`, `list_drills`, `rewind_window`.

Report what the returned evidence establishes, including its timestamp and any missing or stale observations. Explain findings in plain language, most consequential first. A successful backup and a successful restore test are separate facts; do not claim one establishes the other.

## Requested fixes

A finding alone does not authorize a change. If the user requests a fix, use the available Rowsafe tool's description and inputs to explain its effect. Confirm a disruptive, destructive or paid operation with the user before calling it. Follow the `rowsafe-safety` workflow for a risky database change.

Use only the changes exposed by the connected MCP tools. If permissions or a tool are missing, explain the limitation and point the user to the Rowsafe dashboard. Follow asynchronous work with the returned task identifier and `get_task`; report success only when the result confirms it.
