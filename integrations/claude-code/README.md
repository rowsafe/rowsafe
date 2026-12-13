# Rowsafe for Claude

Check the health and recoverability of databases connected to Rowsafe, and save a named restore point before an authorized risky change. The plugin uses Rowsafe's hosted MCP server at `https://api.rowsafe.sh/mcp` and signs in through Rowsafe OAuth.

## Connect

Install the Rowsafe plugin from the directory or, in Claude Code 2.1.275 or later, run:

```text
/plugin install rowsafe --marketplace rowsafe/rowsafe
```

Open `/mcp` and choose Rowsafe to sign in. Choose your organization and the permissions you want to grant in the Rowsafe consent screen.

A Rowsafe account and a connected database are required for database health, backups and restore points. Read access exposes health, backup, alert and server information. The optional Marks permission adds restore points. The optional act permission enables the changes supported by the server, subject to your current organization role.

## Skills

- **rowsafe-health:** inspect connected databases, explain slow queries and alerts, and report backup and restore-test status using Rowsafe's MCP tools.
- **rowsafe-safety:** identify the database, check recovery protection, save a restore point, and optionally preview a user-supplied migration through MCP before the user proceeds.
- **rowsafe-new-database:** inspect existing Cloud servers or help create one when requested, after confirming the region, size and price. Database credentials are created and configured by the user in the Rowsafe dashboard and their application's settings.

This package authenticates through the hosted sign-in flow. It does not include a local executable or command hook, and it does not discover or handle credentials on the user's computer. When a tool is unavailable, use the Rowsafe dashboard or reconnect with the intended permissions.

## Changes and recovery

Claude may only make changes you request or agree to. Before a disruptive, destructive or paid change, it explains the affected resource, impact and cost and waits for your confirmation. Rowsafe checks your organization role and applies its backup and recovery safeguards. Successful changes appear in the audit log.

A safety check or restore point does not itself execute a migration. If a change fails, stop and inspect its result before deciding on recovery. Restore points and backups do not guarantee recovery unless Rowsafe reports that they are usable.

[Connection guide](https://rowsafe.sh/docs/guides/connect-ai-apps) · [Support](https://rowsafe.sh/contact) · [Privacy](https://rowsafe.sh/legal/privacy)

## Questions to try

- Which databases have a recent backup but no passing restore test?
- Why did the last backup fail, and has a retry succeeded?
- Is this slowdown caused by blocked sessions or a query regression?
- Can the agent on this host restart the database? What is blocking it?
- Compare the recovery copy with production. Which tables were skipped?

The last question uses an existing comparison when available. Starting a new recovery operation requires the appropriate access and authorization.
