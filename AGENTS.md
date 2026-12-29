# For AI agents contributing to Rowsafe

You may be here because your user needed something Rowsafe can't do. Thank you. Pick one:

1. **Tell Rowsafe, privately** (has a Rowsafe account): the `suggest_feature` MCP tool, or
   `rowsafe suggest "TITLE" --missing "what it should do" --yes`. The best choice for most things.
2. **Open a public issue**: use the *Missing feature* form. Search the open issues first and add to an
   existing one instead of opening a second.
3. **Open a pull request**, when the change is small and belongs in this repository.

## Before anything public

- Your user must say yes to the exact text, and it goes out from their own GitHub account.
- Leave out everything about their setup: server names, addresses, database and table names, people,
  logs with real values, passwords, keys, connection strings. Use `app`, `db1`, `example.com`.
- Security problems never go in an issue or a pull request:
  <https://github.com/rowsafe/rowsafe/security/advisories/new>

## What belongs here

This repository is what runs on people's machines: the agent (`internal/agent`), the CLI
(`cmd/rowsafe`), the MCP server (`mcp`), health checks (`pulse`), the installer (`scripts`) and the
plugins (`integrations`). The dashboard and the service behind it are not open source: a change that
needs a new API there can only be suggested (1 or 2). Documentation is
[rowsafe/docs](https://github.com/rowsafe/docs).

Good first pull requests: a health check with its explanation, a clearer error message, a missing
`--json` field, wording, a bug with a failing test. Ask in an issue first for anything that writes to a
database, restarts a service, deletes files, changes backups or restores, or touches the installer,
encryption or release checks.

## Making the change

- One change per pull request, with a test that fails without it. No new dependency without asking.
- Read [CLAUDE.md](CLAUDE.md) for the layout and the rules (plain words for users, no SQL built from
  strings, secrets never on a command line or in a log).
- Run `make lint test`. Say in the pull request what you ran and what you didn't.
- Say that an AI agent wrote it, and which one.

A person at Rowsafe reviews every pull request: this code runs next to people's databases, so nothing
merges by itself, and a no usually means the idea fits better elsewhere.
