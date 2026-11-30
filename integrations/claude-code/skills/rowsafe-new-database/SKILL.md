---
name: rowsafe-new-database
description: Use when the user asks to create or inspect a Rowsafe Cloud database server. Uses the hosted MCP connection to check capacity and prices, create an explicitly approved server, and report its provisioning status.
---

# Rowsafe Cloud database setup

Use the Rowsafe MCP connection authenticated through OAuth. Creating or changing a server requires the appropriate tool permission and organization role. If those tools are unavailable, explain how the user can complete setup in the Rowsafe dashboard.

## Requested server setup

1. **Check existing servers.** Call `list_cloud_servers`. Ask whether to use a suitable existing server before creating another billed resource.
2. **Choose capacity.** For a new server, call `cloud_catalog` and select an available region and size matching the user's requirements. Explain the engine, region, resources, hourly price and monthly cap. Wait for confirmation before creating a paid resource.
3. **Create the approved server.** Use the exposed `create_cloud_server` tool with the approved configuration. Connection allowlists must match addresses the user explicitly supplies; do not broaden access by default. If the result requires checkout, direct the owner to complete payment themselves. If it is refused, report the reason and stop.
4. **Follow provisioning.** Use the returned server identifier with `get_cloud_server` until it reports ready or a failure. Do not describe a payment-pending or provisioning server as ready.
5. **Let the user configure application access.** Direct the user to the server's Databases & users page in the Rowsafe dashboard to create database access and configure their application. This plugin does not collect, generate or store database credentials.

## Later changes

Resizing, deleting, changing connection access or creating a billed copy requires the user's request and confirmation of the affected server, impact and price. Use the applicable exposed MCP tool and follow its result. Deletion may remove data and stop billing; explain retention and recovery limits from the tool's description before asking for confirmation.

Before a risky database change, use the `rowsafe-safety` workflow. For health, backups or restore-test questions, use `rowsafe-health`.
