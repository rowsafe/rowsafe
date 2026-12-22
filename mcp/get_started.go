package mcp

import (
	"context"
	"net/http"
	"strings"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/rowsafe/rowsafe/client"
	"github.com/rowsafe/rowsafe/protocol"
)

// get_started: how to connect a first (or another) database, for someone
// who connected an AI assistant before connecting anything to Rowsafe.
// Read-only, and nothing in it is a secret: the installer's --account mode
// connects the server through a code the person approves in the browser.

// InstallCommand connects a server the person runs to their Rowsafe account.
const InstallCommand = "curl -fsSL https://rowsafe.sh | sudo sh -s -- --account"

// GetStartedOutput is get_started's structured result.
type GetStartedOutput struct {
	// Connected: the organization has a server, a database or a Rowsafe
	// Cloud server already.
	Connected    bool `json:"connected"`
	Hosts        int  `json:"hosts"`
	Databases    int  `json:"databases"`
	CloudServers int  `json:"cloud_servers"`
	// OwnServer connects a server the person already runs.
	OwnServer GetStartedOwnServer `json:"own_server"`
	// RowsafeCloud creates a new database server (nil when this control
	// plane doesn't offer Rowsafe Cloud).
	RowsafeCloud *GetStartedCloud `json:"rowsafe_cloud,omitempty"`
	// MoveInURL moves a database from another provider in.
	MoveInURL string `json:"move_in_url"`
}

type GetStartedOwnServer struct {
	Command string `json:"command" jsonschema:"run on the database's server, as root"`
	URL     string `json:"url" jsonschema:"the same steps in the dashboard"`
}

type GetStartedCloud struct {
	URL string `json:"url" jsonschema:"create it in the dashboard"`
	// CanCreate: this connection may call create_cloud_server.
	CanCreate bool               `json:"can_create"`
	Trial     *client.CloudTrial `json:"trial,omitempty"`
}

func (t *tools) addGetStartedTool(s *sdk.Server) {
	sdk.AddTool(s, &sdk.Tool{
		Name: "get_started",
		Description: "How to connect a first (or another) database to Rowsafe: the one command that connects a server the user already runs " +
			"(approved in their browser; no password or key in the chat), a new Rowsafe Cloud server (with its free trial when the team still has one), " +
			"or moving a database in from another provider. Use it when the organization has nothing connected yet, or the user asks how to add a database. Read-only.",
		Annotations: readOnly("Connect a database"),
	}, t.getStarted)
}

func (t *tools) appURL() string {
	if u := strings.TrimRight(t.opts.AppURL, "/"); u != "" {
		return u
	}
	return protocol.DefaultAppURL
}

func (t *tools) getStarted(ctx context.Context, _ *sdk.CallToolRequest, _ noInput) (*sdk.CallToolResult, GetStartedOutput, error) {
	o, err := t.c.Org(ctx)
	if err != nil {
		return nil, GetStartedOutput{}, apiError(err)
	}
	app := t.appURL()
	out := GetStartedOutput{
		Hosts: o.Usage.Hosts, Databases: o.Usage.Databases,
		OwnServer: GetStartedOwnServer{Command: InstallCommand, URL: app + "/onboarding"},
		MoveInURL: app + "/move-in/new",
	}
	if servers, err := t.c.CloudServerList(ctx); err == nil {
		out.CloudServers = len(servers)
	}
	cat, err := t.c.CloudCatalog(ctx)
	switch {
	case err == nil:
		out.RowsafeCloud = &GetStartedCloud{URL: app + "/cloud/new", CanCreate: t.opts.AllowWrites}
		if cat.Trial != nil && cat.Trial.Eligible {
			out.RowsafeCloud.Trial = cat.Trial
		}
	case isStatus(err, http.StatusNotFound): // no Rowsafe Cloud here
	default:
		// The catalog is a nice-to-have here: still offer the dashboard page.
		out.RowsafeCloud = &GetStartedCloud{URL: app + "/cloud/new", CanCreate: t.opts.AllowWrites}
	}
	out.Connected = out.Hosts > 0 || out.Databases > 0 || out.CloudServers > 0

	var b textBuilder
	if out.Connected {
		b.line("Already connected: %d server(s), %d database(s), %d Rowsafe Cloud server(s). fleet_health shows how they are doing. To add another database:", out.Hosts, out.Databases, out.CloudServers)
	} else {
		b.line("Nothing is connected to this Rowsafe organization yet, so there is nothing to check. Help the user connect a first database: ask which of these fits, then walk them through it in plain words.")
	}
	b.line("")
	b.line("1. A server they already run (VPS, bare metal or a Docker host) with the database on it. On that server, as root, they run:")
	b.line("   %s", InstallCommand)
	b.line("   It finds the databases there, shows a short code and a link to approve it in their browser, and asks before changing anything. No password or key goes through this chat. The same steps in the dashboard: %s", out.OwnServer.URL)
	if c := out.RowsafeCloud; c != nil {
		b.line("2. A new database server in Rowsafe Cloud, with backups and the weekly restore test from the start.")
		if tr := c.Trial; tr != nil {
			b.line("   Free for %d days on %s (%s), once per team; a card is needed, and if they keep it, it costs at most %s a month after, billed by the hour.", tr.Days, tr.SizeName, tr.Cloud, money(tr.PriceCents, tr.Currency))
		}
		if c.CanCreate {
			b.line("   If they want one: cloud_catalog for regions, sizes and prices; tell them the size and its price and get their OK; then create_cloud_server (an owner without pay as you go gets a checkout link to give them). Or they create it at %s", c.URL)
		} else {
			b.line("   They create it at %s", c.URL)
		}
	}
	b.line("%d. A database at another provider (for example a managed database service): Rowsafe moves it in, to Rowsafe Cloud or their own server: %s", map[bool]int{true: 3, false: 2}[out.RowsafeCloud != nil], out.MoveInURL)
	if !out.Connected {
		b.line("")
		b.line("Once it is connected, fleet_health shows it.")
	}
	return text(b), out, nil
}
