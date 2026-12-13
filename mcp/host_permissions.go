package mcp

import (
	"context"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

type hostsInput struct {
	PermissionsFor string `json:"permissions_for,omitempty" jsonschema:"Host name or ID. Return that host's agent permissions and dependencies instead of listing the fleet."`
}

// Only expose the diagnostic subset of the report. It can also contain
// owner identities, passkey setup and commands that grant access.
type HostPermissionReport struct {
	Host        string            `json:"host"`
	Online      bool              `json:"online"`
	Reported    bool              `json:"reported"`
	ReportedAt  *time.Time        `json:"reported_at,omitempty"`
	Permissions []AgentPermission `json:"permissions"`
	Guidance    string            `json:"guidance"`
}
type AgentPermission struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
	Needs  string `json:"needs,omitempty"`
}

func (t *tools) hostPermissions(ctx context.Context, ref string) (*sdk.CallToolResult, HostsOutput, error) {
	v, err := t.c.HostPermissions(ctx, ref)
	if err != nil {
		return nil, HostsOutput{}, apiError(err)
	}
	report := &HostPermissionReport{Host: v.Hostname, Online: v.Online, Reported: v.Reported, ReportedAt: v.ReportedAt, Permissions: []AgentPermission{}}
	var b textBuilder
	b.line("Agent permissions on %s", v.Hostname)
	if !v.Reported {
		report.Guidance = "The agent has not reported permissions yet. Check its connection and version with list_hosts before drawing conclusions."
	} else {
		if !v.Online {
			b.line("The agent is offline. These are its last reported permissions.")
		}
		if v.ReportedAt != nil {
			b.line("Reported %s", v.ReportedAt.UTC().Format(time.RFC3339))
		}
		for _, p := range v.Permissions {
			perm := AgentPermission{Name: p.Name, State: p.State, Reason: firstLine(p.Reason, 300), Needs: p.Needs}
			report.Permissions = append(report.Permissions, perm)
			b.line("- %s: %s", perm.Name, perm.State)
			if perm.Reason != "" {
				b.line("  %s", perm.Reason)
			}
			if perm.Needs != "" {
				b.line("  Requires %s", perm.Needs)
			}
		}
		report.Guidance = "These permissions govern the host agent. Your Rowsafe role and this connection's permissions also apply."
		if v.Sidecar {
			report.Guidance += " The server administrator manages agent permissions in the Docker configuration."
		}
	}
	b.line("%s", report.Guidance)
	return text(b), HostsOutput{Hosts: []HostView{}, PermissionReport: report}, nil
}
