package mcp

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/rowsafe/rowsafe/protocol"
	"github.com/rowsafe/rowsafe/tune"
)

// Settings: a read-only view of PostgreSQL's settings and what Rowsafe
// recommends. Settings change through request_change (change_settings,
// revert_settings), the dashboard (Tuning) or rowsafe tune / settings set.

type settingsInput struct {
	Database string `json:"database" jsonschema:"database name or ID"`
	Workload string `json:"workload,omitempty" jsonschema:"what the database serves, for the recommendations: web, analytics or mixed (default: the one saved for the database)"`
}

// SettingsOutput is database_settings' result.
type SettingsOutput struct {
	Database string                    `json:"database"`
	Settings protocol.SettingsOverview `json:"settings"`
}

func (t *tools) addSettingsTools(s *sdk.Server) {
	sdk.AddTool(s, &sdk.Tool{
		Name: "database_settings",
		Description: "The database server's settings that matter (memory, connections, change log and checkpoints, maintenance, planner, timeouts, logging, query statistics), each with a plain explanation, its value and default, where it is set and whether changing it needs a restart; " +
			"the server's memory, CPUs and disk type; settings waiting for a restart; Rowsafe's recommendations for the server (for PostgreSQL PGTune-style: shared_buffers about 25% of memory, work_mem from memory and connections, SSD costs, ...) with the reason for each; and the latest changes made through Rowsafe. " +
			t.scopedText(
				"Read-only. Settings required for continuous backup are managed by Rowsafe. The dashboard shows which settings can be changed under Tuning.",
				"When an engine's settings aren't available yet, it says so. Read-only. The settings continuous backup needs (PostgreSQL's archive_mode, archive_command, archive_timeout; MySQL's binary log) are managed by Rowsafe. Settings are changed by a person with Tuning in the Rowsafe dashboard or `rowsafe tune NAME`, or by you with request_change (change_settings, revert_settings) once they agree; Rowsafe saves a Mark first and can undo a change.",
			),
		Annotations: readOnly("Database settings"),
		InputSchema: inputSchema[settingsInput](func(p map[string]*jsonschema.Schema) {
			p["workload"].Enum = []any{protocol.WorkloadWeb, protocol.WorkloadAnalytics, protocol.WorkloadMixed}
		}),
	}, t.databaseSettings)
}

func (t *tools) databaseSettings(ctx context.Context, _ *sdk.CallToolRequest, in settingsInput) (*sdk.CallToolResult, SettingsOutput, error) {
	ov, err := t.c.Settings(ctx, in.Database, in.Workload, "")
	if err != nil {
		return nil, SettingsOutput{}, apiError(err)
	}
	if ov.Settings == nil {
		ov.Settings = []protocol.SettingView{}
	}
	if ov.Other == nil {
		ov.Other = []protocol.SettingView{}
	}
	if ov.Recommendations == nil {
		ov.Recommendations = []protocol.SettingRecommendation{}
	}
	if ov.PendingRestart == nil {
		ov.PendingRestart = []string{}
	}
	if ov.Changes == nil {
		ov.Changes = []protocol.SettingsChange{}
	}
	var b textBuilder
	if !ov.Available {
		b.line("%s", ov.Reason)
		return text(b), SettingsOutput{Database: in.Database, Settings: ov}, nil
	}
	var host []string
	if ov.Host.MemoryBytes > 0 {
		host = append(host, tune.HumanBytes(ov.Host.MemoryBytes)+" memory")
	}
	if ov.Host.CPUs > 0 {
		host = append(host, fmt.Sprintf("%d CPUs", ov.Host.CPUs))
	}
	if ov.Host.Disk != "" {
		host = append(host, strings.ToUpper(ov.Host.Disk))
	}
	b.line("Settings of %s (%s; workload: %s).", in.Database, strings.Join(host, ", "), ov.Workload)
	for _, cat := range tune.Categories {
		first := true
		for _, s := range ov.Settings {
			if s.Category != cat.ID {
				continue
			}
			if first {
				b.line("")
				b.line("%s:", cat.Title)
				first = false
			}
			note := ""
			switch {
			case s.Locked:
				note = " [managed by Rowsafe]"
			case s.Apply == "restart":
				note = " [restart]"
			}
			if s.PendingRestart {
				note += " [" + s.PendingValue + " after a restart]"
			}
			b.line("- %s = %s (default %s, set in %s)%s", s.Name, s.Value, s.Default, s.Source, note)
		}
	}
	if len(ov.PendingRestart) > 0 {
		b.line("")
		b.line("Waiting for a restart of the database server: %s. The user restarts it when it suits them (from the dashboard or with `rowsafe restart` where Rowsafe can restart it, otherwise on the server; or request_change restart once they agree).", strings.Join(ov.PendingRestart, ", "))
	}
	if len(ov.Recommendations) > 0 {
		b.line("")
		b.line("Recommended for this server (the user applies them with Tuning in the dashboard or `rowsafe tune %s`, or you do with request_change change_settings once they agree):", in.Database)
		for _, r := range ov.Recommendations {
			opt := ""
			if r.Optional {
				opt = " (optional)"
			}
			if r.Restart {
				opt += " (needs a restart)"
			}
			b.line("- %s: %s -> %s%s. %s", r.Name, r.Current, r.Display, opt, r.Why)
		}
	} else {
		b.line("")
		b.line("No recommendations: the settings suit this server.")
	}
	return text(b), SettingsOutput{Database: in.Database, Settings: ov}, nil
}
