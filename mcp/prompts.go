package mcp

import (
	"context"
	"strings"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

const triagePrompt = `Triage my Rowsafe fleet.

1. Call fleet_health. If it reports no critical or warning problems, say so in one or two sentences and stop.
2. For each critical problem, then each warning: read the evidence before concluding. Use get_task on the task_id it names (the log tail shows the backup tool's or the database's own error), and get_database for context (list_alerts, live_activity and disk_forecast when they help).
3. Report, worst first: what is wrong, what it puts at risk (e.g. point-in-time recovery stopped, no proven restore), the likely cause from the evidence, and the exact next step (the command or tool fleet_health gave, adjusted to what you found). When database_health lists a fix Rowsafe can apply, the next step is that fix (Apply fix in the dashboard, Pulse, Health); don't give me SQL to run instead.
4. Don't change anything during triage: no write tools (backups, restore tests, verification) and no request_change. Offer them, and run one only after I say yes. Rowsafe never restarts a database or applies a fix on its own, and neither do you: restarts, health fixes and recovery happen only after I agree, when I click them in the dashboard or you make them with request_change. After a restart, Rowsafe verifies by itself. If data was lost or damaged, the next step is Rewind (restore a copy, bring the missing rows back, or rewind the whole database); rewind_window shows how far back it goes. Don't restore anything unless I ask for it.`

const pulseFixPrompt = `Fix what Pulse found on DATABASE.

1. Call database_health for DATABASE (and recommendations for what it suggests beyond health). List the findings that have a fix Rowsafe can apply, worst first: for each, what is wrong, what the fix does, whether it is disruptive, and its finding_id and fix_id. Leave out fixes that aren't available right now (say why).
2. Ask me which ones to apply. Don't ask for any I didn't pick.
3. For each one I pick, call request_change with action apply_fix, database DATABASE, params {"finding_id": ..., "fix_id": ...} (plus "confirm": the database's name when the fix asks for one) and a one-sentence reason in my words. It runs right away as me; if Rowsafe refuses one, tell me why.
4. Follow each with get_task and tell me how each went; if one was refused or failed, say so and stop there. Finally call database_health again and tell me the new score.`

const getStartedPrompt = `Help me connect my first database to Rowsafe.

1. Call get_started. If something is connected already, tell me what (fleet_health shows how it is doing) and ask whether I want to add another.
2. Ask me where the database is: a server I run, a new server I don't have yet, or another provider. One question, in plain words.
3. Walk me through the matching way from get_started, one step at a time. For my own server, give me the one command to run on it as root and tell me to approve the code it shows in my browser; never ask me for a password, key or connection string here.
4. For a new Rowsafe Cloud server, tell me the size, the region and the price (and the free trial, when get_started shows one) and get my OK before creating anything.
5. When I say it's done, check fleet_health and tell me what Rowsafe sees.`

func addPrompts(s *sdk.Server, allowWrites bool) {
	s.AddPrompt(&sdk.Prompt{
		Name:        "get_started",
		Title:       "Connect my first database",
		Description: "Connect a database to Rowsafe: a server you run (approved in your browser), a new Rowsafe Cloud server, or one from another provider.",
	}, func(context.Context, *sdk.GetPromptRequest) (*sdk.GetPromptResult, error) {
		return &sdk.GetPromptResult{
			Description: "Connect a first database",
			Messages:    []*sdk.PromptMessage{{Role: "user", Content: &sdk.TextContent{Text: getStartedPrompt}}},
		}, nil
	})
	triage, fix := triagePrompt, pulseFixPrompt
	fixDescription := "List a database's findings Rowsafe can fix, let the user pick, and apply the ones they choose (needs request_change)."
	fixTitle := "Fix what Pulse found"
	if !allowWrites {
		triage = `Start with fleet_health. Report critical problems first, then warnings. For a failed task read get_task and check get_database for context. For backup or recovery issues compare list_backups and list_drills. Check list_hosts for agent permission blockers. Give the most useful next step in the Rowsafe dashboard and say how to verify it. Distinguish missing history from a failed check. Do not make changes.`
		fixTitle = "Review what Pulse found"
		fixDescription = "Explain available fixes and show where to apply them in the Rowsafe dashboard."
		fix = `Review database_health and recommendations for DATABASE. Explain each available fix, its impact and whether it is disruptive. Show me where to apply it in the Rowsafe dashboard. Do not make changes.`
	}
	s.AddPrompt(&sdk.Prompt{
		Name:        "incident_triage",
		Title:       "Triage Rowsafe problems",
		Description: "Check the whole fleet, read the evidence for each problem, and propose next steps without changing anything.",
	}, func(context.Context, *sdk.GetPromptRequest) (*sdk.GetPromptResult, error) {
		return &sdk.GetPromptResult{
			Description: "Rowsafe incident triage",
			Messages:    []*sdk.PromptMessage{{Role: "user", Content: &sdk.TextContent{Text: triage}}},
		}, nil
	})
	s.AddPrompt(&sdk.Prompt{
		Name:        "fix_what_pulse_found",
		Title:       fixTitle,
		Description: fixDescription,
		Arguments:   []*sdk.PromptArgument{{Name: "database", Description: "the database's name", Required: true}},
	}, func(_ context.Context, req *sdk.GetPromptRequest) (*sdk.GetPromptResult, error) {
		db := ""
		if req != nil && req.Params != nil {
			db = strings.TrimSpace(req.Params.Arguments["database"])
		}
		if db == "" {
			db = "the database I name (ask me which one; list_databases shows them)"
		}
		return &sdk.GetPromptResult{
			Description: fixTitle,
			Messages:    []*sdk.PromptMessage{{Role: "user", Content: &sdk.TextContent{Text: strings.ReplaceAll(fix, "DATABASE", db)}}},
		}, nil
	})
}
