package mcp

import (
	"context"
	"errors"

	"github.com/google/jsonschema-go/jsonschema"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/rowsafe/rowsafe/protocol"
)

// suggest_feature: an agent that needed something Rowsafe can't do tells
// the people who make it, once its user agreed. The text goes to Rowsafe
// only, never to a public page: an agent can't be relied on to keep a
// customer's names out of a public issue.

type SuggestFeatureInput struct {
	Title      string `json:"title" jsonschema:"the missing feature in a few words, e.g. Restore a server's folders on another server"`
	Missing    string `json:"missing" jsonschema:"what Rowsafe should do, and what happened when you tried"`
	Goal       string `json:"goal,omitempty" jsonschema:"what you were trying to get done for the user"`
	Workaround string `json:"workaround,omitempty" jsonschema:"what you did instead, if anything"`
	Area       string `json:"area,omitempty" jsonschema:"the part of Rowsafe it belongs to"`
	Engine     string `json:"engine,omitempty" jsonschema:"the database engine it is about, if one, e.g. postgresql"`
	UserAgreed bool   `json:"user_agreed" jsonschema:"true only after you showed the user this text and they agreed to send it to Rowsafe"`
}

type SuggestFeatureOutput struct {
	protocol.SuggestionReceipt
	// ContributingURL is how to add it to the open source part.
	ContributingURL string `json:"contributing_url"`
}

func (t *tools) addSuggestTool(s *sdk.Server) {
	sdk.AddTool(s, &sdk.Tool{
		Name: "suggest_feature",
		Description: "Tell the people who make Rowsafe about a feature you needed and it doesn't have. Use it when a task got stuck because no tool, setting or " +
			"document covers it (check the other tools and describe_change first), not for a failed task, a refused permission or a plan limit. " +
			"Show the user the exact text and get their OK first. Leave out passwords, keys, connection strings, customer data, and the names of servers, databases, " +
			"tables and people. It goes privately to Rowsafe, not to a public page. The answer says whether it is already known, planned or done.",
		Annotations: writes("Suggest a missing feature", false, true),
		InputSchema: inputSchema[SuggestFeatureInput](func(p map[string]*jsonschema.Schema) {
			for _, a := range protocol.SuggestionAreas {
				p["area"].Enum = append(p["area"].Enum, a)
			}
		}),
	}, t.suggestFeature)
}

func (t *tools) suggestFeature(ctx context.Context, _ *sdk.CallToolRequest, in SuggestFeatureInput) (*sdk.CallToolResult, SuggestFeatureOutput, error) {
	if !in.UserAgreed {
		return nil, SuggestFeatureOutput{}, errors.New("nothing was sent: show the user the text, and call this again with user_agreed true once they agree")
	}
	sg := protocol.Suggestion{Title: in.Title, Missing: in.Missing, Goal: in.Goal, Workaround: in.Workaround, Area: in.Area, Engine: in.Engine}
	sg.Clean()
	if err := sg.Validate(); err != nil {
		return nil, SuggestFeatureOutput{}, err
	}
	r, err := t.c.Suggest(ctx, sg)
	if err != nil {
		return nil, SuggestFeatureOutput{}, apiError(err)
	}
	out := SuggestFeatureOutput{SuggestionReceipt: r, ContributingURL: protocol.ContributingURL}
	var b textBuilder
	b.line("Sent to Rowsafe (%s). Tell the user.", r.ID)
	switch {
	case r.Status == protocol.SuggestionShipped:
		b.line("Rowsafe has this now: a newer version or another tool may already do it.")
	case r.Status == protocol.SuggestionPlanned:
		b.line("It was known already, and it is planned.")
	case r.Status == protocol.SuggestionDeclined:
		b.line("It was known already, and Rowsafe doesn't plan to do it.")
	case r.Known:
		b.line("Others asked for it too.")
	}
	if r.Note != "" {
		b.line("Rowsafe's answer: %s", r.Note)
	}
	if r.IssueURL != "" {
		b.line("The public issue: %s", r.IssueURL)
	}
	if r.Status != protocol.SuggestionShipped && r.Status != protocol.SuggestionDeclined {
		b.line("The agent, the CLI and this MCP server are open source. If the change is small and belongs there, you may offer the user to write it: "+
			"a public pull request from their own GitHub account, only if they say yes. How: %s", protocol.ContributingURL)
	}
	return text(b), out, nil
}

// suggestHint ends a "Rowsafe can't do this" answer where the connection
// can say so to Rowsafe.
func (t *tools) suggestHint() string {
	if !t.opts.AllowWrites {
		return ""
	}
	return " If the user needs it, offer to tell Rowsafe with suggest_feature."
}
