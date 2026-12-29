package client

import (
	"context"
	"net/http"

	"github.com/rowsafe/rowsafe/protocol"
)

// Suggest tells Rowsafe about something it can't do yet
// (protocol/suggestion.go).
func (c *Client) Suggest(ctx context.Context, s protocol.Suggestion) (out protocol.SuggestionReceipt, err error) {
	return out, c.do(ctx, http.MethodPost, protocol.SuggestionsPath, s, &out)
}
