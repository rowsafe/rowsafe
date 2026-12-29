package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rowsafe/rowsafe/protocol"
)

func TestSuggest(t *testing.T) {
	var got []protocol.Suggestion
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != protocol.SuggestionsPath {
			http.NotFound(w, r)
			return
		}
		var s protocol.Suggestion
		_ = json.NewDecoder(r.Body).Decode(&s)
		got = append(got, s)
		_ = json.NewEncoder(w).Encode(protocol.SuggestionReceipt{ID: "sug_1", Status: protocol.SuggestionNew})
	}))
	defer srv.Close()
	t.Setenv("ROWSAFE_URL", srv.URL)
	t.Setenv("ROWSAFE_API_KEY", "rsk_test")

	code, _, errOut := runCaptured(t, t.Context(), "suggest", "Restore elsewhere", "--missing", "Pick another server.")
	if code != 1 || !strings.Contains(errOut, "--yes") || !strings.Contains(errOut, "Pick another server.") || len(got) != 0 {
		t.Errorf("without --yes: exit %d, %q, sent %d", code, errOut, len(got))
	}
	code, _, errOut = runCaptured(t, t.Context(), "suggest", "Restore elsewhere", "--missing", "password=hunter22", "--yes")
	if code != 2 || strings.Contains(errOut, "hunter22") || len(got) != 0 {
		t.Errorf("with a secret: exit %d, %q, sent %d", code, errOut, len(got))
	}
	code, out, errOut := runCaptured(t, t.Context(), "suggest", "Restore elsewhere", "--missing", "Pick another server.", "--area", "restore", "--yes", "--json")
	var r protocol.SuggestionReceipt
	if code != 0 || json.Unmarshal([]byte(out), &r) != nil || r.ID != "sug_1" || len(got) != 1 || got[0].Area != "restore" {
		t.Errorf("exit %d, %q %q, sent %+v", code, out, errOut, got)
	}
}
