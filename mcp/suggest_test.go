package mcp

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/rowsafe/rowsafe/protocol"
)

func TestSuggestFeature(t *testing.T) {
	var got []protocol.Suggestion
	receipt := protocol.SuggestionReceipt{ID: "sug_1", Status: protocol.SuggestionNew}
	api := http.NewServeMux()
	api.HandleFunc("POST "+protocol.SuggestionsPath, func(w http.ResponseWriter, r *http.Request) {
		var s protocol.Suggestion
		_ = json.NewDecoder(r.Body).Decode(&s)
		got = append(got, s)
		_ = json.NewEncoder(w).Encode(receipt)
	})
	cs := connect(t, api, Options{AllowWrites: true}, nil)
	args := map[string]any{"title": "Restore folders elsewhere", "missing": "No way to pick another server.", "area": "restore", "user_agreed": false}

	if txt, r := callText(t, cs, "suggest_feature", args); !r.IsError || !strings.Contains(txt, "nothing was sent") {
		t.Errorf("without the user's OK: %s", txt)
	}
	args["user_agreed"] = true
	args["goal"] = "Connect to postgres://app:hunter22@db/app"
	if txt, r := callText(t, cs, "suggest_feature", args); !r.IsError || !strings.Contains(txt, "password") || strings.Contains(txt, "hunter22") {
		t.Errorf("with a secret: %s", txt)
	}
	if len(got) != 0 {
		t.Fatalf("sent %+v, want nothing", got)
	}
	delete(args, "goal")
	txt, r := callText(t, cs, "suggest_feature", args)
	if r.IsError || len(got) != 1 || got[0].Title != "Restore folders elsewhere" || got[0].Area != "restore" {
		t.Fatalf("%s, sent %+v", txt, got)
	}
	if !strings.Contains(txt, protocol.ContributingURL) || !strings.Contains(txt, "only if they say yes") {
		t.Errorf("no way to contribute: %s", txt)
	}
	receipt = protocol.SuggestionReceipt{ID: "sug_2", Known: true, Status: protocol.SuggestionShipped, Note: "Use Rewind."}
	if txt, _ := callText(t, cs, "suggest_feature", args); !strings.Contains(txt, "has this now") || !strings.Contains(txt, "Use Rewind.") || strings.Contains(txt, "pull request") {
		t.Errorf("shipped: %s", txt)
	}
}

// A connection that can't act never hears of the tool.
func TestSuggestOnlyWithWrites(t *testing.T) {
	for _, o := range []Options{{}, {AllowRestorePoints: true}} {
		limited := &tools{opts: o}
		cs := connect(t, http.NewServeMux(), o, nil)
		tools, err := cs.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range tools.Tools {
			if tool.Name == "suggest_feature" {
				t.Errorf("%+v offers suggest_feature", o)
			}
		}
		if h := limited.suggestHint(); h != "" {
			t.Errorf("%+v hints %q", o, h)
		}
	}
}
