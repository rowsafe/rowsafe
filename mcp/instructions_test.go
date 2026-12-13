package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/rowsafe/rowsafe/protocol"
)

var toolName = regexp.MustCompile(`\b[a-z]+(?:_[a-z]+)+\b`)

// Exercise initialization through the same authorization path as tools/list.
// A directory reviewer must never be directed to a tool this connection lacks.
func TestOAuthInstructionsMatchGrantedTools(t *testing.T) {
	h := NewHTTPHandler(fakeAPI(t), HTTPOptions{ResourceMetadataURL: prm, MaxWait: time.Second})

	for _, tc := range []struct {
		token string
		marks bool
		acts  bool
	}{
		{"rso_read", false, false},
		{"rso_marks", true, false},
		{"rso_act", true, true},
	} {
		t.Run(tc.token, func(t *testing.T) {
			body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"review-test","version":"1"}}}`
			req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			req.Header.Set("Authorization", "Bearer "+tc.token)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("initialize status %d: %s", rec.Code, rec.Body.String())
			}
			var response struct {
				Result struct{ Instructions string } `json:"result"`
				Error  json.RawMessage               `json:"error"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if len(response.Error) != 0 {
				t.Fatalf("initialize error: %s", response.Error)
			}
			text := response.Result.Instructions
			if !strings.Contains(text, "safety_check") {
				t.Fatal("initialization lacks recovery readiness guidance")
			}
			status, _, names := listTools(t, h, tc.token)
			if status != http.StatusOK || len(names) == 0 {
				t.Fatalf("tools/list status %d, %d tools", status, len(names))
			}
			for _, name := range toolName.FindAllString(text, -1) {
				if !slices.Contains(names, name) {
					t.Errorf("instructions mention unavailable tool %q", name)
				}
			}
			for name, want := range map[string]bool{
				"create_restore_point": tc.marks,
				"request_change":       tc.acts,
				"preview_migration":    tc.acts,
				"run_backup":           tc.acts,
				"run_drill":            tc.acts,
				"audit_log":            false,
				"weekly_pulse":         false,
			} {
				if strings.Contains(text, name) != want {
					t.Errorf("instructions mention %s = %v, want %v", name, !want, want)
				}
			}
			if !strings.Contains(text, "Rowsafe dashboard") {
				t.Error("instructions lack a dashboard alternative")
			}
		})
	}
}

func TestNonOAuthInstructionsUnchanged(t *testing.T) {
	for _, opts := range []Options{{}, {AllowRestorePoints: true}, {AllowWrites: true}, {Remote: true, AllowWrites: true}} {
		if got := connectionInstructions(opts); got != instructions {
			t.Errorf("non-OAuth instructions changed for %+v", opts)
		}
	}
}

func TestOAuthReviewGuidance(t *testing.T) {
	api := http.NewServeMux()
	api.HandleFunc("GET /v1/org", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.Org{Name: "Example", AgentAutonomy: &protocol.AgentAutonomy{Level: protocol.AutonomyAct}})
	})
	api.HandleFunc("GET /v1/databases/app", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.Database{Name: "app", ID: "db1"})
	})
	api.HandleFunc("GET /v1/databases/db1/protection", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.Protection{Protected: true, Status: protocol.DBActive})
	})
	for _, tc := range []struct {
		name       string
		marks, act bool
	}{
		{"read", false, false}, {"marks", true, false}, {"act", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := connect(t, api, Options{Remote: true, OAuth: true, AllowRestorePoints: tc.marks, AllowWrites: tc.act}, nil)
			org, r := callText(t, cs, "get_org", nil)
			if r.IsError || strings.Contains(org, "request_change") != tc.act {
				t.Errorf("get_org: %s", org)
			}
			body, _ := json.Marshal(r.StructuredContent)
			if strings.Contains(string(body), "agent_autonomy") != tc.act {
				t.Errorf("unexpected organization permissions: %s", body)
			}
			txt, r := callText(t, cs, "safety_check", map[string]any{"database": "app"})
			if r.IsError || !strings.Contains(txt, "PROTECTED: app") || !strings.Contains(txt, "archived") || strings.Contains(txt, "create_restore_point") != (tc.act || tc.marks) {
				t.Errorf("safety_check: %s", txt)
			}
			for _, name := range []string{"incident_triage", "fix_what_pulse_found"} {
				p := &sdk.GetPromptParams{Name: name}
				if name == "fix_what_pulse_found" {
					p.Arguments = map[string]string{"database": "app"}
				}
				res, err := cs.GetPrompt(t.Context(), p)
				if err != nil {
					t.Fatal(err)
				}
				text := res.Messages[0].Content.(*sdk.TextContent).Text
				if !tc.act && (strings.Contains(text, "request_change") || !strings.Contains(text, "dashboard")) {
					t.Errorf("%s: %s", name, text)
				}
			}
		})
	}
}

// Reviewers discover tools using the permissions they selected at sign-in.
// A read tool's description must not advertise a write tool they cannot call.
func TestOAuthToolDescriptionsRespectScope(t *testing.T) {
	list := func(opts Options) map[string]string {
		t.Helper()
		cs := connect(t, fakeAPI(t), opts, nil)
		result, err := cs.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		descriptions := make(map[string]string)
		for _, tool := range result.Tools {
			descriptions[tool.Name] = tool.Description
		}
		return descriptions
	}
	full := list(Options{Remote: true, OAuth: true, AllowWrites: true})
	for _, marks := range []bool{false, true} {
		limited := list(Options{Remote: true, OAuth: true, AllowRestorePoints: marks})
		for name, desc := range limited {
			for _, word := range toolName.FindAllString(desc, -1) {
				if _, known := full[word]; known {
					if _, ok := limited[word]; !ok {
						t.Errorf("marks=%v: %s advertises unavailable %s", marks, name, word)
					}
				}
			}
		}
	}
}

// The public review examples must work with just the read permission.
func TestOpenAIReviewExamplesReadOnly(t *testing.T) {
	data, err := os.ReadFile("../integrations/codex/.codex-plugin/plugin.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Extensions struct {
			OpenAI struct {
				Review struct {
					Cases struct {
						Positive []struct {
							Prompt string
							Tools  string `json:"tools_triggered"`
						}
					} `json:"test_cases"`
				}
			} `json:"com.openai"`
		}
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	examples := manifest.Extensions.OpenAI.Review.Cases.Positive
	if len(examples) != 5 {
		t.Fatalf("expected five review examples, got %d", len(examples))
	}
	cs := connect(t, fakeAPI(t), Options{Remote: true, OAuth: true}, nil)
	result, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	read := make(map[string]bool)
	for _, tool := range result.Tools {
		read[tool.Name] = tool.Annotations != nil && tool.Annotations.ReadOnlyHint
	}
	for _, example := range examples {
		for _, name := range strings.Split(example.Tools, ",") {
			if !read[strings.TrimSpace(name)] {
				t.Errorf("%q requires unavailable or non-read tool %q", example.Prompt, name)
			}
		}
	}
}

func TestLimitedAdoptionTaskGuidance(t *testing.T) {
	for _, tc := range []struct {
		name             string
		applied, restart bool
		want             string
	}{
		{"plan", false, true, "Turn on backups"},
		{"restart", true, true, "Coordinate the required restart"},
		{"verify", true, false, "Check list_tasks"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := http.NewServeMux()
			result, err := json.Marshal(protocol.AdoptResult{Applied: tc.applied, RestartRequired: tc.restart})
			if err != nil {
				t.Fatal(err)
			}
			api.HandleFunc("GET /v1/tasks/task_setup", func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(protocol.TaskView{ID: "task_setup", Type: protocol.TaskAdopt, Status: protocol.StatusSucceeded, Result: result})
			})
			for _, opts := range []Options{{}, {Remote: true, OAuth: true}, {Remote: true, OAuth: true, AllowRestorePoints: true}} {
				cs := connect(t, api, opts, nil)
				text, r := callText(t, cs, "get_task", map[string]any{"task_id": "task_setup"})
				if r.IsError || !strings.Contains(text, tc.want) || strings.Contains(text, "Turn on backups") == tc.applied || strings.Contains(text, "request_change") || strings.Contains(text, "verify_database") {
					t.Errorf("unexpected guidance for %+v: %s", opts, text)
				}
			}
		})
	}
}
