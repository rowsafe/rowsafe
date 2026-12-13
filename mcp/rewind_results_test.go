package mcp

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rowsafe/rowsafe/protocol"
)

func TestRewindComparisonResults(t *testing.T) {
	related := make([]protocol.RewindTable, maxRewindRelated+2)
	for i := range related {
		related[i] = protocol.RewindTable{DB: "app", Table: "public.children"}
	}
	tables := make([]protocol.RewindTableDiff, maxRewindTables+4)
	tables[0] = protocol.RewindTableDiff{RewindTable: protocol.RewindTable{DB: "app", Table: "public.orders"}, MissingInProduction: 12, Changed: 3, OnlyInProduction: 7, Related: related, Note: "do not expose SQL or customer row value"}
	tables[1] = protocol.RewindTableDiff{RewindTable: protocol.RewindTable{DB: "app", Table: "public.events"}, Skipped: "Rowsafe couldn't compare it: secret error SQL customer value"}
	result, _ := json.Marshal(protocol.RewindCompareResult{CopyID: "copy_1", Tables: tables, Summary: "secret summary"})
	task := protocol.TaskView{Type: protocol.TaskRewindCompare, Status: protocol.StatusSucceeded, Result: result}
	detail := taskDetail(task, 0)
	v := detail.RewindCompare
	if v == nil || len(v.Tables) != maxRewindTables || v.TablesOmitted != 4 {
		t.Fatalf("missing or unbounded comparison: %+v", v)
	}
	row := v.Tables[0]
	if row.Missing != 12 || row.Changed != 3 || row.Added != 7 || len(row.Related) != maxRewindRelated || row.RelatedOmitted != 2 {
		t.Fatalf("wrong counts: %+v", row)
	}
	if v.Tables[1].Skipped == "" {
		t.Fatal("skipped table looks compared")
	}
	encoded, _ := json.Marshal(v)
	if strings.Contains(string(encoded), "secret") || strings.Contains(string(encoded), "customer row value") {
		t.Fatalf("raw result text leaked: %s", encoded)
	}
	var b textBuilder
	writeRewindResult(&b, detail)
	for _, want := range []string{"12 missing", "3 changed", "7 only", "was skipped", "4 more tables omitted", "Related table"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in text", want)
		}
	}
	for _, status := range []string{protocol.StatusQueued, protocol.StatusRunning, protocol.StatusFailed, protocol.StatusCancelled, protocol.StatusLost} {
		task.Status = status
		if d := taskDetail(task, 0); d.RewindCompare != nil {
			t.Fatalf("pending task exposes final comparison for %s", status)
		}
	}
	task.Status = protocol.StatusSucceeded
	task.Result = json.RawMessage(`{"copy_id":`)
	if d := taskDetail(task, 0); d.RewindCompare != nil {
		t.Fatal("malformed result accepted")
	}
}

func TestRewindTypedOutcomes(t *testing.T) {
	for _, tc := range []struct {
		typ             string
		result          any
		want, forbidden string
	}{
		{protocol.TaskRewindCopy, protocol.RewindCopyResult{CopyID: "cp_1", SocketDir: "private-socket", Summary: "raw-summary", Databases: []protocol.DBInfo{{Name: "app"}}}, "rewind_copy", "private-socket"},
		{protocol.TaskRewindRows, protocol.RewindRowsResult{Tables: []protocol.RewindTableRows{{RewindTable: protocol.RewindTable{DB: "app", Table: "public.orders"}, Inserted: 12, Updated: 2, Conflicts: 1, SequencesAdvanced: []string{"private-sequence"}}}, Summary: "raw-summary"}, "rewind_rows", "private-sequence"},
		{protocol.TaskRewindInPlace, protocol.RewindInPlaceResult{RewindID: "rw_1", OldDataDir: "private-directory", RolledBack: true, Summary: "raw-summary"}, "rewind_operation", "private-directory"},
		{protocol.TaskRewindUndo, protocol.RewindUndoResult{RewindID: "rw_1", RewoundDataDir: "private-directory", RolledBack: true, Summary: "raw-summary"}, "rewind_operation", "private-directory"},
	} {
		t.Run(tc.typ, func(t *testing.T) {
			raw, _ := json.Marshal(tc.result)
			d := taskDetail(protocol.TaskView{Type: tc.typ, Status: protocol.StatusSucceeded, Result: raw}, 0)
			encoded, _ := json.Marshal(d)
			if !strings.Contains(string(encoded), tc.want) || strings.Contains(string(encoded), tc.forbidden) || strings.Contains(string(encoded), "raw-summary") {
				t.Fatalf("unexpected detail %s", encoded)
			}
			var b textBuilder
			writeRewindResult(&b, d)
			if b.String() == "" {
				t.Fatal("no readable result")
			}
		})
	}
}

func TestRewindWindowLimitedAccess(t *testing.T) {
	now := time.Now().UTC()
	api := http.NewServeMux()
	api.HandleFunc("GET /v1/databases/app", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.Database{ID: "db1", Name: "app", Engine: protocol.EngineQdrant})
	})
	api.HandleFunc("GET /v1/databases/db1/rewind", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.RewindInfo{Earliest: &now, Latest: &now, Copy: &protocol.RewindCopy{ID: "cp_1", Status: "failed", TaskID: "task_1", Error: "password=secret SQL"}})
	})
	cs := connect(t, api, Options{OAuth: true, Remote: true}, nil)
	txt, result := callText(t, cs, "rewind_window", map[string]any{"database": "app"})
	if result.IsError {
		t.Fatalf("rewind_window failed: %s", txt)
	}
	raw, _ := json.Marshal(result.StructuredContent)
	both := txt + string(raw)
	for _, bad := range []string{"secret", "password", "request_change", "any second"} {
		if strings.Contains(both, bad) {
			t.Errorf("read result includes %q", bad)
		}
	}
	if !strings.Contains(both, "task_1") || !strings.Contains(txt, "saved backups and Marks") || !strings.Contains(txt, "get_task") {
		t.Fatalf("missing useful recovery details: %s", txt)
	}
}

func TestGetTaskReportsComparisonThroughMCP(t *testing.T) {
	api := http.NewServeMux()
	result, err := json.Marshal(protocol.RewindCompareResult{CopyID: "copy_123", Tables: []protocol.RewindTableDiff{
		{RewindTable: protocol.RewindTable{DB: "app", Table: "orders"}, MissingInProduction: 9, Changed: 4},
		{RewindTable: protocol.RewindTable{DB: "app", Table: "events"}, Skipped: "no primary key"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	api.HandleFunc("GET /v1/tasks/task_123", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.TaskView{ID: "task_123", Type: protocol.TaskRewindCompare, Status: protocol.StatusSucceeded, Result: result})
	})
	cs := connect(t, api, Options{Remote: true, OAuth: true}, nil)
	body, res := callText(t, cs, "get_task", map[string]any{"task_id": "task_123"})
	data, err := json.Marshal(res.StructuredContent)
	if err != nil || res.IsError || !strings.Contains(string(data), `"missing_in_production":9`) || !strings.Contains(body, "9 missing in production, 4 changed") || !strings.Contains(body, "events was skipped") {
		t.Fatalf("comparison missing from result: %s", body)
	}
}

func TestFailedRowRecoveryReportsCommittedTables(t *testing.T) {
	result, err := json.Marshal(protocol.RewindRowsResult{Tables: []protocol.RewindTableRows{
		{RewindTable: protocol.RewindTable{DB: "shop", Table: "orders"}, Inserted: 7, Updated: 3, Conflicts: 1},
	}})
	if err != nil {
		t.Fatal(err)
	}
	task := protocol.TaskView{ID: "partial", Status: protocol.StatusFailed, Type: protocol.TaskRewindRows, Result: result, Error: "restore failed in billing"}
	d := taskDetail(task, 0)
	if d.RewindRows == nil || !d.RewindRows.Partial || len(d.RewindRows.Tables) != 1 || d.RewindRows.Tables[0].Inserted != 7 {
		t.Fatal("partial recovery result missing")
	}
	body := taskText(d)
	for _, want := range []string{"Partial recovery", "shop.orders", "7 inserted", "3 updated", "1 conflict.", "before any retry"} {
		if !strings.Contains(body.String(), want) {
			t.Errorf("missing %q in %s", want, body.String())
		}
	}
}
