package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rowsafe/rowsafe/client"
	"github.com/rowsafe/rowsafe/protocol"
)

// TestProofWaitsForOpenDrillHosted: the hosted control plane's 409 doesn't
// name the restore test already on its way, so rowsafe proof finds it in
// the database's tasks and waits for that one.
func TestProofWaitsForOpenDrillHosted(t *testing.T) {
	now := time.Now().UTC()
	second, _ := json.Marshal(protocol.DrillParams{Repo: protocol.RepoSecond})
	tasks := []protocol.TaskView{
		{ID: "task_backup", Type: protocol.TaskBackup, Status: protocol.StatusRunning, CreatedAt: now},
		{ID: "task_second", Type: protocol.TaskDrill, Status: protocol.StatusRunning, Params: second, CreatedAt: now},
		{ID: "task_queued", Type: protocol.TaskDrill, Status: protocol.StatusQueued, CreatedAt: now},
		{ID: "task_old", Type: protocol.TaskDrill, Status: protocol.StatusSucceeded, CreatedAt: now.Add(-time.Hour)},
	}
	waited := ""
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/databases/shop/tasks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(protocol.Error{Error: "a drill task is already queued or running for shop"})
	})
	mux.HandleFunc("GET /v1/databases/shop/tasks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(tasks)
	})
	mux.HandleFunc("GET /v1/tasks/{id}", func(w http.ResponseWriter, r *http.Request) {
		waited = r.PathValue("id")
		_ = json.NewEncoder(w).Encode(protocol.TaskView{ID: waited, Type: protocol.TaskDrill, Status: protocol.StatusSucceeded,
			DatabaseName: "shop", CreatedAt: now})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	c := client.New(ts.URL, "rsk_test")
	ctx := context.Background()

	if err := proofCmd(ctx, c, []string{"shop"}); err != nil {
		t.Fatalf("proof: %v", err)
	}
	if waited != "task_queued" {
		t.Errorf("waited for %q, want task_queued (the open restore test of the first copy)", waited)
	}

	// A running one wins over one queued behind it.
	tasks = append([]protocol.TaskView{{ID: "task_running", Type: protocol.TaskDrill, Status: protocol.StatusRunning, CreatedAt: now}}, tasks...)
	if id := openDrill(ctx, c, "shop", &client.APIError{Status: http.StatusConflict, Msg: "a drill task is already queued or running for shop"}); id != "task_running" {
		t.Errorf("openDrill = %q, want task_running", id)
	}
	// The local control plane names it: no lookup.
	if id := openDrill(ctx, c, "shop", errors.New("A drill task is already queued or running for shop (task_local1)")); id != "task_local1" {
		t.Errorf("openDrill (local) = %q", id)
	}
	// Other errors aren't a restore test on its way.
	for _, err := range []error{
		&client.APIError{Status: http.StatusConflict, Msg: "shop is verifying"},
		&client.APIError{Status: http.StatusBadRequest, Msg: "a drill task is already queued or running for shop"},
		errors.New("connection refused"),
	} {
		if id := openDrill(ctx, c, "shop", err); id != "" {
			t.Errorf("openDrill(%v) = %q, want none", err, id)
		}
	}
	// None open after all (it just finished): the conflict is the error.
	tasks = tasks[len(tasks)-1:]
	if err := proofCmd(ctx, c, []string{"shop"}); err == nil {
		t.Error("proof with no open restore test to wait for: no error")
	}
}
