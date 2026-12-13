package mcp

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rowsafe/rowsafe/client"
	"github.com/rowsafe/rowsafe/protocol"
)

func TestPluginFleetStatus(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct {
		name, backup, proof              string
		failBackups, missingProof, write bool
	}{
		{"first test not run", "recent", "missing", false, true, false},
		{"history unavailable", "unknown", "failed", true, false, false},
		{"write access", "recent", "failed", false, false, true},
		{"read access", "recent", "failed", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := http.NewServeMux()
			serve := func(path string, value any) {
				api.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(value) })
			}
			serve("/v1/org", protocol.Org{})
			serve("/v1/hosts", []protocol.Host{{ID: "host1", Hostname: "edge", LastSeenAt: &now}})
			d := protocol.Database{Name: "shop", ID: "db1", Status: protocol.DBActive, Engine: protocol.EngineClickHouse, Hostname: "edge", HostID: "host1", CreatedAt: now.Add(-time.Hour)}
			serve("/v1/databases", []protocol.Database{d})
			serve("/v1/databases/shop", d)
			if tc.failBackups {
				api.HandleFunc("GET /v1/databases/db1/backups", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "unavailable", 503) })
			} else {
				serve("/v1/databases/db1/backups", []protocol.Backup{{Type: protocol.BackupFull, StoppedAt: now}})
			}
			var drills []protocol.Drill
			if !tc.missingProof {
				drills = []protocol.Drill{{Passed: false, TaskID: "task_proof", CreatedAt: now}}
			}
			serve("/v1/databases/db1/drills", drills)
			serve("/v1/databases/db1/tasks", []protocol.TaskView{})
			cs := connect(t, api, Options{Remote: true, OAuth: true, AllowWrites: tc.write}, nil)
			txt, res := callText(t, cs, "fleet_health", nil)
			var fleet FleetHealth
			data, err := json.Marshal(res.StructuredContent)
			if err != nil || res.IsError || json.Unmarshal(data, &fleet) != nil || len(fleet.Inventory) != 1 || len(fleet.Hostnames) != 1 {
				t.Fatalf("invalid result: %s", txt)
			}
			v := fleet.Inventory[0]
			if v.Database != "shop" || v.Host != "edge" || v.BackupStatus != tc.backup || v.RestoreTestStatus != tc.proof || !strings.Contains(txt, "shop on edge") || !strings.Contains(txt, "restore test "+tc.proof) || strings.Contains(txt, "WAL archiving works") {
				t.Errorf("incorrect status: %s", txt)
			}
			if tc.missingProof && (v.RestoreTestPassed != nil || strings.Contains(txt, "restore tests pass")) {
				t.Error("no test was run")
			}
			if tc.failBackups && (strings.Contains(string(data), "backup_missing") || !strings.Contains(string(data), "history_unavailable")) {
				t.Errorf("invented missing backup: %s", txt)
			}
			if !tc.missingProof {
				for _, tool := range []string{"fleet_health", "get_database"} {
					args := map[string]any{}
					if tool == "get_database" {
						args["database"] = "shop"
					}
					body, r := callText(t, cs, tool, args)
					if r.IsError || !strings.Contains(body, "task_proof") || strings.Contains(body, "run_drill") != tc.write {
						t.Errorf("%s %s", tool, body)
					}
				}
			}
			if tc.failBackups {
				body, _ := callText(t, cs, "list_databases", nil)
				if strings.Contains(body, "no backup yet") || !strings.Contains(body, "backup history unavailable") {
					t.Error(body)
				}
			}
		})
	}
}

func TestPluginHostPermissions(t *testing.T) {
	api := http.NewServeMux()
	api.HandleFunc("GET /v1/hosts/edge/permissions", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.HostPermissions{Hostname: "edge", Reported: true, Online: false, Sidecar: true, AddOwnerCommand: "private-setup", Permissions: []client.HostPermission{{Name: "restart", State: "unavailable", Reason: "not configured", Needs: "control", AllowCommand: "private-grant", RemoveCommand: "private-revoke"}}})
	})
	api.HandleFunc("GET /v1/hosts/new/permissions", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.HostPermissions{Hostname: "new", Reported: false})
	})
	cs := connect(t, api, Options{Remote: true, OAuth: true}, nil)
	body, r := callText(t, cs, "list_hosts", map[string]any{"permissions_for": "edge"})
	data, _ := json.Marshal(r.StructuredContent)
	if r.IsError || strings.Contains(string(data)+body, "private-") {
		t.Fatalf("unsafe result: %s", body)
	}
	for _, want := range []string{"offline", "not configured", "Requires control", "restart", "Docker"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s in %s", want, body)
		}
	}
	body, r = callText(t, cs, "list_hosts", map[string]any{"permissions_for": "new"})
	if r.IsError || !strings.Contains(body, "has not reported") {
		t.Error(body)
	}
}
