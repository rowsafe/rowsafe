package mcp

import (
	"time"

	"github.com/rowsafe/rowsafe/protocol"
)

// A compact inventory for fleet_health, using the same reads as rowsafe status.
type FleetDatabase struct {
	Database          string     `json:"database"`
	Host              string     `json:"host"`
	Engine            string     `json:"engine"`
	Status            string     `json:"status"`
	LastBackup        *time.Time `json:"last_backup,omitempty"`
	LastRestoreTest   *time.Time `json:"last_restore_test,omitempty"`
	RestoreTestPassed *bool      `json:"restore_test_passed,omitempty"`
	BackupStatus      string     `json:"backup_status" jsonschema:"recent, stale, pending, missing or unknown"`
	RestoreTestStatus string     `json:"restore_test_status" jsonschema:"passed, failed, overdue, pending, missing or unknown"`
}

func fleetDatabase(s dbState, now time.Time) FleetDatabase {
	v := FleetDatabase{Database: s.db.Name, Host: s.db.Hostname, Engine: protocol.NormalizeEngine(s.db.Engine), Status: s.db.Status}
	switch {
	case s.backupErr != nil:
		v.BackupStatus = "unknown"
	case len(s.backups) > 0:
		v.LastBackup = &s.backups[0].StoppedAt
		v.BackupStatus = "recent"
		if now.Sub(*v.LastBackup) > backupStaleAfter {
			v.BackupStatus = "stale"
		}
	case hasOpen(s.tasks, protocol.TaskBackup):
		v.BackupStatus = "pending"
	default:
		v.BackupStatus = "missing"
	}
	switch {
	case s.drillErr != nil:
		v.RestoreTestStatus = "unknown"
	case len(s.drills) > 0:
		v.LastRestoreTest = &s.drills[0].CreatedAt
		v.RestoreTestPassed = &s.drills[0].Passed
		v.RestoreTestStatus = "passed"
		if !*v.RestoreTestPassed {
			v.RestoreTestStatus = "failed"
		} else if now.Sub(*v.LastRestoreTest) > drillStaleAfter {
			v.RestoreTestStatus = "overdue"
		}
	case hasOpen(s.tasks, protocol.TaskDrill):
		v.RestoreTestStatus = "pending"
	default:
		v.RestoreTestStatus = "missing"
	}
	return v
}

// The CLI still gets its exact commands. An assistant with limited access
// should lead with an inspection it can actually perform.
func (t *tools) scopeProblems(ps []Problem) {
	if t.opts.AllowWrites {
		return
	}
	for i := range ps {
		p := &ps[i]
		switch p.Kind {
		case "not_adopted":
			p.Tool = "get_database"
			p.NextAction = "Review the database status and latest adoption task. An administrator can complete setup in the Rowsafe dashboard."
			if p.TaskID != "" {
				p.Tool = "get_task"
			}
		case "awaiting_restart":
			p.Tool = "list_hosts"
			p.NextAction = "Check the agent permissions with list_hosts using permissions_for on this host. Coordinate a restart with its administrator, then recheck safety_check."
		case "verification_missing", "verification_failed", "wal_archiving_failing":
			p.Tool = "list_tasks"
			if p.TaskID != "" {
				p.Tool = "get_task"
			}
			p.NextAction = "Check the verification task and agent errors. Ask the administrator to correct the cause and verify backups in Rowsafe."
		case "backup_missing", "backup_stale", "full_backup_stale":
			p.Tool = "list_tasks"
			p.NextAction = "Inspect backup tasks for failures or an active run. If needed, start a backup in the dashboard and confirm completion with list_backups."
		case "drill_failed", "drill_missing", "drill_overdue":
			p.Tool = "list_tasks"
			if p.TaskID != "" {
				p.Tool = "get_task"
			}
			p.NextAction = "Check the restore test history and any task errors. After resolving the cause, run a restore test in the dashboard and check list_drills for a pass."
		}
		if t.opts.OAuth {
			p.Command = ""
		}
	}
}
