package mcp

import (
	"context"
	"fmt"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/rowsafe/rowsafe/protocol"
)

// Safety tools: what an agent about to run a migration or destructive SQL
// needs. safety_check and list_restore_points are read-only;
// create_restore_point is a write tool.

const restorePointNamePattern = `^[a-z0-9][a-z0-9_-]{0,62}$`

const (
	defaultRestorePointWait = 90 * time.Second
	maxRestorePointWait     = 120 * time.Second
)

type restorePointInput struct {
	Database    string `json:"database" jsonschema:"the Rowsafe database (database server) name"`
	Name        string `json:"name,omitempty" jsonschema:"restore point name: 1-63 lowercase letters, digits, - and _. Usually names the operation, e.g. before-drop-orders or pre-migrate-20260924. Default: agent-<UTC timestamp>"`
	WaitSeconds *int   `json:"wait_seconds,omitempty" jsonschema:"how long to wait for the restore point to be confirmed in the backup repository (default 90)"`
}

type ProtectionView struct {
	Database            string                 `json:"database"`
	Protected           bool                   `json:"protected" jsonschema:"whether Rowsafe confirms recovery readiness for this engine"`
	Reasons             []string               `json:"reasons" jsonschema:"each condition that does not hold"`
	Status              string                 `json:"status"`
	CheckedAt           time.Time              `json:"checked_at"`
	LastBackupAt        *time.Time             `json:"last_backup_at,omitempty"`
	LastFullAt          *time.Time             `json:"last_full_at,omitempty"`
	WALLastArchivedAt   *time.Time             `json:"wal_last_archived_at,omitempty"`
	ArchiverUp          bool                   `json:"archiver_up"`
	ArchiveFailing      bool                   `json:"archive_failing"`
	RecoveryWindowStart *time.Time             `json:"recovery_window_start,omitempty" jsonschema:"the earliest point the database can be restored to"`
	LastDrillPassedAt   *time.Time             `json:"last_drill_passed_at,omitempty"`
	LastDrillPassed     *bool                  `json:"last_drill_passed,omitempty"`
	OpenFailedTasks     []TaskView             `json:"open_failed_tasks"`
	SecondCopy          *StorageSecondCopyView `json:"second_copy,omitempty"`
	Guidance            string                 `json:"guidance"`
}

type RestorePointView struct {
	Database    string     `json:"database"`
	Name        string     `json:"name"`
	Status      string     `json:"status" jsonschema:"pending (being created), archived (confirmed in the backup repository: safe to rewind to) or unconfirmed (created, but archiving was not confirmed in time)"`
	TaskID      string     `json:"task_id"`
	LSN         string     `json:"lsn,omitempty"`
	WALFile     string     `json:"wal_file,omitempty"`
	CreatedBy   string     `json:"created_by,omitempty"`
	RequestedAt time.Time  `json:"requested_at"`
	CreatedAt   *time.Time `json:"created_at,omitempty"`
	ArchivedAt  *time.Time `json:"archived_at,omitempty"`
	// RestoreFromBackup is what a restore to this point passes as --set.
	RestoreFromBackup string `json:"restore_from_backup,omitempty" jsonschema:"the backup a restore to this point must start from (pgbackrest --set)"`
}

type RestorePointResult struct {
	RestorePointView
	Confirmed bool   `json:"confirmed" jsonschema:"the restore point is in the backup repository"`
	TaskError string `json:"task_error,omitempty"`
	Guidance  string `json:"guidance"`
}

type RestorePointsOutput struct {
	Database      string             `json:"database"`
	RestorePoints []RestorePointView `json:"restore_points"`
}

func restorePointView(db string, p protocol.RestorePoint) RestorePointView {
	return RestorePointView{
		Database: db, Name: p.Name, Status: p.Status, TaskID: p.TaskID, LSN: p.LSN, WALFile: p.WALFile,
		CreatedBy: truncate(p.CreatedBy, 200), RequestedAt: p.RequestedAt, CreatedAt: p.CreatedAt, ArchivedAt: p.ArchivedAt,
		RestoreFromBackup: p.RestoreFromBackup,
	}
}

func (t *tools) addSafetyReadTools(s *sdk.Server) {
	sdk.AddTool(s, &sdk.Tool{
		Name: "safety_check",
		Description: "Reports whether a database can be recovered right now, for example before a migration, a schema change, DROP or TRUNCATE, a bulk DELETE or UPDATE, or restoring a dump over it. " +
			"protected=true means: active, continuous backup works on engines that support it, a backup finished in the last 26h and the latest restore test (Proof) passed; otherwise reasons lists each condition that does not hold. " +
			"Also returns the last backup and full backup, when the change log was last copied, the start of the recovery window, the last restore test, and open failed tasks. Read-only.",
		Annotations: readOnly("Safety check before destructive changes"),
	}, t.safetyCheck)

	sdk.AddTool(s, &sdk.Tool{
		Name:        "list_restore_points",
		Description: "List a database's named restore points, newest first, with their status (archived = confirmed in the backup repository), position (LSN, binary log position or oplog time), and who created them. The database can be restored to any archived restore point.",
		Annotations: readOnly("List restore points"),
	}, t.listRestorePoints)
}

func (t *tools) addSafetyWriteTools(s *sdk.Server) {
	sdk.AddTool(s, &sdk.Tool{
		Name: "create_restore_point",
		Description: "Creates a named restore point (a Mark) on a database and waits until it is confirmed in the backup repository, so the database can be rewound to that exact moment. " +
			"It only records the moment: PostgreSQL writes a marker into the WAL (pg_create_restore_point) and switches WAL files; MySQL, MariaDB and MongoDB note their binary log or oplog position; ClickHouse takes a backup named after the Mark. Nothing else changes. Needs an active database. " +
			"Returns the restore point's name, status and whether it was confirmed.",
		Annotations: writes("Create a restore point", false, false),
		InputSchema: inputSchema[restorePointInput](func(p map[string]*jsonschema.Schema) {
			p["name"].Pattern = restorePointNamePattern
			p["wait_seconds"].Minimum, p["wait_seconds"].Maximum = ptr(0.0), ptr(maxRestorePointWait.Seconds())
		}),
	}, t.createRestorePoint)
}

func (t *tools) safetyCheck(ctx context.Context, _ *sdk.CallToolRequest, in databaseInput) (*sdk.CallToolResult, ProtectionView, error) {
	d, err := t.c.Database(ctx, in.Database)
	if err != nil {
		return nil, ProtectionView{}, apiError(err)
	}
	p, err := t.c.Protection(ctx, d.ID)
	if err != nil {
		return nil, ProtectionView{}, apiError(err)
	}
	out := ProtectionView{
		Database: d.Name, Protected: p.Protected, Reasons: p.Reasons, Status: p.Status, CheckedAt: p.CheckedAt,
		LastBackupAt: p.LastBackupAt, LastFullAt: p.LastFullAt, WALLastArchivedAt: p.WALLastArchivedAt, ArchiverUp: p.ArchiverUp,
		ArchiveFailing: p.ArchiveFailing, RecoveryWindowStart: p.RecoveryWindowStart, LastDrillPassedAt: p.LastDrillPassedAt,
		LastDrillPassed: p.LastDrillPassed, OpenFailedTasks: []TaskView{},
	}
	if out.Reasons == nil {
		out.Reasons = []string{}
	}
	for i, tk := range p.OpenFailedTasks {
		if i == 10 {
			break
		}
		out.OpenFailedTasks = append(out.OpenFailedTasks, taskView(tk))
	}
	now := time.Now()
	var b textBuilder
	if p.Protected {
		if t.opts.AllowWrites || t.opts.AllowRestorePoints {
			out.Guidance = fmt.Sprintf("Before an authorized change, use create_restore_point on %s and verify that the Mark is archived. A safety check alone does not create a restore point.", d.Name)
		} else {
			out.Guidance = fmt.Sprintf("This check did not create a restore point. Before a risky change, save a Mark for %s in the Rowsafe dashboard and verify that it is archived.", d.Name)
		}
		window := ""
		if p.RecoveryWindowStart != nil {
			window = " from " + p.RecoveryWindowStart.UTC().Format(time.RFC3339)
		}
		if protocol.EngineHas(d.Engine, protocol.FeaturePointInTime) {
			b.line("PROTECTED: %s can be restored to any point%s up to about now (%s last copied %s, last backup %s, last restore test passed %s).",
				d.Name, window, changeLog(d.Engine), ago(p.WALLastArchivedAt, now), ago(p.LastBackupAt, now), ago(p.LastDrillPassedAt, now))
		} else {
			b.line("PROTECTED: %s can be restored to its latest backup (%s; %s keeps no change log, so a Mark is a fresh backup) and the last restore test passed %s.",
				d.Name, ago(p.LastBackupAt, now), engineName(d), ago(p.LastDrillPassedAt, now))
		}
	} else {
		out.Guidance = "Pause the change. Review the failed checks and any failed tasks with get_task. Resolve the cause and repeat safety_check before relying on recovery."
		b.line("NOT PROTECTED: %s (status %s). If a destructive operation goes wrong, it may not be recoverable:", d.Name, p.Status)
		for _, r := range p.Reasons {
			b.line("- %s", r)
		}
	}
	if sc := p.SecondCopy; sc != nil {
		out.SecondCopy = &StorageSecondCopyView{State: sc.State, Summary: sc.Summary}
		b.line("Second copy: %s", cmpOr(sc.Summary, sc.State))
	}
	for _, tk := range out.OpenFailedTasks {
		b.line("Unresolved failed task: %s %s %s%s", tk.ID, tk.Type, tk.Status, errSuffix(tk.Error))
	}
	b.line("Next: %s", out.Guidance)
	return text(b), out, nil
}

func (t *tools) listRestorePoints(ctx context.Context, _ *sdk.CallToolRequest, in databaseInput) (*sdk.CallToolResult, RestorePointsOutput, error) {
	d, err := t.c.Database(ctx, in.Database)
	if err != nil {
		return nil, RestorePointsOutput{}, apiError(err)
	}
	points, err := t.c.RestorePoints(ctx, d.ID)
	if err != nil {
		return nil, RestorePointsOutput{}, apiError(err)
	}
	out := RestorePointsOutput{Database: d.Name, RestorePoints: []RestorePointView{}}
	now := time.Now()
	var b textBuilder
	if len(points) == 0 {
		b.line("No restore points for %s.", d.Name)
	}
	for i, p := range points {
		if i == 100 {
			b.line("… and %d older", len(points)-i)
			break
		}
		v := restorePointView(d.Name, p)
		out.RestorePoints = append(out.RestorePoints, v)
		line := fmt.Sprintf("%s: %s, requested %s by %s%s", v.Name, v.Status, ago(&v.RequestedAt, now), orDash(v.CreatedBy), lsnSuffix(v.LSN))
		if v.RestoreFromBackup != "" {
			line += ", restore from backup " + v.RestoreFromBackup
		}
		b.line("%s", line)
	}
	return text(b), out, nil
}

func lsnSuffix(lsn string) string {
	if lsn == "" {
		return ""
	}
	return ", LSN " + lsn
}

func (t *tools) createRestorePoint(ctx context.Context, _ *sdk.CallToolRequest, in restorePointInput) (*sdk.CallToolResult, RestorePointResult, error) {
	d, err := t.c.Database(ctx, in.Database)
	if err != nil {
		return nil, RestorePointResult{}, apiError(err)
	}
	name := in.Name
	if name == "" {
		name = "agent-" + time.Now().UTC().Format("20060102-150405")
	}
	task, err := t.c.CreateRestorePoint(ctx, d.ID, name)
	if err != nil {
		return nil, RestorePointResult{}, apiError(err)
	}
	wait := defaultRestorePointWait
	if in.WaitSeconds != nil {
		wait = time.Duration(*in.WaitSeconds) * time.Second
	}
	wait = min(wait, t.opts.MaxWait)
	deadline := time.Now().Add(wait)
	for !finished(task.Status) && time.Until(deadline) > 0 {
		select {
		case <-ctx.Done():
			return nil, RestorePointResult{}, fmt.Errorf("stopped waiting for restore point %q (task %s continues; check list_restore_points): %w", name, task.ID, ctx.Err())
		case <-time.After(min(time.Second, time.Until(deadline))):
		}
		if task, err = t.c.Task(ctx, task.ID); err != nil {
			return nil, RestorePointResult{}, fmt.Errorf("restore point %q was requested, but reading its task failed: %w", name, apiError(err))
		}
	}

	out := RestorePointResult{RestorePointView: RestorePointView{Database: d.Name, Name: name, Status: protocol.RestorePointPending, TaskID: task.ID, RequestedAt: task.CreatedAt}}
	if points, err := t.c.RestorePoints(ctx, d.ID); err == nil {
		for _, p := range points {
			if p.Name == name {
				out.RestorePointView = restorePointView(d.Name, p)
				break
			}
		}
	}
	out.Confirmed = out.Status == protocol.RestorePointArchived
	var b textBuilder
	switch {
	case out.Confirmed:
		out.Guidance = fmt.Sprintf("Tell the user: restore point %q on %s is in the backup repository. If the operation goes wrong, stop and tell them they can Rewind to it in the Rowsafe dashboard (restore a copy at the Mark %s, then bring the missing rows back, or rewind the whole database), or with `rowsafe rewind copy %s --mark %s`. Never attempt the restore yourself.", name, d.Name, name, shellArg(d.Name), name)
		b.line("Restore point %q on %s is ARCHIVED (confirmed in the backup repository)%s.", name, d.Name, lsnSuffix(out.LSN))
	case out.Status == protocol.RestorePointUnconfirmed:
		out.Guidance = "The restore point was written, but its WAL was not confirmed in the repository in time, so it may not be restorable yet. WAL archiving may be slow or failing: run safety_check, tell the user, and don't proceed with a destructive operation without their explicit OK."
		b.line("Restore point %q on %s is UNCONFIRMED: created%s, but not confirmed in the backup repository%s.", name, d.Name, lsnSuffix(out.LSN), errSuffix(task.Error))
	case task.Status == protocol.StatusFailed || task.Status == protocol.StatusLost || task.Status == protocol.StatusCancelled:
		out.TaskError = truncate(task.Error, maxErrorBytes)
		out.Guidance = "The restore point was NOT created. Tell the user and don't proceed with a destructive operation without their explicit OK. Check safety_check and fleet_health for the cause."
		b.line("Restore point %q on %s FAILED (task %s %s)%s", name, d.Name, task.ID, task.Status, errSuffix(task.Error))
	default:
		out.Guidance = fmt.Sprintf("Not confirmed yet. Check again with list_restore_points (or get_task %s) and wait for status archived before the destructive operation.", task.ID)
		b.line("Restore point %q on %s is still %s (task %s %s).", name, d.Name, out.Status, task.ID, task.Status)
	}
	b.line("Next: %s", out.Guidance)
	return text(b), out, nil
}
