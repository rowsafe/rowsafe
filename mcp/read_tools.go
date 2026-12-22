package mcp

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/rowsafe/rowsafe/client"
	"github.com/rowsafe/rowsafe/protocol"
)

// ---- inputs ----

type noInput struct{}

type databaseInput struct {
	Database string `json:"database" jsonschema:"database name or ID"`
}

type listInput struct {
	Database string `json:"database" jsonschema:"database name or ID"`
	Limit    int    `json:"limit,omitempty" jsonschema:"how many to return, newest first"`
}

type listTasksInput struct {
	Database string `json:"database,omitempty" jsonschema:"only this database (name or ID); when omitted, the whole organization"`
	Status   string `json:"status,omitempty" jsonschema:"only tasks in this status"`
	Type     string `json:"type,omitempty" jsonschema:"only tasks of this type"`
	Limit    int    `json:"limit,omitempty" jsonschema:"how many to return, newest first"`
}

type getTaskInput struct {
	TaskID       string `json:"task_id" jsonschema:"task ID (task_...)"`
	LogTailBytes int    `json:"log_tail_bytes,omitempty" jsonschema:"how much of the end of the task log to include; 0 for the default"`
}

// ---- outputs ----

type HostsOutput struct {
	Hosts            []HostView            `json:"hosts"`
	PermissionReport *HostPermissionReport `json:"permission_report,omitempty"`
}

type DatabasesOutput struct {
	Databases []DatabaseSummary `json:"databases"`
}

type BackupsOutput struct {
	Database string       `json:"database"`
	Backups  []BackupView `json:"backups"`
}

type DrillsOutput struct {
	Database string      `json:"database"`
	Drills   []DrillView `json:"drills"`
}

type TasksOutput struct {
	Tasks []TaskView `json:"tasks"`
}

type DatabaseDetail struct {
	Name          string        `json:"name"`
	ID            string        `json:"id"`
	Host          string        `json:"host"`
	HostID        string        `json:"host_id"`
	Status        string        `json:"status"`
	Health        string        `json:"health" jsonschema:"ok, warning or critical"`
	Port          int           `json:"port"`
	SocketDir     string        `json:"socket_dir"`
	RetentionFull int           `json:"retention_full" jsonschema:"full backups kept; older ones and the WAL only they need are expired"`
	ScheduleFull  string        `json:"schedule_full" jsonschema:"cron, UTC"`
	ScheduleDiff  string        `json:"schedule_diff" jsonschema:"cron, UTC; empty means disabled"`
	ScheduleDrill string        `json:"schedule_drill" jsonschema:"cron, UTC"`
	CreatedAt     time.Time     `json:"created_at"`
	Engine        string        `json:"engine" jsonschema:"database engine identifier"`
	Version       string        `json:"version,omitempty" jsonschema:"the database server's version"`
	Postgres      *PostgresView `json:"postgres,omitempty" jsonschema:"PostgreSQL only: its settings relevant to archiving and its databases"`
	WAL           *WALView      `json:"wal,omitempty"`
	RecentBackups []BackupView  `json:"recent_backups"`
	LastFull      *BackupView   `json:"last_full_backup,omitempty"`
	RecentDrills  []DrillView   `json:"recent_drills"`
	RecentTasks   []TaskView    `json:"recent_tasks"`
	Problems      []Problem     `json:"problems"`
}

type PostgresView struct {
	Version               string            `json:"version"`
	DataDirectory         string            `json:"data_directory"`
	TotalSizeBytes        int64             `json:"total_size_bytes"`
	InRecovery            bool              `json:"in_recovery"`
	WalLevel              string            `json:"wal_level"`
	ArchiveMode           string            `json:"archive_mode"`
	ArchiveTimeoutSeconds int               `json:"archive_timeout_seconds"`
	PendingRestart        []string          `json:"pending_restart,omitempty"`
	Databases             []protocol.DBInfo `json:"databases,omitempty"`
}

func (t *tools) addReadTools(s *sdk.Server) {
	sdk.AddTool(s, &sdk.Tool{
		Name: "get_org",
		Description: t.scopedText(
			"Shows the current organization, plan, limits, usage, and the permissions of this connection. Read-only.",
			"Shows the Rowsafe organization this connection acts for: its plan, plan limits (max hosts and databases), current usage, and how changes you make with request_change run: as whom (the person who connected you), with what rights, and within what budget. Read-only.",
		),
		Annotations: readOnly("Organization and plan"),
	}, t.getOrg)

	sdk.AddTool(s, &sdk.Tool{
		Name:        "list_hosts",
		Description: "Lists enrolled hosts, agent versions, heartbeat and update status. With permissions_for, shows what one host allows the agent to do, missing dependencies and reasons for unavailable actions. Read-only.",
		Annotations: readOnly("List hosts"),
	}, t.listHosts)

	sdk.AddTool(s, &sdk.Tool{
		Name:        "list_databases",
		Description: "Lists every database server Rowsafe protects or is adopting, with a health summary for each: engine, status, version and size, the last backup and last full backup (with age), the last restore test (Proof, drill) and whether it passed, continuous backup (PostgreSQL's WAL, MySQL's binary log or MongoDB's oplog: last copied, failure counts, whether it is failing), and one-line problems. Read-only.",
		Annotations: readOnly("List databases"),
	}, t.listDatabases)

	sdk.AddTool(s, &sdk.Tool{
		Name:        "get_database",
		Description: "Shows one database in depth: engine and version, status, host, socket and port, retention and cron schedules (UTC), for PostgreSQL the settings relevant to archiving (wal_level, archive_mode, pending restart), continuous backup stats (WAL, binary log or oplog), recent backups, recent restore tests (drills), recent tasks, and its problems with next actions. Read-only.",
		Annotations: readOnly("Show database"),
	}, t.getDatabase)

	sdk.AddTool(s, &sdk.Tool{
		Name:        "list_backups",
		Description: "Lists a database's finished backups, newest first: label, type (full, diff or incr), start and finish time, age, database size and bytes stored in the bucket. Only backups still in the repository's history are listed; retention expires older ones.",
		Annotations: readOnly("List backups"),
		InputSchema: inputSchema[listInput](func(p map[string]*jsonschema.Schema) {
			p["limit"].Minimum, p["limit"].Maximum, p["limit"].Default = ptr(1.0), ptr(100.0), []byte("20")
		}),
	}, t.listBackups)

	sdk.AddTool(s, &sdk.Tool{
		Name:        "list_drills",
		Description: "Lists a database's restore tests (Proof; task type drill), newest first. A restore test restores the latest backup plus the change log copied since (WAL, binary log or oplog) into a scratch server on the host and compares databases and table (or collection) counts with production. Shows pass/fail, the backup used, the point in time recovered to, duration, and any failures or warnings.",
		Annotations: readOnly("List restore tests"),
		InputSchema: inputSchema[listInput](func(p map[string]*jsonschema.Schema) {
			p["limit"].Minimum, p["limit"].Maximum, p["limit"].Default = ptr(1.0), ptr(50.0), []byte("10")
		}),
	}, t.listDrills)

	sdk.AddTool(s, &sdk.Tool{
		Name:        "list_tasks",
		Description: "Lists tasks (inspect, adopt, check, backup, drill (the restore test), restore_point, restart, maintenance (a health fix a person applied), security_scan and security_fix (a security check, and a security change a person made), and the rewind_* tasks a person started from Rewind), newest first, for the whole organization or one database, optionally filtered by status and type. Shows who queued them (scheduler or a person), status, timing and the first line of any error. Read-only.",
		Annotations: readOnly("List tasks"),
		InputSchema: inputSchema[listTasksInput](func(p map[string]*jsonschema.Schema) {
			p["status"].Enum = []any{protocol.StatusQueued, protocol.StatusRunning, protocol.StatusSucceeded, protocol.StatusFailed, protocol.StatusLost, protocol.StatusCancelled}
			p["type"].Enum = []any{protocol.TaskInspect, protocol.TaskAdopt, protocol.TaskCheck, protocol.TaskBackup, protocol.TaskDrill, protocol.TaskRestorePoint,
				protocol.TaskRestart, protocol.TaskMaintenance, protocol.TaskRewindCopy, protocol.TaskRewindDrop, protocol.TaskRewindCompare,
				protocol.TaskRewindRows, protocol.TaskRewindInPlace, protocol.TaskRewindUndo, protocol.TaskRewindCleanup,
				protocol.TaskSecurityScan, protocol.TaskSecurityFix}
			p["limit"].Minimum, p["limit"].Maximum, p["limit"].Default = ptr(1.0), ptr(100.0), []byte("20")
		}),
	}, t.listTasks)

	sdk.AddTool(s, &sdk.Tool{
		Name: "get_task",
		Description: "Shows one task: status, timing, error, its typed result (an adopt plan or what was applied, a backup, a restore test report, a restart, a verification, or a recovery comparison with table counts and skipped tables), the end of its log, and the suggested next step. " +
			"done is false while the task is queued or running; backups and restore tests of large databases can run for hours. Read-only.",
		Annotations: readOnly("Show task"),
		InputSchema: inputSchema[getTaskInput](func(p map[string]*jsonschema.Schema) {
			p["log_tail_bytes"].Minimum, p["log_tail_bytes"].Maximum = ptr(0.0), ptr(float64(maxLogTail))
		}),
	}, t.getTask)

	sdk.AddTool(s, &sdk.Tool{
		Name: "fleet_health",
		Description: "Shows hosts, databases, latest backup and restore test per database, and problems ranked by severity with the next step. " +
			"Covers: offline agents, stale or missing backups (none in 26h, no full in 8 days), failing continuous backup (WAL, binary log or oplog), a database the agent can't reach, failed or overdue restore tests, databases not yet adopted or awaiting a restart, failed verification, recently failed or lost tasks, tasks never picked up, rolled-back or failed agent updates, and plan limits. Read-only.",
		Annotations: readOnly("Fleet health"),
	}, t.fleetHealth)
}

// ---- handlers ----

func (t *tools) getOrg(ctx context.Context, _ *sdk.CallToolRequest, _ noInput) (*sdk.CallToolResult, OrgView, error) {
	o, err := t.c.Org(ctx)
	if err != nil {
		return nil, OrgView{}, apiError(err)
	}
	v := OrgView{ID: o.ID, Name: o.Name, Plan: o.Plan, Limits: o.Limits, Usage: o.Usage, PlanPeriodEnd: o.PlanPeriodEnd, AgentAutonomy: o.AgentAutonomy}
	var b textBuilder
	b.line("Organization %s (%s), %s plan", o.Name, o.ID, o.Plan)
	b.line("Hosts: %d of %d. Databases: %d of %d.", o.Usage.Hosts, o.Limits.MaxHosts, o.Usage.Databases, o.Limits.MaxDatabases)
	if o.PlanPeriodEnd != nil {
		b.line("Current billing period ends %s.", o.PlanPeriodEnd.Format("2006-01-02"))
	}
	if t.opts.OAuth && !t.opts.AllowWrites {
		// Organization policies cannot grant this OAuth connection write access.
		v.AgentAutonomy = nil
		if t.opts.AllowRestorePoints {
			b.line("This connection can read information and save named restore points. Other changes require the Rowsafe dashboard.")
		} else {
			b.line("This connection is read-only. Changes require the Rowsafe dashboard.")
		}
	} else {
		b.line("%s", autonomyLine(o.AgentAutonomy))
	}
	return text(b), v, nil
}

// dollars is cents as dollars: 1000 -> "$10", 1050 -> "$10.50".
func dollars(cents int64) string {
	if cents%100 == 0 {
		return fmt.Sprintf("$%d", cents/100)
	}
	return fmt.Sprintf("$%d.%02d", cents/100, cents%100)
}

// autonomyLine says how changes you make run, and as whom.
func autonomyLine(a *protocol.AgentAutonomy) string {
	if a == nil {
		a = &protocol.AgentAutonomy{}
	}
	budget := "There is no spending limit for AI agents"
	if a.BudgetCents != nil {
		budget = fmt.Sprintf("Within a %s monthly budget: agents' servers cost %s a month now", dollars(*a.BudgetCents), dollars(a.SpendCents))
		if a.RemainingCents != nil {
			budget += fmt.Sprintf(", %s left", dollars(*a.RemainingCents))
		}
	}
	extra := ""
	if protocol.NormalizeAutonomyLevel(cmpOr(a.Level, protocol.AutonomyDefault)) == protocol.AutonomyBudget {
		owner := "An owner"
		if a.SetBy != "" {
			owner = a.SetBy
		}
		extra = fmt.Sprintf("%s also lets any AI agent create Rowsafe Cloud servers on their behalf (create_cloud_server), and, on servers an agent created this way, databases for an app, who can connect and clones, %s. ", owner, lowerFirst(budget))
		budget = ""
	}
	if a.AsksFirst {
		return strings.TrimSpace(asksFirstLine(a) + extra)
	}
	who := "the person who connected you"
	if a.ActingAs != "" {
		who = a.ActingAs + " (who connected you)"
	}
	line := fmt.Sprintf("AI agents: you act as %s, right away, with exactly their rights in the dashboard, like a CLI token: request_change (and create_cloud_server, cloud_firewall, apply_fix) make the change at once, or Rowsafe refuses it and says why (for example, a member's changes: an owner or admin makes them). ", who)
	if budget != "" {
		line += budget + "; a first payment is made by an owner at a checkout link. "
	}
	return line + extra + "Rowsafe saves a Mark before risky changes, needs a backup before anything that can't be undone, and leaves comparing a server's key to a person in the dashboard. " +
		"Confirm disruptive, destructive or paid changes with the user in chat before making them, and only make what the user asked for or agreed to."
}

// asksFirstLine: this agent's connection or key was made before agents
// could act as their person, so Rowsafe refuses its changes until that
// person lets it act.
func asksFirstLine(a *protocol.AgentAutonomy) string {
	who := "the person who connected you"
	if a.ActingAs != "" {
		who = a.ActingAs
	}
	return fmt.Sprintf("AI agents: you were connected before Rowsafe let AI agents act as the person who connected them (or with a key another key made), so Rowsafe refuses the changes you make with request_change. "+
		"To let you act as them, %s clicks \"Let it act as me\" in Rowsafe (Settings → Connected apps, or API keys), or connects you again. ", who)
}

// lowerFirst lowercases an ASCII first letter.
func lowerFirst(s string) string {
	if s != "" && s[0] >= 'A' && s[0] <= 'Z' {
		return string(s[0]+'a'-'A') + s[1:]
	}
	return s
}

func (t *tools) listHosts(ctx context.Context, _ *sdk.CallToolRequest, in hostsInput) (*sdk.CallToolResult, HostsOutput, error) {
	if ref := strings.TrimSpace(in.PermissionsFor); ref != "" {
		return t.hostPermissions(ctx, ref)
	}
	hosts, err := t.c.Hosts(ctx)
	if err != nil {
		return nil, HostsOutput{}, apiError(err)
	}
	now := time.Now()
	out := HostsOutput{Hosts: []HostView{}}
	var b textBuilder
	if len(hosts) == 0 && t.opts.OAuth {
		b.line("No hosts enrolled. Connect a server in the Rowsafe dashboard.")
	} else if len(hosts) == 0 {
		b.line("No hosts enrolled. Install Rowsafe on one with `rowsafe hosts add USER@SERVER` (over SSH from the user's computer; the installer asks its questions there), or `curl -fsSL https://rowsafe.sh | sudo sh -s -- --account` on the server.")
	}
	for _, h := range hosts {
		out.Hosts = append(out.Hosts, hostView(h, now))
		state := "online"
		if !online(h, now) {
			state = "OFFLINE"
		}
		line := fmt.Sprintf("%s (%s): %s, last seen %s, agent %s, channel %s", h.Hostname, h.ID, state, ago(h.LastSeenAt, now),
			orDash(h.AgentVersion), h.UpdateChannel)
		if h.PinnedVersion != "" {
			line += ", pinned to " + h.PinnedVersion
		}
		if u := h.LastUpdate; u != nil {
			line += fmt.Sprintf(", last update %s %s", u.State, u.ToVersion)
			if u.Error != "" {
				line += ": " + firstLine(u.Error, 120)
			}
		}
		b.line("%s", line)
	}
	return text(b), out, nil
}

func (t *tools) listDatabases(ctx context.Context, _ *sdk.CallToolRequest, _ noInput) (*sdk.CallToolResult, DatabasesOutput, error) {
	dbs, err := t.c.Databases(ctx)
	if err != nil {
		return nil, DatabasesOutput{}, apiError(err)
	}
	hosts, err := t.c.Hosts(ctx)
	if err != nil {
		return nil, DatabasesOutput{}, apiError(err)
	}
	now := time.Now()
	byID := hostsByID(hosts)
	out := DatabasesOutput{Databases: []DatabaseSummary{}}
	var b textBuilder
	if len(dbs) == 0 && t.opts.OAuth {
		b.line("No databases connected yet. Call get_started to help the user connect one (nothing secret goes through the chat).")
	} else if len(dbs) == 0 {
		b.line("No databases registered. `rowsafe hosts add USER@SERVER` (or the installer, `%s`) sets one up on its server; or register one with plan_adoption (`rowsafe adopt NAME --host HOST`). get_started lists every way, Rowsafe Cloud included.", InstallCommand)
	}
	for _, s := range t.gather(ctx, dbs) {
		sum := summarize(s, byID[s.db.HostID], now)
		out.Databases = append(out.Databases, sum)
		b.line("%s", summaryLine(sum, now, s.backupErr != nil))
		for _, p := range sum.Problems {
			b.line("    - %s", p)
		}
	}
	return text(b), out, nil
}

func hostsByID(hosts []protocol.Host) map[string]*protocol.Host {
	m := make(map[string]*protocol.Host, len(hosts))
	for i := range hosts {
		m[hosts[i].ID] = &hosts[i]
	}
	return m
}

func summarize(s dbState, host *protocol.Host, now time.Time) DatabaseSummary {
	d := s.db
	sum := DatabaseSummary{Name: d.Name, ID: d.ID, Host: d.Hostname, Status: d.Status, WAL: walView(d.Archiver, now),
		Engine: protocol.NormalizeEngine(d.Engine), Version: d.EngineVersion}
	if d.Inspect != nil {
		sum.Version, sum.SizeBytes = cmpOr(sum.Version, d.Inspect.ServerVersion), d.Inspect.TotalSizeBytes
	}
	if sum.Engine == protocol.EnginePostgreSQL {
		sum.PostgresVersion = sum.Version
	}
	if len(s.backups) > 0 {
		sum.LastBackup = ptr(backupView(s.backups[0], now))
	}
	for _, bk := range s.backups {
		if bk.Type == protocol.BackupFull {
			sum.LastFullBackup = ptr(backupView(bk, now))
			break
		}
	}
	if len(s.drills) > 0 {
		sum.LastDrill = ptr(drillView(s.drills[0], now))
	}
	problems := assessDatabase(s, host, now)
	sortProblems(problems)
	sum.Health = worst(problems)
	for _, p := range problems {
		sum.Problems = append(sum.Problems, p.Severity+": "+p.Summary)
	}
	return sum
}

func summaryLine(s DatabaseSummary, now time.Time, backupUnknown bool) string {
	var parts []string
	parts = append(parts, fmt.Sprintf("%s on %s: %s, health %s", s.Name, s.Host, s.Status, strings.ToUpper(s.Health)))
	if s.Version != "" {
		parts = append(parts, fmt.Sprintf("%s %s, %s", protocol.EngineDisplayName(s.Engine), s.Version, humanBytes(s.SizeBytes)))
	} else {
		parts = append(parts, protocol.EngineDisplayName(s.Engine))
	}
	if backupUnknown {
		parts = append(parts, "backup history unavailable")
	} else if s.LastBackup != nil {
		parts = append(parts, fmt.Sprintf("last backup %s %s", s.LastBackup.Type, ago(&s.LastBackup.FinishedAt, now)))
	} else if s.Status == protocol.DBActive {
		parts = append(parts, "no backup yet")
	}
	if s.LastDrill != nil {
		res := "passed"
		if !s.LastDrill.Passed {
			res = "FAILED"
		}
		parts = append(parts, fmt.Sprintf("last restore test %s %s", res, ago(&s.LastDrill.At, now)))
	}
	if w := s.WAL; w != nil {
		wal := cmpOr(changeLog(s.Engine), "change log") + " last copied " + ago(w.LastArchivedAt, now)
		if w.Failing {
			wal += " (ARCHIVING FAILING)"
		}
		parts = append(parts, wal)
	}
	return strings.Join(parts, "; ")
}

func (t *tools) getDatabase(ctx context.Context, _ *sdk.CallToolRequest, in databaseInput) (*sdk.CallToolResult, DatabaseDetail, error) {
	d, err := t.c.Database(ctx, in.Database)
	if err != nil {
		return nil, DatabaseDetail{}, apiError(err)
	}
	var host *protocol.Host
	if hosts, err := t.c.Hosts(ctx); err == nil {
		host = hostsByID(hosts)[d.HostID]
	}
	now := time.Now()
	s := t.gather(ctx, []protocol.Database{d})[0]
	problems := assessDatabase(s, host, now)
	sortProblems(problems)
	t.scopeProblems(problems)
	out := DatabaseDetail{
		Name: d.Name, ID: d.ID, Host: d.Hostname, HostID: d.HostID, Status: d.Status, Health: worst(problems),
		Port: d.Port, SocketDir: d.SocketDir, RetentionFull: d.RetentionFull,
		ScheduleFull: d.ScheduleFull, ScheduleDiff: d.ScheduleDiff, ScheduleDrill: d.ScheduleDrill, CreatedAt: d.CreatedAt,
		WAL: walView(d.Archiver, now), RecentBackups: []BackupView{}, RecentDrills: []DrillView{}, RecentTasks: []TaskView{},
		Problems: problems, Engine: protocol.NormalizeEngine(d.Engine), Version: d.EngineVersion,
	}
	if out.Problems == nil {
		out.Problems = []Problem{}
	}
	if in := d.Inspect; in != nil {
		pv := &PostgresView{
			Version: in.ServerVersion, DataDirectory: in.DataDirectory, TotalSizeBytes: in.TotalSizeBytes, InRecovery: in.InRecovery,
			WalLevel: in.WalLevel, ArchiveMode: in.ArchiveMode, ArchiveTimeoutSeconds: in.ArchiveTimeoutSeconds,
			PendingRestart: in.PendingRestart, Databases: in.Databases,
		}
		if len(pv.Databases) > maxInspectDBs {
			pv.Databases = pv.Databases[:maxInspectDBs]
		}
		out.Version = cmpOr(out.Version, in.ServerVersion)
		if out.Engine == protocol.EnginePostgreSQL {
			out.Postgres = pv
		}
	}
	for i, bk := range s.backups {
		if i < 5 {
			out.RecentBackups = append(out.RecentBackups, backupView(bk, now))
		}
		if bk.Type == protocol.BackupFull && out.LastFull == nil {
			out.LastFull = ptr(backupView(bk, now))
		}
	}
	for i, dr := range s.drills {
		if i < 3 {
			out.RecentDrills = append(out.RecentDrills, drillView(dr, now))
		}
	}
	for i, tk := range s.tasks {
		if i < 10 {
			out.RecentTasks = append(out.RecentTasks, taskView(tk))
		}
	}

	var b textBuilder
	b.line("%s (%s) on %s: %s, health %s", d.Name, d.ID, d.Hostname, d.Status, strings.ToUpper(out.Health))
	b.line("Socket %s port %d. Retention: %d full backups. Schedules (UTC): full %q, diff %q, restore test (drill) %q.",
		d.SocketDir, d.Port, d.RetentionFull, d.ScheduleFull, d.ScheduleDiff, d.ScheduleDrill)
	if out.Postgres == nil && out.Version != "" {
		b.line("%s %s.", protocol.EngineDisplayName(out.Engine), out.Version)
	}
	if pv := out.Postgres; pv != nil {
		b.line("PostgreSQL %s, %s, data directory %s; wal_level=%s archive_mode=%s archive_timeout=%ds",
			pv.Version, humanBytes(pv.TotalSizeBytes), pv.DataDirectory, pv.WalLevel, pv.ArchiveMode, pv.ArchiveTimeoutSeconds)
		if len(pv.PendingRestart) > 0 {
			b.line("Pending restart for: %s", strings.Join(pv.PendingRestart, ", "))
		}
	}
	if w := out.WAL; w != nil {
		b.line("%s: last copied %s, %d copied, %d failed (last failure %s)%s", cmpOr(changeLog(out.Engine), "Continuous backup"), ago(w.LastArchivedAt, now), w.ArchivedCount,
			w.FailedCount, ago(w.LastFailedAt, now), map[bool]string{true: " - ARCHIVING FAILING", false: ""}[w.Failing])
		if w.ReportError != "" {
			b.line("  agent can't read archiver stats: %s", firstLine(w.ReportError, 200))
		}
	}
	for _, bk := range out.RecentBackups {
		b.line("Backup %s %s finished %s, %s stored", bk.Type, bk.Label, ago(&bk.FinishedAt, now), humanBytes(bk.RepoSizeBytes))
	}
	if out.LastFull != nil && (len(out.RecentBackups) == 0 || out.LastFull.Label != out.RecentBackups[0].Label) {
		b.line("Last full backup %s finished %s", out.LastFull.Label, ago(&out.LastFull.FinishedAt, now))
	}
	for _, dr := range out.RecentDrills {
		b.line("Restore test (Proof) %s %s (backup %s)", passFail(dr.Passed), ago(&dr.At, now), dr.BackupLabel)
	}
	for _, tk := range out.RecentTasks {
		b.line("Task %s %s %s, created %s%s", tk.ID, tk.Type, tk.Status, ago(&tk.CreatedAt, now), errSuffix(tk.Error))
	}
	writeProblems(&b, problems)
	return text(b), out, nil
}

func (t *tools) listBackups(ctx context.Context, _ *sdk.CallToolRequest, in listInput) (*sdk.CallToolResult, BackupsOutput, error) {
	backups, err := t.c.Backups(ctx, in.Database, clamp(in.Limit, 20, 100))
	if err != nil {
		return nil, BackupsOutput{}, apiError(err)
	}
	now := time.Now()
	out := BackupsOutput{Database: in.Database, Backups: []BackupView{}}
	var b textBuilder
	if len(backups) == 0 {
		b.line("No backups of %s yet.", in.Database)
	}
	for _, bk := range backups {
		v := backupView(bk, now)
		out.Backups = append(out.Backups, v)
		b.line("%s %-4s finished %s (%s), took %s, database %s, stored %s", v.Label, v.Type, v.FinishedAt.UTC().Format("2006-01-02 15:04Z"),
			ago(&v.FinishedAt, now), v.FinishedAt.Sub(v.StartedAt).Round(time.Second), humanBytes(v.SizeBytes), humanBytes(v.RepoSizeBytes))
	}
	return text(b), out, nil
}

func (t *tools) listDrills(ctx context.Context, _ *sdk.CallToolRequest, in listInput) (*sdk.CallToolResult, DrillsOutput, error) {
	drills, err := t.c.Drills(ctx, in.Database, clamp(in.Limit, 10, 50))
	if err != nil {
		return nil, DrillsOutput{}, apiError(err)
	}
	now := time.Now()
	out := DrillsOutput{Database: in.Database, Drills: []DrillView{}}
	var b textBuilder
	if len(drills) == 0 {
		b.line("No restore tests of %s yet.", in.Database)
	}
	for _, d := range drills {
		v := drillView(d, now)
		out.Drills = append(out.Drills, v)
		line := fmt.Sprintf("%s %s: %s, backup %s, %s restored in %s, %d databases compared (task %s)",
			v.At.UTC().Format("2006-01-02 15:04Z"), ago(&v.At, now), passFail(v.Passed), v.BackupLabel, humanBytes(v.RestoredBytes),
			(time.Duration(v.DurationSeconds) * time.Second).String(), v.Databases, v.TaskID)
		if v.RecoveredTo != nil {
			line += ", recovered to " + v.RecoveredTo.UTC().Format(time.RFC3339)
		}
		b.line("%s", line)
		for _, f := range v.Failures {
			b.line("    x %s", f)
		}
		for _, w := range v.Warnings {
			b.line("    ! %s", w)
		}
	}
	return text(b), out, nil
}

func (t *tools) listTasks(ctx context.Context, _ *sdk.CallToolRequest, in listTasksInput) (*sdk.CallToolResult, TasksOutput, error) {
	limit := clamp(in.Limit, 20, 100)
	tasks, err := t.c.AllTasks(ctx, client.TaskQuery{Database: in.Database, Status: in.Status, Type: in.Type, Limit: limit})
	if err != nil {
		return nil, TasksOutput{}, apiError(err)
	}
	now := time.Now()
	out := TasksOutput{Tasks: []TaskView{}}
	var b textBuilder
	if len(tasks) == 0 {
		b.line("No matching tasks.")
	}
	for _, tk := range tasks {
		v := taskView(tk)
		out.Tasks = append(out.Tasks, v)
		who := ""
		if v.Scheduled {
			who = " (scheduled)"
		}
		dur := ""
		if v.DurationSeconds > 0 {
			dur = ", took " + (time.Duration(v.DurationSeconds) * time.Second).String()
		}
		b.line("%s %s %s%s on %s, created %s%s%s", v.ID, v.Type, v.Status, who, orDash(cmpOr(v.Database, v.DatabaseID)),
			ago(&v.CreatedAt, now), dur, errSuffix(v.Error))
	}
	return text(b), out, nil
}

func (t *tools) getTask(ctx context.Context, _ *sdk.CallToolRequest, in getTaskInput) (*sdk.CallToolResult, TaskDetail, error) {
	tk, err := t.c.Task(ctx, in.TaskID)
	if err != nil {
		return nil, TaskDetail{}, apiError(err)
	}
	n := in.LogTailBytes
	if n <= 0 {
		n = defaultLogTail
	}
	d := taskDetail(tk, min(n, maxLogTail))
	if !t.opts.AllowWrites {
		if tk.Status == protocol.StatusFailed && (tk.Type == protocol.TaskBackup || tk.Type == protocol.TaskDrill || tk.Type == protocol.TaskCheck || tk.Type == protocol.TaskAdopt) {
			d.Next = "Inspect the error and task log. Resolve the cause with the server administrator, then retry from the Rowsafe dashboard and check the new task."
		} else if tk.Type == protocol.TaskAdopt && tk.Status == protocol.StatusSucceeded {
			switch {
			case d.Adopt == nil:
				d.Next = "The setup task finished without a readable result. Check get_database before deciding how to proceed."
			case !d.Adopt.Applied:
				d.Next = "This is a read-only plan. No settings changed. Review the plan and any required restart with the user. To apply it, use Turn on backups in the Rowsafe dashboard."
			case d.Adopt.RestartRequired:
				d.Next = "Settings were applied. Coordinate the required restart with the server administrator. After the restart, check list_tasks for verification and use safety_check to confirm protection."
			default:
				d.Next = "Settings were applied. Check list_tasks for verification and use safety_check to confirm protection."
			}
		}
	}
	return text(taskText(d)), d, nil
}

// FleetHealth is fleet_health's result.
type FleetHealth struct {
	CheckedAt time.Time       `json:"checked_at"`
	Healthy   bool            `json:"healthy" jsonschema:"no critical or warning problems"`
	Summary   string          `json:"summary"`
	Hosts     int             `json:"hosts"`
	Databases int             `json:"databases"`
	Active    int             `json:"active_databases"`
	Critical  int             `json:"critical"`
	Warnings  int             `json:"warnings"`
	Problems  []Problem       `json:"problems"`
	Hostnames []string        `json:"hostnames,omitempty"`
	Inventory []FleetDatabase `json:"inventory,omitempty"`
}

func (t *tools) fleetHealth(ctx context.Context, req *sdk.CallToolRequest, _ noInput) (*sdk.CallToolResult, FleetHealth, error) {
	hosts, err := t.c.Hosts(ctx)
	if err != nil {
		return nil, FleetHealth{}, apiError(err)
	}
	dbs, err := t.c.Databases(ctx)
	if err != nil {
		return nil, FleetHealth{}, apiError(err)
	}
	now := time.Now()
	out := FleetHealth{CheckedAt: now.UTC(), Hosts: len(hosts), Databases: len(dbs), Problems: []Problem{}}
	byID := hostsByID(hosts)
	dbsOnHost := map[string][]string{}
	for _, d := range dbs {
		dbsOnHost[d.HostID] = append(dbsOnHost[d.HostID], d.Name)
		if d.Status == protocol.DBActive {
			out.Active++
		}
	}
	for _, h := range hosts {
		if req != nil {
			out.Hostnames = append(out.Hostnames, h.Hostname)
		}
		out.Problems = append(out.Problems, assessHost(h, dbsOnHost[h.ID], now)...)
	}
	for _, s := range t.gather(ctx, dbs) {
		if req != nil {
			out.Inventory = append(out.Inventory, fleetDatabase(s, now))
		}
		for _, p := range assessDatabase(s, byID[s.db.HostID], now) {
			if p.Kind != "host_offline" { // the host's own problem lists its databases
				out.Problems = append(out.Problems, p)
			}
		}
	}
	if o, err := t.c.Org(ctx); err == nil {
		if o.Limits.MaxDatabases > 0 && o.Usage.Databases >= o.Limits.MaxDatabases {
			out.Problems = append(out.Problems, Problem{Severity: sevInfo, Kind: "plan_limit",
				Summary:    fmt.Sprintf("the %s plan's database limit is reached (%d of %d)", o.Plan, o.Usage.Databases, o.Limits.MaxDatabases),
				NextAction: "Registering another database fails with 402 until the user upgrades the plan in the dashboard."})
		}
		if o.Limits.MaxHosts > 0 && o.Usage.Hosts >= o.Limits.MaxHosts {
			out.Problems = append(out.Problems, Problem{Severity: sevInfo, Kind: "plan_limit",
				Summary:    fmt.Sprintf("the %s plan's host limit is reached (%d of %d)", o.Plan, o.Usage.Hosts, o.Limits.MaxHosts),
				NextAction: "Enrolling another host fails until the user upgrades the plan in the dashboard."})
		}
	}
	sortProblems(out.Problems)
	if req != nil {
		t.scopeProblems(out.Problems)
	}
	for _, p := range out.Problems {
		switch p.Severity {
		case sevCritical:
			out.Critical++
		case sevWarning:
			out.Warnings++
		}
	}
	out.Healthy = out.Critical == 0 && out.Warnings == 0
	out.Summary = fmt.Sprintf("%d hosts, %d databases (%d active): %d critical, %d warning(s)", out.Hosts, out.Databases, out.Active, out.Critical, out.Warnings)
	if out.Databases == 0 {
		out.Summary += ". Nothing connected yet: call get_started to help the user connect a first database."
	} else if out.Healthy {
		out.Summary += ". No critical or warning conditions detected. Use safety_check before a change."
	}
	var b textBuilder
	b.line("%s", out.Summary)
	if len(out.Hostnames) > 0 {
		b.line("Hosts: %s", strings.Join(out.Hostnames, ", "))
	}
	for _, v := range out.Inventory {
		backup, proof := v.BackupStatus, v.RestoreTestStatus
		if v.LastBackup != nil {
			backup += " (" + v.LastBackup.UTC().Format(time.RFC3339) + ")"
		}
		if v.LastRestoreTest != nil {
			proof += " (" + v.LastRestoreTest.UTC().Format(time.RFC3339) + ")"
		}
		b.line("%s on %s (%s, %s) · backup %s · restore test %s", v.Database, v.Host, protocol.EngineDisplayName(v.Engine), v.Status, backup, proof)
	}
	writeProblems(&b, out.Problems)
	return text(b), out, nil
}

// ---- text helpers ----

func text(b textBuilder) *sdk.CallToolResult {
	return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: strings.TrimRight(b.String(), "\n")}}}
}

func writeProblems(b *textBuilder, ps []Problem) {
	if len(ps) == 0 {
		return
	}
	b.line("")
	b.line("Problems:")
	for _, p := range ps {
		where := p.Database
		if where == "" {
			where = "host " + p.Host
		}
		b.line("- [%s] %s: %s", strings.ToUpper(p.Severity), where, p.Summary)
		if p.Detail != "" {
			b.line("    %s", p.Detail)
		}
		b.line("    Next: %s", p.NextAction)
		if p.Command != "" {
			b.line("    Command: %s", p.Command)
		}
		if p.Tool != "" {
			b.line("    Tool: %s", p.Tool)
		}
		if p.TaskID != "" {
			b.line("    Task: %s", p.TaskID)
		}
	}
}

func taskText(d TaskDetail) textBuilder {
	var b textBuilder
	now := time.Now()
	b.line("Task %s: %s %s on %s, created %s%s", d.ID, d.Type, strings.ToUpper(d.Status), orDash(cmpOr(d.Database, d.DatabaseID)),
		ago(&d.CreatedAt, now), map[bool]string{true: " by the scheduler", false: ""}[d.Scheduled])
	if d.DurationSeconds > 0 {
		b.line("Took %s.", time.Duration(d.DurationSeconds)*time.Second)
	}
	if a := d.Adopt; a != nil {
		if a.PostgresVersion != "" && a.WalLevel != "" {
			b.line("PostgreSQL %s, %s, data directory %s; wal_level=%s archive_mode=%s", a.PostgresVersion, humanBytes(a.TotalSizeBytes),
				a.DataDirectory, a.WalLevel, a.ArchiveMode)
		}
		if a.Applied {
			b.line("Applied:")
		} else {
			b.line("Plan (read-only; nothing has been changed yet):")
		}
		if len(a.Plan) == 0 {
			b.line("  (no changes needed)")
		}
		for _, c := range a.Plan {
			if c.Kind == "setting" {
				restart := ""
				if c.Restart {
					restart = "   [needs PostgreSQL restart]"
				}
				b.line("  ~ %s: %s -> %s%s", c.Setting, orDash(c.From), cmpOr(c.To, "(reset)"), restart)
			} else {
				b.line("  + %s", c.Description)
			}
		}
		for _, w := range a.Warnings {
			b.line("  ! %s", w)
		}
		if a.Applied && a.RestartRequired {
			b.line("PostgreSQL restart required.")
		}
	}
	if r := d.Restart; r != nil && r.Restarted {
		b.line("Restarted %s in %.1fs; archive_mode is %s", cmpOr(r.Unit, "the database"), float64(r.DurationMs)/1000, cmpOr(r.ArchiveMode, "unknown"))
	}
	if r := d.Backup; r != nil {
		b.line("Backup %s (%s): %s database, %s stored, took %s", r.Label, r.Type, humanBytes(r.SizeBytes), humanBytes(r.RepoSizeBytes),
			r.StoppedAt.Sub(r.StartedAt).Round(time.Second))
	}
	if r := d.Drill; r != nil {
		b.line("Restore test (Proof) %s: restored backup %s (%s) in %s", passFail(r.Passed), r.BackupLabel, humanBytes(r.RestoredBytes),
			(time.Duration(r.DurationSeconds) * time.Second).String())
		if r.RecoveredTo != nil {
			b.line("Recovered to the last transaction at %s", r.RecoveredTo.UTC().Format(time.RFC3339))
		}
		for _, db := range r.Databases {
			mark := "ok"
			if !db.Present {
				mark = "MISSING"
			}
			b.line("  %s %s tables %d/%d", db.Name, mark, db.RestoredTables, db.SourceTables)
		}
		for _, w := range r.Warnings {
			b.line("  ! %s", w)
		}
		for _, f := range r.Failures {
			b.line("  x %s", f)
		}
	}
	if r := d.RestorePoint; r != nil {
		state := "created, NOT confirmed in the backup repository"
		if r.Archived {
			state = "archived (confirmed in the backup repository)"
		}
		b.line("Restore point %q at LSN %s: %s", r.Name, r.LSN, state)
	}
	writeRewindResult(&b, d)
	if d.CheckOK != nil {
		b.line("WAL check: %s", map[bool]string{true: "OK, WAL reaches the repository", false: "not OK"}[*d.CheckOK])
	}
	if d.Error != "" {
		b.line("Error: %s", d.Error)
	}
	if d.Next != "" {
		b.line("Next: %s", d.Next)
	}
	if d.LogTail != "" {
		if d.LogTruncated {
			b.line("Log (last %d of %d bytes):", len(d.LogTail), d.LogBytes)
		} else {
			b.line("Log:")
		}
		b.line("%s", strings.TrimRight(d.LogTail, "\n"))
	}
	return b
}

func clamp(n, def, max int) int {
	switch {
	case n <= 0:
		return def
	case n > max:
		return max
	}
	return n
}

func orDash(s string) string { return cmpOr(s, "-") }

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func passFail(ok bool) string {
	if ok {
		return "PASSED"
	}
	return "FAILED"
}

func errSuffix(e string) string {
	if e == "" {
		return ""
	}
	return ": " + firstLine(e, 160)
}
