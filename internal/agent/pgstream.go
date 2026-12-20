package agent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rowsafe/rowsafe/internal/pginspect"
	"github.com/rowsafe/rowsafe/internal/pglocal"
	"github.com/rowsafe/rowsafe/internal/pgstream"
	"github.com/rowsafe/rowsafe/protocol"
)

// PostgreSQL backups without pgBackRest ("stream", internal/pgstream): base
// backups over the replication protocol and WAL streamed from a replication
// slot, written by the agent itself. pgBackRest has no Windows build, so
// this is how Windows servers are backed up; on Linux pgBackRest stays the
// default and the stream method is chosen with ROWSAFE_PG_BACKUP_METHOD
// (all PostgreSQL databases of the agent) or ROWSAFE_PG_STREAM_DATABASES
// (some, by name or stanza).
//
// The seam: runTask asks streamed(db) and sends adopt, check, backup and
// restore_point here; drills and Restore a copy restore through
// streamBackups (drillSource.backups, rewind_copy.go); the heartbeat's
// archiving report comes from the database's shipper. Everything that still
// needs pgBackRest is refused for these databases with a plain sentence
// (streamRefusal) rather than half done.

// Backup methods (ROWSAFE_PG_BACKUP_METHOD).
const (
	PGBackupPgBackRest = protocol.BackupMethodPgBackRest
	PGBackupStream     = protocol.BackupMethodStream
)

// pgBackupMethodFromEnv reads ROWSAFE_PG_BACKUP_METHOD (default pgbackrest,
// stream on Windows) and ROWSAFE_PG_STREAM_DATABASES.
func pgBackupMethodFromEnv(c *Config) error {
	def := PGBackupPgBackRest
	if runtime.GOOS == "windows" {
		def = PGBackupStream
	}
	c.PGBackupMethod = strings.ToLower(env("ROWSAFE_PG_BACKUP_METHOD", def))
	if c.PGBackupMethod != PGBackupPgBackRest && c.PGBackupMethod != PGBackupStream {
		return fmt.Errorf("ROWSAFE_PG_BACKUP_METHOD must be %q or %q", PGBackupPgBackRest, PGBackupStream)
	}
	if runtime.GOOS == "windows" && c.PGBackupMethod != PGBackupStream {
		return errors.New("ROWSAFE_PG_BACKUP_METHOD=pgbackrest isn't available on Windows (pgBackRest has no Windows build)")
	}
	c.PGStreamDatabases = nil
	for _, n := range strings.Split(env("ROWSAFE_PG_STREAM_DATABASES", ""), ",") {
		if n = strings.TrimSpace(n); n != "" {
			c.PGStreamDatabases = append(c.PGStreamDatabases, n)
		}
	}
	return nil
}

// streamed reports whether db's backups use the stream method.
func (a *Agent) streamed(db protocol.DatabaseSpec) bool {
	if !isPostgres(db) {
		return false
	}
	return a.cfg.PGBackupMethod == PGBackupStream ||
		slices.Contains(a.cfg.PGStreamDatabases, db.Name) || slices.Contains(a.cfg.PGStreamDatabases, db.Stanza)
}

// streamTasks are the PostgreSQL tasks that work with the stream method.
// Everything else still runs pgBackRest (rewind in place, standby servers,
// the second copy, forks, upgrades, safe copies...) or isn't wired to this
// method yet (Files).
var streamTasks = []string{
	protocol.TaskInspect, protocol.TaskAdopt, protocol.TaskCheck, protocol.TaskBackup, protocol.TaskDrill,
	protocol.TaskRestorePoint, protocol.TaskRestart, protocol.TaskMaintenance, protocol.TaskSettings,
	protocol.TaskSecurityScan, protocol.TaskSecurityFix, protocol.TaskRewindCopy, protocol.TaskRewindDrop,
	protocol.TaskRewindCompare, protocol.TaskRewindRows, protocol.TaskRewindCleanup, protocol.TaskPooling,
	protocol.TaskPoolerRetarget, protocol.TaskDBAdmin, protocol.TaskBackupPassphrase, protocol.TaskServerCertificate,
}

// errStreamUnsupported says plainly what this backup method can't do yet.
func errStreamUnsupported(what string) error {
	return fmt.Errorf("%s isn't available with this server's backup method yet (Rowsafe's own PostgreSQL backups, used on Windows); "+
		"backups, Marks, restore tests and restored copies work", what)
}

// streamRefusal refuses a task the stream method can't run (nil: go on).
func (a *Agent) streamRefusal(task *protocol.Task) error {
	if task.Database == nil || !a.streamed(*task.Database) {
		return nil
	}
	if !slices.Contains(streamTasks, task.Type) {
		return errStreamUnsupported(strings.ReplaceAll(task.Type, "_", " "))
	}
	if (task.Type == protocol.TaskBackup || task.Type == protocol.TaskDrill) && taskRepo(task) == protocol.RepoSecond {
		return errStreamUnsupported("a second backup copy")
	}
	return nil
}

// streamSource is how the stream method reaches db: the same socket and
// user as everything else, with a replication connection beside.
func (a *Agent) streamSource(db protocol.DatabaseSpec) (pgstream.Source, error) {
	t := a.target(db)
	cfg, err := pglocal.Config(t.SocketDir, t.Port, t.User, "postgres")
	if err != nil {
		return pgstream.Source{}, err
	}
	cfg.RuntimeParams["application_name"] = "rowsafe-agent"
	return pgstream.Source{Conn: cfg}, nil
}

// streamStore opens db's folder in the bucket.
func (a *Agent) streamStore(db protocol.DatabaseSpec) (*pgstream.Store, error) {
	repo, err := a.dbRepo(db)
	if err != nil {
		return nil, err
	}
	return pgstream.OpenStore(repo, db.Stanza)
}

// ---- shippers: one per database, as long as the agent runs ----

type streamShipper struct {
	sh     *pgstream.Shipper
	db     protocol.DatabaseSpec
	cancel context.CancelFunc
	seen   time.Time
}

// streamState is the agent's shippers (Agent.stream).
type streamState struct {
	mu       sync.Mutex
	ctx      context.Context // the agent's run: shippers stop with it, not with a task
	shippers map[string]*streamShipper
	running  sync.WaitGroup // the shippers' goroutines (streamWait)
}

// streamRun ties the shippers to the agent's run context (Run; the first
// heartbeat when Run didn't, as in tests).
func (a *Agent) streamRun(ctx context.Context) {
	a.stream.mu.Lock()
	defer a.stream.mu.Unlock()
	if a.stream.ctx == nil {
		run, cancel := context.WithCancel(context.WithoutCancel(ctx))
		context.AfterFunc(ctx, cancel)
		a.stream.ctx = run
	}
}

// streamIdleStop stops the shipper of a database the control plane stopped
// mentioning (removed, or moved to another server). Its replication slot
// stays: WAL is kept until a shipper reads it again (reported by Pulse as a
// slot holding disk).
var streamIdleStop = 30 * time.Minute

// shipperFor returns db's shipper, starting it with the agent's run context
// when it isn't running.
func (a *Agent) shipperFor(db protocol.DatabaseSpec) (*pgstream.Shipper, error) {
	src, err := a.streamSource(db)
	if err != nil {
		return nil, err
	}
	a.stream.mu.Lock()
	defer a.stream.mu.Unlock()
	if a.stream.shippers == nil {
		a.stream.shippers = map[string]*streamShipper{}
	}
	m := a.stream.shippers
	if s := m[db.ID]; s != nil {
		s.seen, s.db = time.Now(), db
		return s.sh, nil
	}
	// One PostgreSQL server, one stream: two entries would take turns on
	// the same replication slot, each seeing the other's progress as a gap.
	key, newID := streamClusterKey(db), ""
	if len(m) > 0 {
		newID = a.streamSystemID(db)
	}
	for _, o := range m {
		if o.db.ID != db.ID && streamClusterKey(o.db) == key {
			return nil, fmt.Errorf("%s is the same PostgreSQL server as %s, which Rowsafe already backs up: remove one of the two entries",
				cmp.Or(db.Name, db.ID), cmp.Or(o.db.Name, o.db.ID))
		}
		if id := o.sh.Status().SystemID; id != "" && id == newID {
			return nil, fmt.Errorf("%s is the same PostgreSQL server (system identifier %s) as %s, which Rowsafe already backs up: remove one of the two entries",
				cmp.Or(db.Name, db.ID), id, cmp.Or(o.db.Name, o.db.ID))
		}
	}
	ctx := a.stream.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithCancel(ctx)
	sh := pgstream.NewShipper(pgstream.ShipperConfig{
		Source:   src,
		Store:    func() (*pgstream.Store, error) { return a.streamStore(db) },
		SpoolDir: filepath.Join(a.cfg.StateDir, "pgstream", db.ID),
		Log:      a.log.With("database_id", db.ID, "stanza", db.Stanza),
	})
	m[db.ID] = &streamShipper{sh: sh, db: db, cancel: cancel, seen: time.Now()}
	a.stream.running.Go(func() { sh.Run(ctx) })
	return sh, nil
}

// streamWait waits for the shippers to stop, once their context is done
// (the agent's run, or stopIdleShippers): after it, nothing writes in their
// spool folders any more.
func (a *Agent) streamWait() { a.stream.running.Wait() }

// streamClusterKey says where db's server listens (its socket file).
func streamClusterKey(db protocol.DatabaseSpec) string {
	return filepath.Clean(db.SocketDir) + "/.s.PGSQL." + strconv.Itoa(db.Port)
}

// streamSystemID is db's server's system identifier ("" when it can't be
// read now).
func (a *Agent) streamSystemID(db protocol.DatabaseSpec) string {
	src, err := a.streamSource(db)
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	id, err := src.SystemID(ctx)
	if err != nil {
		return ""
	}
	return id
}

// stopIdleShippers stops the shippers of databases no longer watched.
func (a *Agent) stopIdleShippers(watched []protocol.DatabaseSpec) {
	a.stream.mu.Lock()
	defer a.stream.mu.Unlock()
	for id, s := range a.stream.shippers {
		if slices.ContainsFunc(watched, func(d protocol.DatabaseSpec) bool { return d.ID == id }) {
			continue
		}
		if time.Since(s.seen) > streamIdleStop {
			s.cancel()
			delete(a.stream.shippers, id)
		}
	}
}

// streamArchiver is the heartbeat's archiving report for a streamed
// database (ctx: the heartbeat loop's, which lasts as long as the agent).
func (a *Agent) streamArchiver(ctx context.Context, db protocol.DatabaseSpec) protocol.ArchiverStats {
	a.streamRun(ctx)
	stats := protocol.ArchiverStats{DatabaseID: db.ID}
	sh, err := a.shipperFor(db)
	if err != nil {
		stats.Error = err.Error()
		return stats
	}
	var slot *pgstream.SlotState
	if src, err := a.streamSource(db); err == nil {
		sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		if s, err := src.SlotState(sctx); err == nil {
			slot = &s
		}
		cancel()
	}
	stats = sh.Status().ArchiverStats(slot)
	stats.DatabaseID = db.ID
	return stats
}

// ---- tasks ----

// streamAdopt plans (and applies) what streaming needs: nothing on a
// PostgreSQL with its default settings, no archive_command and no
// restart. Settings that are off (wal_level=minimal, max_wal_senders=0)
// are turned on with ALTER SYSTEM and need a restart.
func (a *Agent) streamAdopt(ctx context.Context, db protocol.DatabaseSpec, p protocol.AdoptParams, tl *taskLog) (*protocol.AdoptResult, error) {
	in, err := pginspect.Inspect(ctx, a.target(db))
	if err != nil {
		return nil, err
	}
	res := &protocol.AdoptResult{Inspect: in}
	tl.Printf("found PostgreSQL %s, data directory %s, %d databases, %s",
		in.ServerVersion, in.DataDirectory, len(in.Databases), humanBytes(in.TotalSizeBytes))
	src, err := a.streamSource(db)
	if err != nil {
		return res, err
	}
	st, err := src.ReadSettings(ctx)
	if err != nil {
		return res, err
	}
	if st.VersionNum < pgstream.MinVersion {
		return res, fmt.Errorf("PostgreSQL %s is too old for Rowsafe's backups on this server: it needs PostgreSQL 13 or newer", st.Version)
	}
	if !st.Replication {
		return res, errors.New("the user Rowsafe connects as can't stream WAL: it needs the REPLICATION privilege")
	}
	if p := st.SyncStandbyProblem(); p != "" {
		return res, errors.New(p)
	}
	settings := map[string]string{}
	add := func(name, from, to string, restart bool) {
		settings[name] = to
		res.Plan = append(res.Plan, protocol.Change{Kind: "setting", Description: "ALTER SYSTEM SET " + name,
			Setting: name, From: from, To: to, Restart: restart})
	}
	if st.WalLevel == "minimal" {
		add("wal_level", st.WalLevel, "replica", true)
	}
	if st.MaxWalSenders < 2 {
		add("max_wal_senders", strconv.Itoa(st.MaxWalSenders), "10", true)
	}
	if st.MaxSlots < 1 {
		add("max_replication_slots", strconv.Itoa(st.MaxSlots), "10", true)
	}
	if st.SlotKeepMB < 0 {
		// Without a limit, WAL the slot holds while the agent is away (or
		// after the database is removed from Rowsafe) can fill the disk.
		// With one, PostgreSQL drops it instead: the agent records a gap
		// and the next full backup starts a new restore window.
		res.Plan = append(res.Plan, protocol.Change{Kind: "setting",
			Description: "ALTER SYSTEM SET max_slot_wal_keep_size (so WAL kept for backups can never fill the disk)",
			Setting:     "max_slot_wal_keep_size", From: "-1", To: slotKeepLimit(freeBytesNear(in.DataDirectory))})
		settings["max_slot_wal_keep_size"] = res.Plan[len(res.Plan)-1].To
	}
	for _, c := range res.Plan {
		res.RestartRequired = res.RestartRequired || c.Restart
	}
	if !p.Apply {
		tl.Printf("plan only: %d changes, nothing was modified", len(res.Plan))
		return res, nil
	}
	if err := a.cfg.ValidateRepo(); err != nil {
		return res, err
	}
	if _, err := a.streamStore(db); err != nil {
		return res, err
	}
	if err := applySettings(ctx, a.target(db), settings, tl); err != nil {
		return res, err
	}
	if res.Inspect, err = pginspect.Inspect(ctx, a.target(db)); err != nil {
		return res, err
	}
	res.Applied = true
	if res.RestartRequired {
		tl.Printf("settings applied; PostgreSQL restart required before WAL can stream to the bucket")
		return res, nil
	}
	if len(settings) > 0 {
		tl.Printf("settings applied (no restart needed)")
	}
	if _, err := a.shipperFor(db); err != nil {
		return res, err
	}
	tl.Printf("WAL streams to the bucket from a replication slot (no archive_command, no restart)")
	return res, nil
}

// slotKeepLimit is the max_slot_wal_keep_size adopt proposes: a quarter of
// the free disk next to the data directory, 1 to 100 GB (1 GB when the
// free space isn't known).
func slotKeepLimit(free int64) string {
	gb := free / 4 >> 30
	return strconv.FormatInt(min(max(gb, 1), 100), 10) + "GB"
}

// streamCheck proves the path: WAL streams, and everything PostgreSQL has
// written so far is in the bucket.
func (a *Agent) streamCheck(ctx context.Context, db protocol.DatabaseSpec, tl *taskLog) (*protocol.CheckResult, error) {
	in, err := pginspect.Inspect(ctx, a.target(db))
	if err != nil {
		return nil, err
	}
	res := &protocol.CheckResult{Inspect: in}
	src, err := a.streamSource(db)
	if err != nil {
		return res, err
	}
	st, err := src.ReadSettings(ctx)
	if err != nil {
		return res, err
	}
	if err := st.Err(); err != nil {
		return res, err
	}
	sh, err := a.shipperFor(db)
	if err != nil {
		return res, err
	}
	wctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := sh.WaitStreaming(wctx); err != nil {
		return res, err
	}
	lsn, err := currentFlushLSN(ctx, src)
	if err != nil {
		return res, err
	}
	tl.Printf("WAL streams from the replication slot; waiting until everything up to %s is in the bucket", lsn)
	if err := sh.FlushTo(wctx, lsn); err != nil {
		return res, fmt.Errorf("WAL streams, but uploading it to the bucket didn't finish in time: %w", err)
	}
	res.OK = true
	tl.Printf("WAL streaming to the bucket works")
	return res, nil
}

func currentFlushLSN(ctx context.Context, src pgstream.Source) (pgstream.LSN, error) {
	conn, err := pgx.ConnectConfig(ctx, src.Conn.Copy())
	if err != nil {
		return 0, err
	}
	defer conn.Close(context.WithoutCancel(ctx))
	var s string
	if err := conn.QueryRow(ctx, `SELECT pg_current_wal_flush_lsn()::text`).Scan(&s); err != nil {
		return 0, err
	}
	return pgstream.ParseLSN(s)
}

// streamBackup takes a full backup and applies retention. Differential and
// incremental backups aren't needed for recovery (WAL streams all the
// time) and aren't made: the request fails with a plain reason.
func (a *Agent) streamBackup(ctx context.Context, db protocol.DatabaseSpec, typ string, tl *taskLog) (*protocol.BackupResult, error) {
	if typ != protocol.BackupFull {
		return nil, fmt.Errorf("this server's backup method takes full backups only (every change since streams to the bucket as it happens): %s backups aren't made", typ)
	}
	src, err := a.streamSource(db)
	if err != nil {
		return nil, err
	}
	st, err := a.streamStore(db)
	if err != nil {
		return nil, err
	}
	sh, err := a.shipperFor(db)
	if err != nil {
		return nil, err
	}
	wctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	err = sh.WaitStreaming(wctx)
	cancel()
	if err != nil {
		return nil, err
	}
	m, err := src.BaseBackup(ctx, st, pgstream.BackupOptions{WAL: sh, Logf: tl.Printf})
	if err != nil {
		return nil, err
	}
	sh.ClearGap(m.Epoch)
	if exp, err := pgstream.Expire(ctx, st, db.RetentionFull); err != nil {
		tl.Printf("removing old backups failed (it is tried again after the next backup): %v", err)
	} else if len(exp.Backups) > 0 || exp.Segments > 0 {
		tl.Printf("retention (%d full backups): removed %d backups, %d WAL files and %d Marks no restore can use any more",
			max(db.RetentionFull, 1), len(exp.Backups), exp.Segments, len(exp.Marks))
	}
	return &protocol.BackupResult{Label: m.Label, Type: protocol.BackupFull, StartedAt: m.StartedAt, StoppedAt: m.StoppedAt,
		SizeBytes: m.SizeBytes, RepoSizeBytes: m.RepoSizeBytes,
		WALStart: pgstream.SegmentName(m.StartTimeline, uint64(m.StartLSN)/m.SegmentSize, m.SegmentSize),
		WALStop:  pgstream.SegmentName(m.StopTimeline, uint64(m.StopLSN)/m.SegmentSize, m.SegmentSize)}, nil
}

// streamRestorePoint makes a Mark and waits until its WAL is in the bucket.
func (a *Agent) streamRestorePoint(ctx context.Context, db protocol.DatabaseSpec, p protocol.RestorePointParams, tl *taskLog) (*protocol.RestorePointResult, error) {
	if !restorePointNameRE.MatchString(p.Name) {
		return nil, fmt.Errorf("invalid restore point name %q", p.Name)
	}
	src, err := a.streamSource(db)
	if err != nil {
		return nil, err
	}
	st, err := a.streamStore(db)
	if err != nil {
		return nil, err
	}
	sh, err := a.shipperFor(db)
	if err != nil {
		return nil, err
	}
	mk, err := src.Mark(ctx, st, p.Name, markWAL{sh: sh, timeout: a.cfg.RestorePointTimeout, name: p.Name, tl: tl})
	if mk == nil {
		return nil, err
	}
	res := &protocol.RestorePointResult{Name: mk.Name, LSN: mk.LSN.String(), WALFile: mk.WALFile, CreatedAt: mk.CreatedAt}
	if err != nil {
		return res, err
	}
	saved := mk.SavedAt
	res.Archived, res.ArchivedAt = true, &saved
	tl.Printf("the restore point %q is in the bucket; it can be restored to", p.Name)
	return res, nil
}

// markWAL is the shipper as a Mark waits for it: with the task's timeout
// and a line in the task log.
type markWAL struct {
	sh      *pgstream.Shipper
	timeout time.Duration
	name    string
	tl      *taskLog
}

func (m markWAL) Epoch() string { return m.sh.Epoch() }

func (m markWAL) FlushTo(ctx context.Context, lsn pgstream.LSN) error {
	m.tl.Printf("created restore point %q at %s; waiting up to %s for its WAL to reach the bucket", m.name, lsn, m.timeout)
	fctx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()
	return m.sh.FlushTo(fctx, lsn)
}

// ---- restores (drills and copies) ----

// drillBackups is where a drill or a copy restores from when it isn't
// pgBackRest (drillSource.backups).
type drillBackups interface {
	// latest is the label of the backup a restore of the latest point starts from.
	latest(ctx context.Context) (string, error)
	// restore restores target (the zero target: the latest point) into
	// dataDir, tablespaces under tablespaceDir; the recovery settings make
	// PostgreSQL replay WAL from the bucket when it starts.
	restore(ctx context.Context, dataDir, tablespaceDir string, target protocol.RewindTarget, tl *taskLog) error
}

// streamBackups reads db's stream backups.
type streamBackups struct {
	a  *Agent
	db protocol.DatabaseSpec
}

func (a *Agent) streamBackups(db protocol.DatabaseSpec) drillBackups {
	return streamBackups{a: a, db: db}
}

func (s streamBackups) latest(ctx context.Context) (string, error) {
	st, err := s.a.streamStore(s.db)
	if err != nil {
		return "", err
	}
	m, err := pgstream.PickBackup(ctx, st, pgstream.Target{})
	return m.Label, err
}

// walGetConfigName is the file next to a restored data directory that
// restore_command (rowsafe-agent wal-get) reads: the bucket, its keys and
// passphrase (0600, deleted with the directory).
const walGetConfigName = "wal-get.json"

func (s streamBackups) restore(ctx context.Context, dataDir, tablespaceDir string, target protocol.RewindTarget, tl *taskLog) error {
	repo, err := s.a.dbRepo(s.db)
	if err != nil {
		return err
	}
	st, err := pgstream.OpenStore(repo, s.db.Stanza)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	cfgPath := filepath.Join(filepath.Dir(dataDir), walGetConfigName)
	cmd, err := pgstream.RestoreCommandLine(exe, cfgPath)
	if err != nil {
		return err
	}
	t := pgstream.Target{Mark: target.Mark, XID: target.XID, Time: target.Time, Timeline: target.Timeline}
	if pgstream.ValidLabel(target.BackupSet) && target.Mark == "" && target.Time == nil && target.XID == 0 {
		// A backup asked for by itself. With a Mark or a time, the backup
		// is picked here: the control plane doesn't know which run of WAL
		// (epoch) leads to the target.
		t.Backup = target.BackupSet
	}
	res, err := pgstream.Restore(ctx, st, pgstream.RestoreOptions{DataDir: dataDir, TablespaceDir: tablespaceDir, Target: t,
		RestoreCommand: cmd, Logf: tl.Printf})
	if err != nil && t.Backup != "" && strings.Contains(err.Error(), "no longer in the bucket") {
		// The control plane's pick may name a backup this method never
		// made: pick by the target instead.
		t.Backup = ""
		res, err = pgstream.Restore(ctx, st, pgstream.RestoreOptions{DataDir: dataDir, TablespaceDir: tablespaceDir, Target: t,
			RestoreCommand: cmd, Logf: tl.Printf})
	}
	if err != nil {
		return err
	}
	tl.Printf("restored backup %s (%s); PostgreSQL replays the WAL from the bucket when it starts", res.Backup.Label, humanBytes(res.RestoredBytes))
	return pgstream.WriteWALGetConfig(cfgPath, pgstream.WALGetConfig{Repo: repo, Stanza: s.db.Stanza, SegmentSize: res.Backup.SegmentSize,
		Epoch: res.Backup.Epoch})
}
