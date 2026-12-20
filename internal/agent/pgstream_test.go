package agent

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rowsafe/rowsafe/internal/objstore/fakes3"
	"github.com/rowsafe/rowsafe/internal/pgbackrest"
	"github.com/rowsafe/rowsafe/internal/pgstream"
	"github.com/rowsafe/rowsafe/protocol"
)

// TestMain lets the test binary stand in for rowsafe-agent as the
// restore_command of the restores below (rowsafe-agent wal-get ...).
func TestMain(m *testing.M) {
	if len(os.Args) == 6 && os.Args[1] == "wal-get" && os.Args[2] == "--config" {
		code, msg := pgstream.RunWALGet(context.Background(), os.Args[3], os.Args[4], os.Args[5])
		if msg != "" {
			fmt.Fprintln(os.Stderr, msg)
		}
		os.Exit(code)
	}
	os.Exit(m.Run())
}

func TestPGBackupMethodConfig(t *testing.T) {
	t.Setenv("ROWSAFE_URL", "https://rowsafe.example")
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if want := map[bool]string{true: PGBackupStream, false: PGBackupPgBackRest}[isWindows]; cfg.PGBackupMethod != want {
		t.Errorf("default method %q, want %q", cfg.PGBackupMethod, want)
	}
	t.Setenv("ROWSAFE_PG_BACKUP_METHOD", "Stream")
	t.Setenv("ROWSAFE_PG_STREAM_DATABASES", " shop , blog")
	if cfg, err = ConfigFromEnv(); err != nil || cfg.PGBackupMethod != PGBackupStream || strings.Join(cfg.PGStreamDatabases, ",") != "shop,blog" {
		t.Errorf("cfg %q %q, %v", cfg.PGBackupMethod, cfg.PGStreamDatabases, err)
	}
	t.Setenv("ROWSAFE_PG_BACKUP_METHOD", "barman")
	if _, err := ConfigFromEnv(); err == nil {
		t.Error("an unknown method must be refused")
	}
}

const isWindows = false // the tests below don't run on Windows (initdb, Unix sockets)

func TestStreamedAndRefusals(t *testing.T) {
	a := &Agent{cfg: Config{PGBackupMethod: PGBackupPgBackRest, PGStreamDatabases: []string{"shop"}}}
	shop := protocol.DatabaseSpec{ID: "db1", Name: "shop", Stanza: "shop", Engine: protocol.EnginePostgreSQL}
	blog := protocol.DatabaseSpec{ID: "db2", Name: "blog", Stanza: "blog", Engine: protocol.EnginePostgreSQL}
	my := protocol.DatabaseSpec{ID: "db3", Name: "shop", Engine: protocol.EngineMySQL}
	if !a.streamed(shop) || a.streamed(blog) || a.streamed(my) {
		t.Fatal("streamed() picks the wrong databases")
	}
	for typ, refused := range map[string]bool{
		protocol.TaskBackup: false, protocol.TaskDrill: false, protocol.TaskRestorePoint: false, protocol.TaskRewindCopy: false,
		protocol.TaskRewindInPlace: true, protocol.TaskRewindUndo: true, protocol.TaskStandbyCreate: true,
		protocol.TaskUpgrade: true, protocol.TaskForkRestore: true, protocol.TaskFilesBackup: true, protocol.TaskSafeCopy: true,
	} {
		err := a.streamRefusal(&protocol.Task{Type: typ, Database: &shop})
		if (err != nil) != refused {
			t.Errorf("%s: refusal %v, want refused=%v", typ, err, refused)
		}
		if err != nil && !strings.Contains(err.Error(), "isn't available with this server's backup method yet") {
			t.Errorf("%s: unclear refusal %v", typ, err)
		}
		if err := a.streamRefusal(&protocol.Task{Type: typ, Database: &blog}); err != nil {
			t.Errorf("%s on a pgBackRest database refused: %v", typ, err)
		}
	}
	second := &protocol.Task{Type: protocol.TaskBackup, Database: &shop, Params: []byte(fmt.Sprintf(`{"type":"full","repo":%d}`, protocol.RepoSecond))}
	if err := a.streamRefusal(second); err == nil {
		t.Error("a backup to the second copy must be refused")
	}
	if _, err := a.streamBackup(context.Background(), shop, protocol.BackupDiff, &taskLog{}); err == nil ||
		!strings.Contains(err.Error(), "full backups only") {
		t.Errorf("diff backup: %v", err)
	}
}

// TestStreamAgentEndToEnd runs the agent's own tasks on a scratch cluster
// with the stream method: check, a full backup, a Mark, a drill (Proof) and
// a Restore a copy to the Mark, all through a fake S3 bucket.
func TestStreamAgentEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("starts PostgreSQL clusters")
	}
	bin := pgBinDir(t)
	t.Setenv("LC_ALL", "C") // macOS: the agent's pg_ctl inherits it (the postmaster refuses other locales)
	root := t.TempDir()
	sock, err := os.MkdirTemp("/tmp", "rss")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sock) })
	data := filepath.Join(root, "data")
	run := func(name string, args ...string) {
		t.Helper()
		cmd := exec.Command(filepath.Join(bin, name), args...)
		cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
	}
	run("initdb", "-D", data, "-U", "postgres", "-A", "trust", "--no-sync")
	port := 56600 + os.Getpid()%300
	if err := appendFile(filepath.Join(data, "postgresql.conf"),
		fmt.Sprintf("listen_addresses = ''\nunix_socket_directories = '%s'\nport = %d\nfsync = off\n", sock, port)); err != nil {
		t.Fatal(err)
	}
	run("pg_ctl", "-D", data, "-l", filepath.Join(root, "log"), "-w", "start")
	t.Cleanup(func() {
		cmd := exec.Command(filepath.Join(bin, "pg_ctl"), "-D", data, "-m", "immediate", "stop")
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		_ = cmd.Run()
	})

	srv := fakes3.New("bkt")
	t.Cleanup(srv.Close)
	state := t.TempDir()
	drills, err := os.MkdirTemp("/tmp", "rsd") // short: the drill's socket lives there
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(drills) })
	cfg := Config{PGBackupMethod: PGBackupStream, PGUser: "postgres", PGBinDir: bin, StateDir: state,
		DrillDir: drills, DrillPort: port + 1, RewindDir: filepath.Join(drills, "rw"), RestorePointTimeout: time.Minute,
		Repo: pgbackrest.Repo{Endpoint: "http://" + srv.Host(), Bucket: srv.Bucket, Key: "k", KeySecret: "s",
			PathPrefix: "/rowsafe", Region: "us-east-1", CipherPass: "correct horse battery staple"}}
	a := New(cfg, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	db := protocol.DatabaseSpec{ID: "db_stream", Name: "shop", Stanza: "shop", Engine: protocol.EnginePostgreSQL,
		Port: port, SocketDir: sock, RetentionFull: 2}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer a.streamWait() // after cancel: the shippers have stopped before t.TempDir is removed
	defer cancel()
	a.streamRun(ctx) // as Run does: the shippers stop with ctx

	step := func(name string, fn func(tl *taskLog) error) {
		t.Helper()
		tl := &taskLog{}
		err := fn(tl)
		t.Logf("---- %s\n%s", name, tl.String())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	sql := func(q string) {
		t.Helper()
		conn, err := a.target(db).Connect(ctx, "postgres")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(ctx)
		if _, err := conn.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	step("adopt (plan)", func(tl *taskLog) error {
		res, err := a.streamAdopt(ctx, db, protocol.AdoptParams{}, tl)
		if err != nil {
			return err
		}
		// A default PostgreSQL streams as it is; only a limit on the WAL a
		// slot may hold is proposed, without a restart.
		if res.RestartRequired || len(res.Plan) != 1 || res.Plan[0].Setting != "max_slot_wal_keep_size" || res.Plan[0].Restart {
			t.Fatalf("plan %+v", res.Plan)
		}
		return nil
	})
	step("adopt (apply)", func(tl *taskLog) error {
		res, err := a.streamAdopt(ctx, db, protocol.AdoptParams{Apply: true}, tl)
		if err == nil && (!res.Applied || res.RestartRequired) {
			t.Fatalf("apply %+v", res)
		}
		return err
	})
	var keep string
	query1(t, ctx, a, db, `SHOW max_slot_wal_keep_size`, &keep)
	if keep == "-1" || keep == "" {
		t.Fatalf("max_slot_wal_keep_size is still %q", keep)
	}
	step("check", func(tl *taskLog) error {
		res, err := a.streamCheck(ctx, db, tl)
		if err == nil && !res.OK {
			t.Fatal("check not OK")
		}
		return err
	})
	if stats := a.streamArchiver(ctx, db); stats.ArchiveMode != "on" || stats.Error != "" {
		t.Fatalf("heartbeat archiver stats %+v", stats)
	}
	// The heartbeat tells the control plane how the database is backed up.
	a.mu.Lock()
	a.watched = []protocol.DatabaseSpec{db}
	a.mu.Unlock()
	if got := a.archiverStats(ctx); len(got) != 1 || got[0].BackupMethod != protocol.BackupMethodStream || got[0].DatabaseID != db.ID {
		t.Fatalf("heartbeat archivers %+v", got)
	}
	sql(`CREATE TABLE items (id int PRIMARY KEY)`)
	sql(`INSERT INTO items SELECT generate_series(1, 100)`)
	var label string
	step("full backup", func(tl *taskLog) error {
		res, err := a.streamBackup(ctx, db, protocol.BackupFull, tl)
		if err == nil && (res.Label == "" || res.WALStart == "" || res.SizeBytes == 0) {
			t.Fatalf("backup result %+v", res)
		}
		if err == nil {
			label = res.Label
		}
		return err
	})
	sql(`INSERT INTO items SELECT generate_series(101, 200)`)
	step("Mark", func(tl *taskLog) error {
		res, err := a.streamRestorePoint(ctx, db, protocol.RestorePointParams{Name: "before-mistake"}, tl)
		if err == nil && !res.Archived {
			t.Fatalf("restore point %+v", res)
		}
		return err
	})
	sql(`DELETE FROM items WHERE id > 50`)
	step("drill", func(tl *taskLog) error {
		res, err := a.drillFrom(ctx, db, "drill_1", protocol.RepoPrimary, tl)
		if err == nil && !res.Passed {
			t.Fatalf("drill %+v", res)
		}
		return err
	})
	step("restore a copy to the Mark", func(tl *taskLog) error {
		res, err := a.rewindCopy(ctx, db, protocol.RewindCopyParams{CopyID: "copy1",
			Target: protocol.RewindTarget{Mark: "before-mistake", BackupSet: label}, Expires: time.Now().Add(time.Hour)}, tl)
		if err != nil {
			return err
		}
		r, ok := a.rewindState().get(res.CopyID)
		if !ok {
			t.Fatal("no copy record")
		}
		if _, err := os.Stat(filepath.Join(r.Dir, walGetConfigName)); !os.IsNotExist(err) {
			t.Errorf("restore_command's settings were left next to the copy: %v", err)
		}
		conn, err := a.copyTarget(r).Connect(ctx, "postgres")
		if err != nil {
			return err
		}
		defer conn.Close(ctx)
		var n int
		if err := conn.QueryRow(ctx, `SELECT count(*) FROM items`).Scan(&n); err != nil {
			return err
		}
		if n != 200 {
			t.Fatalf("the copy has %d rows, want the 200 at the Mark", n)
		}
		return nil
	})
}

func query1(t *testing.T, ctx context.Context, a *Agent, db protocol.DatabaseSpec, q string, dest ...any) {
	t.Helper()
	conn, err := a.target(db).Connect(ctx, "postgres")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if err := conn.QueryRow(ctx, q).Scan(dest...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func TestSlotKeepLimit(t *testing.T) {
	for free, want := range map[int64]string{0: "1GB", 2 << 30: "1GB", 40 << 30: "10GB", 1 << 42: "100GB"} {
		if got := slotKeepLimit(free); got != want {
			t.Errorf("slotKeepLimit(%d) = %s, want %s", free, got, want)
		}
	}
}

// TestStreamRefusesSecondEntryForOneServer: two database entries for one
// PostgreSQL server would take turns on its replication slot.
func TestStreamRefusesSecondEntryForOneServer(t *testing.T) {
	a := &Agent{cfg: Config{PGBackupMethod: PGBackupStream, PGUser: "postgres", StateDir: t.TempDir()},
		log: slog.New(slog.DiscardHandler)}
	ctx, cancel := context.WithCancel(context.Background())
	// Registered after t.TempDir, so it runs first: the shippers started
	// here have stopped writing their state before the folder is removed.
	t.Cleanup(func() {
		cancel()
		a.streamWait()
	})
	a.streamRun(ctx)
	one := protocol.DatabaseSpec{ID: "db1", Name: "shop", Stanza: "shop", Engine: protocol.EnginePostgreSQL, Port: 1, SocketDir: "/nonexistent"}
	two := one
	two.ID, two.Name, two.Stanza, two.SocketDir = "db2", "shop-again", "shop2", "/nonexistent/"
	if _, err := a.shipperFor(one); err != nil {
		t.Fatal(err)
	}
	if _, err := a.shipperFor(two); err == nil || !strings.Contains(err.Error(), "same PostgreSQL server") {
		t.Fatalf("a second entry for the same server: %v", err)
	}
	other := two
	other.Port = 2
	if _, err := a.shipperFor(other); err != nil {
		t.Fatalf("another server: %v", err)
	}
}
