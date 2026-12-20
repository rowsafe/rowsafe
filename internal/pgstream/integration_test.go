package pgstream

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rowsafe/rowsafe/internal/objstore/fakes3"
)

// Integration tests: real PostgreSQL clusters of their own (initdb in a
// temporary directory, Unix socket only), a fake S3 bucket, and restores
// started with pg_ctl. They need initdb and pg_ctl: on the PATH, or in
// ROWSAFE_TEST_PG_BIN (e.g. /usr/lib/postgresql/17/bin); skipped otherwise
// and with -short.

// TestMain lets the test binary act as restore_command ("wal-get"), like
// rowsafe-agent does.
func TestMain(m *testing.M) {
	if len(os.Args) == 6 && os.Args[1] == "wal-get" && os.Args[2] == "--config" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		code, msg := RunWALGet(ctx, os.Args[3], os.Args[4], os.Args[5])
		cancel()
		if msg != "" {
			fmt.Fprintln(os.Stderr, msg)
		}
		os.Exit(code)
	}
	os.Exit(m.Run())
}

func pgTool(t *testing.T, name string) string {
	t.Helper()
	if testing.Short() {
		t.Skip("integration test (-short)")
	}
	if dir := os.Getenv("ROWSAFE_TEST_PG_BIN"); dir != "" {
		return filepath.Join(dir, name)
	}
	p, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s not found (set ROWSAFE_TEST_PG_BIN)", name)
	}
	return p
}

// cluster is a scratch PostgreSQL server.
type cluster struct {
	t       *testing.T
	data    string
	sock    string
	port    int
	log     string
	stopped bool
}

var portMu sync.Mutex
var nextPort = 56000 + os.Getpid()%2000

func newPort() int {
	portMu.Lock()
	defer portMu.Unlock()
	nextPort++
	return nextPort
}

// shortDir is a directory with a short path (Unix socket paths are
// limited to about 100 bytes).
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "pgs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

// pgCmd runs a PostgreSQL tool with a plain locale (macOS's makes the
// postmaster refuse to start).
func pgCmd(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	return cmd
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := pgCmd(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", filepath.Base(name), strings.Join(args, " "), err, out)
	}
	return string(out)
}

// initCluster creates and starts a cluster (segMB: WAL segment size).
func initCluster(t *testing.T, segMB int) *cluster {
	t.Helper()
	initdb := pgTool(t, "initdb")
	root := t.TempDir()
	c := &cluster{t: t, data: filepath.Join(root, "data"), sock: shortDir(t), port: newPort(), log: filepath.Join(root, "postgres.log")}
	run(t, initdb, "-D", c.data, "-U", "postgres", "--auth=trust", "--no-sync", "-E", "UTF8", "--locale=C", "--wal-segsize="+strconv.Itoa(segMB))
	c.conf(`wal_level = 'replica'
max_wal_senders = 5
max_replication_slots = 5
fsync = off
synchronous_commit = on
shared_buffers = '32MB'
`)
	c.start()
	return c
}

// conf appends settings to postgresql.auto.conf, with the cluster's own
// socket and port (last setting wins).
func (c *cluster) conf(extra string) {
	c.t.Helper()
	f, err := os.OpenFile(filepath.Join(c.data, "postgresql.auto.conf"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		c.t.Fatal(err)
	}
	defer f.Close()
	fmt.Fprintf(f, "\nlisten_addresses = ''\nport = %d\nunix_socket_directories = '%s'\n%s", c.port, c.sock, extra)
}

func (c *cluster) start() {
	c.t.Helper()
	pgCtl := pgTool(c.t, "pg_ctl")
	out, err := pgCmd(pgCtl, "-D", c.data, "-l", c.log, "-w", "-t", "180", "start").CombinedOutput()
	if err != nil {
		logData, _ := os.ReadFile(c.log)
		c.t.Fatalf("pg_ctl start: %v\n%s\n%s", err, out, logData)
	}
	c.stopped = false
	c.t.Cleanup(c.stop)
}

func (c *cluster) stop() {
	if c.stopped {
		return
	}
	c.stopped = true
	_ = pgCmd(pgTool(c.t, "pg_ctl"), "-D", c.data, "-m", "immediate", "-w", "stop").Run()
}

func (c *cluster) config() *pgx.ConnConfig {
	c.t.Helper()
	cfg, err := pgx.ParseConfig(fmt.Sprintf("host=%s port=%d user=postgres dbname=postgres", c.sock, c.port))
	if err != nil {
		c.t.Fatal(err)
	}
	return cfg
}

func (c *cluster) conn(ctx context.Context) *pgx.Conn {
	c.t.Helper()
	conn, err := pgx.ConnectConfig(ctx, c.config())
	if err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(func() { conn.Close(context.Background()) })
	return conn
}

// waitConn connects once recovery has ended (pg_ctl -w returns while a
// server without hot_standby still replays).
func (c *cluster) waitConn(ctx context.Context) *pgx.Conn {
	c.t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	for {
		conn, err := pgx.ConnectConfig(ctx, c.config())
		if err == nil {
			c.t.Cleanup(func() { conn.Close(context.Background()) })
			return conn
		}
		if time.Now().After(deadline) || !strings.Contains(err.Error(), "57P03") {
			logData, _ := os.ReadFile(c.log)
			c.t.Fatalf("connecting to the restored cluster: %v\n%s", err, logData)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func exec1(t *testing.T, ctx context.Context, conn *pgx.Conn, sql string, args ...any) {
	t.Helper()
	if _, err := conn.Exec(ctx, sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func count(t *testing.T, ctx context.Context, conn *pgx.Conn) (n, max int) {
	t.Helper()
	if err := conn.QueryRow(ctx, `SELECT count(*), coalesce(max(id), 0) FROM items`).Scan(&n, &max); err != nil {
		t.Fatal(err)
	}
	return n, max
}

// insert adds rows from..to (with some padding, to make WAL).
func insert(t *testing.T, ctx context.Context, conn *pgx.Conn, from, to int) {
	t.Helper()
	exec1(t, ctx, conn, `INSERT INTO items SELECT g, repeat(md5(g::text), 20) FROM generate_series($1::int, $2::int) g`, from, to)
}

func currentLSN(t *testing.T, ctx context.Context, conn *pgx.Conn) LSN {
	t.Helper()
	var s string
	if err := conn.QueryRow(ctx, `SELECT pg_current_wal_flush_lsn()::text`).Scan(&s); err != nil {
		t.Fatal(err)
	}
	l, err := ParseLSN(s)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

type rig struct {
	t      *testing.T
	src    *cluster
	srv    *fakes3.Server
	st     *Store
	spool  string
	ship   *Shipper
	cancel context.CancelFunc
	done   chan struct{}
}

func newRig(t *testing.T, segMB int) *rig {
	t.Helper()
	r := &rig{t: t, src: initCluster(t, segMB), srv: fakes3.New("bkt"), spool: filepath.Join(t.TempDir(), "spool")}
	t.Cleanup(r.srv.Close)
	var err error
	if r.st, err = OpenStore(testRepo(r.srv), "main"); err != nil {
		t.Fatal(err)
	}
	return r
}

// startShipper starts a shipper, as a starting agent does.
func (r *rig) startShipper(ctx context.Context) {
	r.t.Helper()
	r.ship = NewShipper(ShipperConfig{
		Source:   Source{Conn: r.src.config()},
		Store:    func() (*Store, error) { return OpenStore(testRepo(r.srv), "main") },
		SpoolDir: r.spool, MaxDelay: 2 * time.Second,
	})
	sctx, cancel := context.WithCancel(ctx)
	r.cancel, r.done = cancel, make(chan struct{})
	go func() {
		defer close(r.done)
		r.ship.Run(sctx)
	}()
	wctx, wcancel := context.WithTimeout(ctx, 30*time.Second)
	defer wcancel()
	if err := r.ship.WaitStreaming(wctx); err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(r.stopShipper)
}

// stopShipper stops it, as a stopping agent does.
func (r *rig) stopShipper() {
	if r.cancel != nil {
		r.cancel()
		<-r.done
		r.cancel = nil
	}
}

func (r *rig) flush(ctx context.Context, lsn LSN) {
	r.t.Helper()
	fctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if err := r.ship.FlushTo(fctx, lsn); err != nil {
		r.t.Fatalf("flushing to %s: %v (status %+v)", lsn, err, r.ship.Status())
	}
}

func (r *rig) backup(ctx context.Context, label string) *Manifest {
	r.t.Helper()
	m, err := Source{Conn: r.src.config()}.BaseBackup(ctx, r.st, BackupOptions{Label: label, WAL: r.ship, Logf: r.t.Logf})
	if err != nil {
		r.t.Fatal(err)
	}
	return m
}

// restore restores target into a new cluster, starts it, waits until it
// is promoted and returns it.
func (r *rig) restore(ctx context.Context, t *testing.T, target Target) *cluster {
	t.Helper()
	root := t.TempDir()
	c := &cluster{t: t, data: filepath.Join(root, "data"), sock: shortDir(r.t), port: newPort(), log: filepath.Join(root, "postgres.log")}
	exe, err := os.Executable()
	if err != nil {
		r.t.Fatal(err)
	}
	cfgPath := filepath.Join(root, "wal-get.json")
	cmd, err := RestoreCommandLine(exe, cfgPath)
	if err != nil {
		r.t.Fatal(err)
	}
	res, err := Restore(ctx, r.st, RestoreOptions{DataDir: c.data, TablespaceDir: filepath.Join(root, "ts"), Target: target,
		RestoreCommand: cmd, Logf: r.t.Logf})
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Logf("restored backup %s (%d bytes) for %+v", res.Backup.Label, res.RestoredBytes, target)
	if err := WriteWALGetConfig(cfgPath, WALGetConfig{Repo: testRepo(r.srv), Stanza: "main", SegmentSize: r.segSize(ctx), Epoch: res.Backup.Epoch}); err != nil {
		r.t.Fatal(err)
	}
	c.conf("archive_mode = off\nhot_standby = off\n")
	c.start()
	conn := c.waitConn(ctx)
	var inRecovery bool
	if err := conn.QueryRow(ctx, `SELECT pg_is_in_recovery()`).Scan(&inRecovery); err != nil || inRecovery {
		r.t.Fatalf("the restored cluster is still in recovery (%v)", err)
	}
	return c
}

func (r *rig) segSize(ctx context.Context) uint64 {
	m, err := r.st.readMarker(ctx)
	if err != nil {
		r.t.Fatal(err)
	}
	return m.SegmentSize
}

// TestBackupMarkRestore: a base backup, rows, a Mark, rows, a noted time,
// rows; restores to the Mark, to the time and to the latest point each
// hold exactly the rows written before them.
func TestBackupMarkRestore(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r := newRig(t, 16)
	conn := r.src.conn(ctx)
	exec1(t, ctx, conn, `CREATE TABLE items (id int PRIMARY KEY, pad text)`)
	exec1(t, ctx, conn, `CREATE TABLESPACE extra LOCATION '`+shortDir(t)+`'`)
	exec1(t, ctx, conn, `CREATE TABLE elsewhere (id int) TABLESPACE extra`)
	exec1(t, ctx, conn, `INSERT INTO elsewhere SELECT generate_series(1, 50)`)
	insert(t, ctx, conn, 1, 100)
	r.startShipper(ctx)

	m := r.backup(ctx, NewLabel(time.Now()))
	if len(m.Archives) != 2 {
		t.Fatalf("want the data directory and one tablespace, got %+v", m.Archives)
	}
	insert(t, ctx, conn, 101, 200)

	mk, err := Source{Conn: r.src.config()}.Mark(ctx, r.st, "before-cleanup", r.ship)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Mark at %s (%s)", mk.LSN, mk.WALFile)
	insert(t, ctx, conn, 201, 300)
	time.Sleep(1100 * time.Millisecond)
	var at time.Time
	if err := conn.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	insert(t, ctx, conn, 301, 400)
	r.flush(ctx, currentLSN(t, ctx, conn))

	for _, c := range []struct {
		name   string
		target Target
		want   int
	}{
		{"mark", Target{Mark: "before-cleanup"}, 200},
		{"time", Target{Time: &at}, 300},
		{"latest", Target{}, 400},
	} {
		t.Run(c.name, func(t *testing.T) {
			rc := r.restore(ctx, t, c.target)
			cc := rc.conn(ctx)
			if n, max := count(t, ctx, cc); n != c.want || max != c.want {
				t.Fatalf("restored %d rows (max id %d), want %d", n, max, c.want)
			}
			var ts int
			if err := cc.QueryRow(ctx, `SELECT count(*) FROM elsewhere`).Scan(&ts); err != nil || ts != 50 {
				t.Fatalf("the tablespace's table: %d rows (%v)", ts, err)
			}
			rc.stop()
		})
	}

	// A second Mark with the same name returns the first one.
	again, err := Source{Conn: r.src.config()}.Mark(ctx, r.st, "before-cleanup", r.ship)
	if err != nil || again.LSN != mk.LSN {
		t.Fatalf("Mark again: %v %v", again, err)
	}
	st := r.ship.Status()
	a := st.ArchiverStats(nil)
	if a.ArchiveMode != "on" || a.ArchivedCount == 0 || a.LastArchivedTime == nil || a.Error != "" {
		t.Fatalf("archiver stats %+v", a)
	}
}

// TestStreamSurvivesRestart: WAL written while the shipper is stopped
// waits in the slot, and after a restart the bucket holds every byte:
// a restore of the backup taken before the restart has every row.
// Small segments make the stream cross many of them.
func TestStreamSurvivesRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r := newRig(t, 1)
	conn := r.src.conn(ctx)
	exec1(t, ctx, conn, `CREATE TABLE items (id int PRIMARY KEY, pad text)`)
	r.startShipper(ctx)
	m := r.backup(ctx, NewLabel(time.Now()))
	insert(t, ctx, conn, 1, 3000) // a few segments
	time.Sleep(500 * time.Millisecond)
	r.stopShipper() // mid-segment, uploads possibly pending

	insert(t, ctx, conn, 3001, 9000) // while the agent is away: the slot keeps it
	var behind int64
	if s, err := (Source{Conn: r.src.config()}).SlotState(ctx); err != nil || !s.Exists || s.Behind <= 0 {
		t.Fatalf("slot %+v %v", s, err)
	} else {
		behind = s.Behind
	}
	t.Logf("the slot holds %d bytes while the shipper is stopped", behind)

	r.startShipper(ctx)
	insert(t, ctx, conn, 9001, 12000)
	end := currentLSN(t, ctx, conn)
	r.flush(ctx, end)
	if err := VerifyWAL(ctx, r.st, m.Epoch, m.StartLSN, end, 1, 1<<20); err != nil {
		t.Fatal(err)
	}
	// The restart proved the WAL continues (same epoch, no gap), and no
	// byte was uploaded twice (pieces never overlap).
	if st := r.ship.Status(); st.Epoch != m.Epoch || st.Gap != "" {
		t.Fatalf("after a plain restart: epoch %s (want %s), gap %q", st.Epoch, m.Epoch, st.Gap)
	}
	pieces, _ := r.st.list(ctx, epochDir(m.Epoch))
	for name, so := range indexWAL(m.Epoch, pieces) {
		ps := slices.Clone(so.Pieces)
		slices.SortFunc(ps, func(a, b walPiece) int { return cmp.Compare(a.From, b.From) })
		for i := 1; i < len(ps); i++ {
			if ps[i].From < ps[i-1].To {
				t.Errorf("%s: pieces %v overlap", name, ps)
			}
		}
	}
	// Pieces of segments uploaded whole are cleaned up; complete segments
	// are in the bucket.
	objs, _ := r.st.list(ctx, walDir)
	full := 0
	for _, o := range objs {
		if _, _, ok := parseSegmentKey(o.Key); ok {
			full++
		}
	}
	if full < 5 {
		t.Fatalf("only %d complete segments in the bucket", full)
	}
	time.Sleep(3 * time.Second)
	if s, err := (Source{Conn: r.src.config()}).SlotState(ctx); err != nil || s.Behind > behind {
		t.Fatalf("the slot didn't advance after the uploads: %+v %v", s, err)
	}

	rc := r.restore(ctx, t, Target{})
	if n, max := count(t, ctx, rc.conn(ctx)); n != 12000 || max != 12000 {
		t.Fatalf("restored %d rows (max %d), want 12000", n, max)
	}

	// Retention keeps the newest backup and the WAL from its start.
	m2 := r.backup(ctx, NewLabel(time.Now().Add(time.Second)))
	res, err := Expire(ctx, r.st, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Backups) != 1 || res.Backups[0] != m.Label || res.Segments == 0 {
		t.Fatalf("expire %+v", res)
	}
	if err := VerifyWAL(ctx, r.st, m2.Epoch, m2.StartLSN, m2.StopLSN, 1, 1<<20); err != nil {
		t.Fatal(err)
	}
}

// TestTimelineSwitch: the shipper streams from a standby that is then
// promoted; the stream follows the new timeline (history file first), and
// a restore of the backup taken before the promotion replays both
// timelines to the latest row.
func TestTimelineSwitch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	primary := initCluster(t, 16)
	pconn := primary.conn(ctx)
	exec1(t, ctx, pconn, `CREATE TABLE items (id int PRIMARY KEY, pad text)`)
	insert(t, ctx, pconn, 1, 100)

	root := t.TempDir()
	standby := &cluster{t: t, data: filepath.Join(root, "data"), sock: shortDir(t), port: newPort(), log: filepath.Join(root, "postgres.log")}
	run(t, pgTool(t, "pg_basebackup"), "-D", standby.data, "-h", primary.sock, "-p", strconv.Itoa(primary.port), "-U", "postgres", "-R", "-X", "stream", "-c", "fast")
	standby.conf("hot_standby = on\n")
	standby.start()
	sconn := standby.conn(ctx)

	r := &rig{t: t, src: standby, srv: fakes3.New("bkt"), spool: filepath.Join(t.TempDir(), "spool")}
	t.Cleanup(r.srv.Close)
	var err error
	if r.st, err = OpenStore(testRepo(r.srv), "main"); err != nil {
		t.Fatal(err)
	}
	r.startShipper(ctx)
	m := r.backup(ctx, NewLabel(time.Now()))
	t.Logf("backup of the standby: %s to %s", m.StartLSN, m.StopLSN)

	insert(t, ctx, pconn, 101, 200)
	waitRows(t, ctx, sconn, 200)

	run(t, pgTool(t, "pg_ctl"), "-D", standby.data, "-w", "promote")
	waitPrimary(t, ctx, sconn)
	insert(t, ctx, sconn, 201, 300)
	end := currentLSN(t, ctx, sconn)
	r.flush(ctx, end)
	if st := r.ship.Status(); st.Timeline != 2 || st.FailedCount != 0 {
		t.Fatalf("the shipper is on timeline %d with %d failures, want 2 without (%+v)", st.Timeline, st.FailedCount, st)
	}
	if _, err := r.st.getBytes(ctx, historyKey(r.ship.Epoch(), 2)); err != nil {
		t.Fatal("no history file for timeline 2:", err)
	}
	rc := r.restore(ctx, t, Target{})
	if n, max := count(t, ctx, rc.conn(ctx)); n != 300 || max != 300 {
		t.Fatalf("restored %d rows (max %d), want 300", n, max)
	}
}

func waitRows(t *testing.T, ctx context.Context, conn *pgx.Conn, want int) {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		if n, _ := count(t, ctx, conn); n == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the standby didn't reach %d rows", want)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func waitPrimary(t *testing.T, ctx context.Context, conn *pgx.Conn) {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		var rec bool
		if err := conn.QueryRow(ctx, `SELECT pg_is_in_recovery()`).Scan(&rec); err == nil && !rec {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the standby wasn't promoted")
		}
		time.Sleep(100 * time.Millisecond)
	}
}
