package pgstream

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Integration regression tests for the review of the stream method.

// waitEpochChange waits until the shipper writes another epoch than from.
func (r *rig) waitEpochChange(ctx context.Context, from string) string {
	r.t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if e := r.ship.Epoch(); e != from && e != "" {
			wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			if err := r.ship.WaitStreaming(wctx); err != nil {
				r.t.Fatal(err)
			}
			return e
		}
		time.Sleep(100 * time.Millisecond)
	}
	r.t.Fatalf("the shipper stayed in epoch %s (status %+v)", from, r.ship.Status())
	return ""
}

func (r *rig) epochKeys(ctx context.Context, epoch string) []string {
	r.t.Helper()
	objs, err := r.st.list(ctx, epochDir(epoch))
	if err != nil {
		r.t.Fatal(err)
	}
	var keys []string
	for _, o := range objs {
		keys = append(keys, o.Key)
	}
	slices.Sort(keys)
	return keys
}

// rollback runs a server, saves its WAL, then puts its data directory back
// as it was earlier (a VM snapshot restored, crash-consistent): the
// server's WAL goes back under the same system identifier. It returns the
// backup taken before, the first epoch and its keys after the last flush.
func rollback(t *testing.T, ctx context.Context) (r *rig, m1 *Manifest, epoch1 string, saved []string, end1 LSN) {
	r = newRig(t, 1)
	conn := r.src.conn(ctx)
	exec1(t, ctx, conn, `CREATE TABLE items (id int PRIMARY KEY, pad text)`)
	r.startShipper(ctx)
	m1 = r.backup(ctx, NewLabel(time.Now()))
	insert(t, ctx, conn, 1, 100)
	r.flush(ctx, currentLSN(t, ctx, conn))
	epoch1 = r.ship.Epoch()
	r.stopShipper()
	conn.Close(ctx)
	r.src.stop()
	snap := filepath.Join(t.TempDir(), "snap")
	run(t, "cp", "-Rp", r.src.data, snap)

	r.src.start()
	conn = r.src.conn(ctx)
	r.startShipper(ctx)
	insert(t, ctx, conn, 101, 300)
	end1 = currentLSN(t, ctx, conn)
	r.flush(ctx, end1)
	r.stopShipper()
	conn.Close(ctx)
	r.src.stop()
	saved = r.epochKeys(ctx, epoch1)

	run(t, "rm", "-rf", r.src.data)
	run(t, "cp", "-Rp", snap, r.src.data)
	r.src.start()
	return r, m1, epoch1, saved, end1
}

// TestRollbackStartsNewEpoch (#1): the server comes back from a snapshot
// and writes other changes, past where the saved WAL ended. The shipper
// sees the last saved bytes come back different, starts a new epoch and
// records the gap; the old epoch is never written to again; restores of
// either history give exactly that history's rows.
func TestRollbackStartsNewEpoch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r, m1, epoch1, saved, end1 := rollback(t, ctx)
	conn := r.src.conn(ctx)
	for n := 1001; currentLSN(t, ctx, conn) <= end1+0x10000; n += 200 {
		insert(t, ctx, conn, n, n+199)
	}
	var rows int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM items`).Scan(&rows); err != nil {
		t.Fatal(err)
	}

	r.startShipper(ctx)
	epoch2 := r.waitEpochChange(ctx, epoch1)
	if gap := r.ship.Status().Gap; !strings.Contains(gap, "differs from what was saved") {
		t.Fatalf("gap %q", gap)
	}
	end2 := currentLSN(t, ctx, conn)
	r.flush(ctx, end2)
	m2 := r.backup(ctx, NewLabel(time.Now().Add(2*time.Second)))
	if m2.Epoch != epoch2 {
		t.Fatalf("backup in epoch %s, want %s", m2.Epoch, epoch2)
	}
	mk, err := Source{Conn: r.src.config()}.Mark(ctx, r.st, "after-rollback", r.ship)
	if err != nil || mk.Epoch != epoch2 {
		t.Fatalf("Mark %+v: %v", mk, err)
	}
	if got := r.epochKeys(ctx, epoch1); !slices.Equal(got, saved) {
		t.Fatalf("the old epoch changed after the rollback:\nbefore %v\nafter  %v", saved, got)
	}

	t.Run("new history", func(t *testing.T) {
		rc := r.restore(ctx, t, Target{Mark: "after-rollback"})
		n, max := count(t, ctx, rc.conn(ctx))
		var old int
		if err := rc.conn(ctx).QueryRow(ctx, `SELECT count(*) FROM items WHERE id BETWEEN 101 AND 300`).Scan(&old); err != nil {
			t.Fatal(err)
		}
		if n != rows || old != 0 || max < 1001 {
			t.Fatalf("restored %d rows (max %d, %d of the abandoned history), want %d", n, max, old, rows)
		}
	})
	t.Run("abandoned history", func(t *testing.T) {
		rc := r.restore(ctx, t, Target{Backup: m1.Label})
		if n, max := count(t, ctx, rc.conn(ctx)); n != 300 || max != 300 {
			t.Fatalf("restored %d rows (max %d), want the 300 of the old history", n, max)
		}
	})
}

// TestRollbackServerBehind (#1): the server comes back from a snapshot and
// the shipper starts before it wrote anything: its WAL ends before what was
// saved, so a new epoch starts at once.
func TestRollbackServerBehind(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r, _, epoch1, saved, _ := rollback(t, ctx)
	r.startShipper(ctx)
	r.waitEpochChange(ctx, epoch1)
	if gap := r.ship.Status().Gap; !strings.Contains(gap, "doesn't continue what was saved") {
		t.Fatalf("gap %q", gap)
	}
	conn := r.src.conn(ctx)
	insert(t, ctx, conn, 5001, 5100)
	r.flush(ctx, currentLSN(t, ctx, conn))
	if got := r.epochKeys(ctx, epoch1); !slices.Equal(got, saved) {
		t.Fatalf("the old epoch changed after the rollback")
	}
}

// lyingWAL claims WAL is in the bucket without uploading it.
type lyingWAL struct{ epoch string }

func (l lyingWAL) Epoch() string                      { return l.epoch }
func (l lyingWAL) FlushTo(context.Context, LSN) error { return nil }

// TestMarkChecksTheBucket (#1): a Mark is only reported saved once its WAL
// is found in the bucket, whatever the stream says.
func TestMarkChecksTheBucket(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	r := newRig(t, 1)
	r.startShipper(ctx)
	epoch := r.ship.Epoch()
	r.stopShipper()
	_, err := Source{Conn: r.src.config()}.Mark(ctx, r.st, "unsaved", lyingWAL{epoch: epoch})
	if err == nil || !strings.Contains(err.Error(), "isn't in the bucket") {
		t.Fatalf("Mark: %v", err)
	}
	if _, err := ReadMark(ctx, r.st, "unsaved"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unsaved Mark was recorded: %v", err)
	}
}

// TestSlotMovedRecordsGap (#2): someone advances the existing slot past
// what was saved while the agent is away: a gap is recorded and a new
// epoch starts, the backup before it still restores up to the gap.
func TestSlotMovedRecordsGap(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r := newRig(t, 1)
	conn := r.src.conn(ctx)
	exec1(t, ctx, conn, `CREATE TABLE items (id int PRIMARY KEY, pad text)`)
	r.startShipper(ctx)
	m1 := r.backup(ctx, NewLabel(time.Now()))
	insert(t, ctx, conn, 1, 200)
	r.flush(ctx, currentLSN(t, ctx, conn))
	epoch1 := r.ship.Epoch()
	r.stopShipper()
	insert(t, ctx, conn, 201, 2000)
	exec1(t, ctx, conn, `SELECT pg_replication_slot_advance($1, pg_current_wal_lsn())`, DefaultSlot)

	r.startShipper(ctx)
	r.waitEpochChange(ctx, epoch1)
	if gap := r.ship.Status().Gap; !strings.Contains(gap, "wasn't saved (something else moved the replication slot") {
		t.Fatalf("gap %q", gap)
	}
	if err := r.ship.WaitWAL(ctx, epoch1, m1.StartLSN, m1.StopLSN); err == nil {
		t.Fatal("WaitWAL accepted the old epoch")
	}
	rc := r.restore(ctx, t, Target{Backup: m1.Label})
	if n, max := count(t, ctx, rc.conn(ctx)); n != 200 || max != 200 {
		t.Fatalf("restored %d rows (max %d), want the 200 saved before the gap", n, max)
	}
	m2 := r.backup(ctx, NewLabel(time.Now().Add(2*time.Second)))
	r.ship.ClearGap(m2.Epoch)
	if gap := r.ship.Status().Gap; gap != "" {
		t.Fatalf("a backup in the new epoch leaves the gap %q", gap)
	}
}

// TestSyncStandbyRefused (#4): synchronous_standby_names = '*' would make
// commits wait for the bucket: the stream disconnects within seconds,
// refuses to come back while it is set, says why, and streams again once
// it is fixed.
func TestSyncStandbyRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	r := newRig(t, 1)
	conn := r.src.conn(ctx)
	r.startShipper(ctx)
	exec1(t, ctx, conn, `ALTER SYSTEM SET synchronous_standby_names = '*'`)
	exec1(t, ctx, conn, `SELECT pg_reload_conf()`)
	deadline := time.Now().Add(60 * time.Second)
	for !strings.Contains(r.ship.Status().Settings, "synchronous_standby_names") {
		if time.Now().After(deadline) {
			t.Fatalf("still streaming: %+v", r.ship.Status())
		}
		time.Sleep(200 * time.Millisecond)
	}
	var senders int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_stat_replication WHERE application_name = $1`, WALSenderName).Scan(&senders); err != nil || senders != 0 {
		t.Fatalf("%d WAL streams still connected (%v)", senders, err)
	}
	if a := r.ship.Status().ArchiverStats(nil); a.ArchiveMode != "off" || !strings.Contains(a.LastPushError, "synchronous_standby_names") {
		t.Fatalf("archiver stats %+v", a)
	}
	exec1(t, ctx, conn, `ALTER SYSTEM RESET synchronous_standby_names`)
	exec1(t, ctx, conn, `SELECT pg_reload_conf()`)
	deadline = time.Now().Add(2 * time.Minute)
	for r.ship.Status().Settings != "" || !r.ship.Status().Streaming {
		if time.Now().After(deadline) {
			t.Fatalf("not streaming again: %+v", r.ship.Status())
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// TestIdleSlotInvalidated (#6, PostgreSQL 18+): a slot invalidated by
// idle_replication_slot_timeout keeps its restart_lsn; it is made again and
// the gap recorded instead of retrying forever.
func TestIdleSlotInvalidated(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	r := newRig(t, 1)
	conn := r.src.conn(ctx)
	var v int
	if err := conn.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	if v < 180000 {
		t.Skip("idle_replication_slot_timeout is PostgreSQL 18+")
	}
	exec1(t, ctx, conn, `CREATE TABLE items (id int PRIMARY KEY, pad text)`)
	r.startShipper(ctx)
	insert(t, ctx, conn, 1, 100)
	r.flush(ctx, currentLSN(t, ctx, conn))
	epoch1 := r.ship.Epoch()
	r.stopShipper()
	exec1(t, ctx, conn, `ALTER SYSTEM SET idle_replication_slot_timeout = 1`)
	exec1(t, ctx, conn, `SELECT pg_reload_conf()`)
	var reason string
	deadline := time.Now().Add(90 * time.Second)
	for reason == "" {
		if time.Now().After(deadline) {
			t.Fatal("the slot wasn't invalidated")
		}
		time.Sleep(1500 * time.Millisecond)
		insert(t, ctx, conn, int(time.Now().UnixNano()%1e9)+1000, int(time.Now().UnixNano()%1e9)+1000)
		exec1(t, ctx, conn, `CHECKPOINT`)
		if err := conn.QueryRow(ctx, `SELECT coalesce(invalidation_reason, '') FROM pg_replication_slots WHERE slot_name = $1`, DefaultSlot).Scan(&reason); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
	}
	t.Logf("slot invalidated: %s", reason)
	exec1(t, ctx, conn, `ALTER SYSTEM RESET idle_replication_slot_timeout`)
	exec1(t, ctx, conn, `SELECT pg_reload_conf()`)
	r.startShipper(ctx)
	r.waitEpochChange(ctx, epoch1)
	if gap := r.ship.Status().Gap; !strings.Contains(gap, reason) {
		t.Fatalf("gap %q", gap)
	}
	insert(t, ctx, conn, 2_000_000_001, 2_000_000_050)
	r.flush(ctx, currentLSN(t, ctx, conn))
}
