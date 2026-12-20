package pgstream

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Marks. pg_create_restore_point writes a named point into the WAL; the
// agent then makes PostgreSQL flush it (a tiny transaction: the stream only
// carries flushed WAL), uploads the WAL up to it and keeps the point's
// position and time in marks/<name>.json, which a restore to the Mark
// reads to pick the backup it starts from.

// MarkNameRE is the names a Mark may have (also enforced by the control
// plane).
var MarkNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// MarkRecord is marks/<name>.json.
type MarkRecord struct {
	Name     string `json:"name"`
	LSN      LSN    `json:"lsn"`
	Timeline uint32 `json:"timeline"`
	WALFile  string `json:"wal_file"`
	// Epoch is the run of WAL that holds it (a restore to it starts from
	// a backup of the same epoch).
	Epoch     string    `json:"wal_epoch"`
	CreatedAt time.Time `json:"created_at"`
	SavedAt   time.Time `json:"saved_at"`
}

func markKey(name string) string { return marksDir + name + ".json" }

// MarkWAL is what a Mark needs of the WAL stream (Shipper).
type MarkWAL interface {
	Epoch() string
	// FlushTo returns once the WAL up to lsn is in the bucket.
	FlushTo(ctx context.Context, lsn LSN) error
}

// Mark writes a restore point and returns once the WAL holding it is in the
// bucket, checked there. Asked again for a Mark that is already saved, it
// returns that one.
func (s Source) Mark(ctx context.Context, st *Store, name string, wal MarkWAL) (*MarkRecord, error) {
	if !MarkNameRE.MatchString(name) {
		return nil, fmt.Errorf("invalid Mark name %q", name)
	}
	if m, err := ReadMark(ctx, st, name); err == nil {
		return &m, nil
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	conn, err := s.connect(ctx)
	if err != nil {
		return nil, fmt.Errorf("connecting to PostgreSQL: %w", err)
	}
	defer conn.Close(context.WithoutCancel(ctx))
	var inRecovery bool
	if err := conn.QueryRow(ctx, `SELECT pg_is_in_recovery()`).Scan(&inRecovery); err != nil {
		return nil, err
	}
	if inRecovery {
		return nil, errors.New("PostgreSQL is in recovery (a standby): Marks can only be made on the primary")
	}
	m := MarkRecord{Name: name}
	var lsn string
	if err := conn.QueryRow(ctx, `
		SELECT lsn::text, pg_walfile_name(lsn), clock_timestamp() FROM pg_create_restore_point($1) AS lsn`,
		name).Scan(&lsn, &m.WALFile, &m.CreatedAt); err != nil {
		return nil, fmt.Errorf("creating the restore point: %w", err)
	}
	if m.LSN, err = ParseLSN(lsn); err != nil {
		return nil, err
	}
	m.CreatedAt = m.CreatedAt.UTC()
	if len(m.WALFile) == 24 {
		var tli uint32
		if _, err := fmt.Sscanf(m.WALFile[:8], "%08X", &tli); err == nil {
			m.Timeline = tli
		}
	}
	// The restore point is in WAL buffers; a committed transaction flushes
	// it, so the stream sends it now rather than whenever the next write
	// comes along.
	tx, err := conn.Begin(ctx)
	if err != nil {
		return &m, err
	}
	if _, err := tx.Exec(ctx, `SET LOCAL synchronous_commit = local`); err != nil {
		_ = tx.Rollback(ctx)
		return &m, err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_current_xact_id()`); err != nil {
		_ = tx.Rollback(ctx)
		return &m, err
	}
	if err := tx.Commit(ctx); err != nil {
		return &m, err
	}
	epoch := wal.Epoch()
	if err := wal.FlushTo(ctx, m.LSN); err != nil {
		return &m, fmt.Errorf("the Mark %q was made at %s but its WAL isn't confirmed in the bucket yet: %w", name, m.LSN, err)
	}
	// Check the bucket itself: the stream must not have moved to another
	// epoch meanwhile, and the WAL up to the Mark must really be there.
	if now := wal.Epoch(); now != epoch || epoch == "" {
		return &m, fmt.Errorf("the Mark %q was made at %s, but the WAL stream started a new run meanwhile; make the Mark again", name, m.LSN)
	}
	segSize, err := s.segmentSize(ctx, conn)
	if err != nil {
		return &m, err
	}
	if err := VerifyWAL(ctx, st, epoch, segStart(segNo(m.LSN-1, segSize), segSize), m.LSN, m.Timeline, segSize); err != nil {
		return &m, fmt.Errorf("the Mark %q was made at %s, but its WAL isn't in the bucket: %w", name, m.LSN, err)
	}
	m.Epoch = epoch
	m.SavedAt = time.Now().UTC()
	if err := st.putJSON(ctx, markKey(name), m); err != nil {
		return &m, err
	}
	return &m, nil
}

// ReadMark reads a saved Mark.
func ReadMark(ctx context.Context, st *Store, name string) (MarkRecord, error) {
	if !MarkNameRE.MatchString(name) {
		return MarkRecord{}, fmt.Errorf("invalid Mark name %q", name)
	}
	var m MarkRecord
	err := st.getJSON(ctx, markKey(name), &m)
	return m, err
}

// Marks lists the saved Marks, oldest first.
func Marks(ctx context.Context, st *Store) ([]MarkRecord, error) {
	objs, err := st.list(ctx, marksDir)
	if err != nil {
		return nil, err
	}
	var out []MarkRecord
	for _, o := range objs {
		name, ok := strings.CutSuffix(strings.TrimPrefix(o.Key, marksDir), ".json")
		if !ok || !MarkNameRE.MatchString(name) {
			continue
		}
		m, err := ReadMark(ctx, st, name)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b MarkRecord) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return out, nil
}
