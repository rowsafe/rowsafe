package pgstream

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Source is the PostgreSQL server whose backups are taken.
type Source struct {
	// Conn is how to reach it (it must come from pgx.ParseConfig). Regular
	// connections use it as is; the replication connection uses the same
	// address and user with replication=true, so pg_hba.conf needs a
	// "replication" line for that user (Debian's default has one for
	// postgres on the local socket).
	Conn *pgx.ConnConfig
	// Slot is the replication slot WAL streams through ("" is DefaultSlot).
	Slot string
}

func (s Source) slot() string { return cmp.Or(s.Slot, DefaultSlot) }

func (s Source) connect(ctx context.Context) (*pgx.Conn, error) {
	if s.Conn == nil {
		return nil, errors.New("no PostgreSQL connection configured")
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return pgx.ConnectConfig(cctx, s.Conn.Copy())
}

func (s Source) replication(ctx context.Context) (*replConn, error) {
	if s.Conn == nil {
		return nil, errors.New("no PostgreSQL connection configured")
	}
	return connectReplication(ctx, &s.Conn.Config)
}

// MinVersion is the oldest PostgreSQL this method backs up (13: backup
// manifests, wal_status of slots).
const MinVersion = 130000

// Settings are what streaming needs from the server.
type Settings struct {
	VersionNum    int
	Version       string
	WalLevel      string
	MaxWalSenders int
	MaxSlots      int
	Replication   bool // the user may stream (REPLICATION or superuser)
	SegmentSize   uint64
	InRecovery    bool
}

// ReadSettings reads them.
func (s Source) ReadSettings(ctx context.Context) (Settings, error) {
	conn, err := s.connect(ctx)
	if err != nil {
		return Settings{}, err
	}
	defer conn.Close(context.WithoutCancel(ctx))
	return readSettings(ctx, conn)
}

func readSettings(ctx context.Context, conn *pgx.Conn) (Settings, error) {
	var st Settings
	err := conn.QueryRow(ctx, `
		SELECT current_setting('server_version_num')::int, current_setting('server_version'),
		       current_setting('wal_level'), current_setting('max_wal_senders')::int,
		       current_setting('max_replication_slots')::int,
		       coalesce((SELECT rolreplication OR rolsuper FROM pg_roles WHERE rolname = current_user), false),
		       (SELECT setting::bigint FROM pg_settings WHERE name = 'wal_segment_size'),
		       pg_is_in_recovery()`).Scan(&st.VersionNum, &st.Version, &st.WalLevel, &st.MaxWalSenders, &st.MaxSlots,
		&st.Replication, &st.SegmentSize, &st.InRecovery)
	if err != nil {
		return st, fmt.Errorf("reading PostgreSQL's settings: %w", err)
	}
	return st, nil
}

// Problems are the reasons streaming can't work, in plain words; restart
// says a setting must change and PostgreSQL restart.
func (st Settings) Problems() (problems []string, restart bool) {
	if st.VersionNum < MinVersion {
		problems = append(problems, fmt.Sprintf("PostgreSQL %s is too old for this backup method: it needs PostgreSQL 13 or newer", st.Version))
	}
	if st.WalLevel == "minimal" {
		problems = append(problems, "wal_level is minimal: it must be replica (the default) or logical, which takes a PostgreSQL restart")
		restart = true
	}
	if st.MaxWalSenders < 1 {
		problems = append(problems, "max_wal_senders is 0: it must be at least 2 (the default is 10), which takes a PostgreSQL restart")
		restart = true
	}
	if st.MaxSlots < 1 {
		problems = append(problems, "max_replication_slots is 0: it must be at least 1 (the default is 10), which takes a PostgreSQL restart")
		restart = true
	}
	if !st.Replication {
		problems = append(problems, "the user Rowsafe connects as can't stream WAL: it needs the REPLICATION privilege")
	}
	if !validSegmentSize(st.SegmentSize) {
		problems = append(problems, fmt.Sprintf("unexpected WAL segment size %d", st.SegmentSize))
	}
	return problems, restart
}

// Err is Problems as one error (nil when there are none).
func (st Settings) Err() error {
	p, _ := st.Problems()
	if len(p) == 0 {
		return nil
	}
	return errors.New(strings.Join(p, "; "))
}

// slotInfo is the slot as pg_replication_slots shows it.
type slotInfo struct {
	Exists     bool
	RestartLSN LSN    // 0 when it holds no WAL
	WALStatus  string // reserved, extended, unreserved, lost
	Active     bool
	Behind     int64 // bytes from restart_lsn to the current position
}

func (s Source) readSlot(ctx context.Context, conn *pgx.Conn) (slotInfo, error) {
	var si slotInfo
	var restart *string
	var behind *int64
	err := conn.QueryRow(ctx, `
		SELECT restart_lsn::text, coalesce(wal_status, ''), active,
		       CASE WHEN pg_is_in_recovery() OR restart_lsn IS NULL THEN NULL
		            ELSE (pg_current_wal_lsn() - restart_lsn)::bigint END
		FROM pg_replication_slots WHERE slot_name = $1 AND slot_type = 'physical'`, s.slot()).Scan(&restart, &si.WALStatus, &si.Active, &behind)
	if errors.Is(err, pgx.ErrNoRows) {
		return si, nil
	}
	if err != nil {
		return si, fmt.Errorf("reading the replication slot: %w", err)
	}
	si.Exists = true
	if restart != nil {
		if si.RestartLSN, err = ParseLSN(*restart); err != nil {
			return si, err
		}
	}
	if behind != nil {
		si.Behind = *behind
	}
	return si, nil
}
