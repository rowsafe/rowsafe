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
	// SyncStandbyNames is synchronous_standby_names.
	SyncStandbyNames string
	// SlotKeepMB is max_slot_wal_keep_size in MB (-1: no limit).
	SlotKeepMB int64
}

// WALSenderName is the application_name of the WAL stream's connection.
const WALSenderName = "rowsafe-wal-stream"

// SyncStandbyProblem says, in plain words, why synchronous_standby_names
// would let PostgreSQL wait for the WAL stream before a commit returns
// ("" when it can't). The stream reports WAL as safe only once it is in
// the bucket, so commits would wait up to a minute, or forever while the
// bucket is away.
func (st Settings) SyncStandbyProblem() string {
	for _, name := range syncStandbyNames(st.SyncStandbyNames) {
		if name == "*" || strings.EqualFold(name, WALSenderName) {
			return fmt.Sprintf("synchronous_standby_names (%s) would make PostgreSQL wait for Rowsafe's WAL stream before each commit returns; "+
				"list your standbys by name instead of %q (a reload, no restart)", st.SyncStandbyNames, name)
		}
	}
	return ""
}

// syncStandbyNames lists the standby names of a synchronous_standby_names
// value: "a, b", "FIRST 2 (a, b)", "ANY 1 (a, \"B\")", "2 (a, b)".
func syncStandbyNames(v string) []string {
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, '('); i >= 0 && strings.HasSuffix(v, ")") {
		v = v[i+1 : len(v)-1]
	}
	var out []string
	for _, n := range strings.Split(v, ",") {
		n = strings.TrimSpace(n)
		if len(n) >= 2 && n[0] == '"' && n[len(n)-1] == '"' {
			n = strings.ReplaceAll(n[1:len(n)-1], `""`, `"`)
		}
		if n != "" {
			out = append(out, n)
		}
	}
	return out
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
		       pg_is_in_recovery(), current_setting('synchronous_standby_names'),
		       coalesce((SELECT setting::bigint FROM pg_settings WHERE name = 'max_slot_wal_keep_size'), -1)`).Scan(
		&st.VersionNum, &st.Version, &st.WalLevel, &st.MaxWalSenders, &st.MaxSlots,
		&st.Replication, &st.SegmentSize, &st.InRecovery, &st.SyncStandbyNames, &st.SlotKeepMB)
	if err != nil {
		return st, fmt.Errorf("reading PostgreSQL's settings: %w", err)
	}
	return st, nil
}

func (s Source) segmentSize(ctx context.Context, conn *pgx.Conn) (uint64, error) {
	var n uint64
	err := conn.QueryRow(ctx, `SELECT setting::bigint FROM pg_settings WHERE name = 'wal_segment_size'`).Scan(&n)
	if err == nil && !validSegmentSize(n) {
		err = fmt.Errorf("unexpected WAL segment size %d", n)
	}
	return n, err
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
	if p := st.SyncStandbyProblem(); p != "" {
		problems = append(problems, p)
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
	// Invalidated is why PostgreSQL invalidated the slot (PostgreSQL 17+:
	// wal_removed, idle_timeout...; "" when it is valid).
	Invalidated string
	Active      bool
	Behind      int64 // bytes from restart_lsn to the current position
}

// The slot's row (invalidation_reason exists from PostgreSQL 17 on).
const (
	slotQuery = `
		SELECT restart_lsn::text, coalesce(wal_status, ''), active,
		       CASE WHEN pg_is_in_recovery() OR restart_lsn IS NULL THEN NULL
		            ELSE (pg_current_wal_lsn() - restart_lsn)::bigint END,
		       ''
		FROM pg_replication_slots WHERE slot_name = $1 AND slot_type = 'physical'`
	slotQuery17 = `
		SELECT restart_lsn::text, coalesce(wal_status, ''), active,
		       CASE WHEN pg_is_in_recovery() OR restart_lsn IS NULL THEN NULL
		            ELSE (pg_current_wal_lsn() - restart_lsn)::bigint END,
		       coalesce(invalidation_reason, '')
		FROM pg_replication_slots WHERE slot_name = $1 AND slot_type = 'physical'`
)

func (s Source) readSlot(ctx context.Context, conn *pgx.Conn) (slotInfo, error) {
	var si slotInfo
	var restart *string
	var behind *int64
	var v int
	if err := conn.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&v); err != nil {
		return si, err
	}
	q := slotQuery
	if v >= 170000 {
		q = slotQuery17
	}
	err := conn.QueryRow(ctx, q, s.slot()).Scan(&restart, &si.WALStatus, &si.Active, &behind, &si.Invalidated)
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

// SystemID reads the server's system identifier.
func (s Source) SystemID(ctx context.Context) (string, error) {
	conn, err := s.connect(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close(context.WithoutCancel(ctx))
	var id string
	err = conn.QueryRow(ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&id)
	return id, err
}
