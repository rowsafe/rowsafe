package pgstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
)

// Base backups. BASE_BACKUP over the replication connection: PostgreSQL
// sends the data directory and each tablespace as tar archives, which go
// straight through zstd and encryption into the bucket in parts, without a
// local copy. The WAL from the backup's start to its end is not part of
// it: the WAL stream (ship.go) has it, and the backup waits until that is
// in the bucket before it writes its manifest. A backup without a manifest
// is not complete and is never restored.

// Manifest describes a complete backup (backups/<label>/manifest.json).
type Manifest struct {
	Label            string `json:"label"`
	Type             string `json:"type"` // "full" (the only kind for now)
	Method           string `json:"method"`
	ServerVersion    string `json:"server_version"`
	VersionNum       int    `json:"server_version_num"`
	SystemIdentifier string `json:"system_identifier"`
	SegmentSize      uint64 `json:"wal_segment_size"`
	StartLSN         LSN    `json:"start_lsn"`
	StartTimeline    uint32 `json:"start_timeline"`
	StopLSN          LSN    `json:"stop_lsn"`
	StopTimeline     uint32 `json:"stop_timeline"`
	// Epoch is the run of WAL (wal/<epoch>/) a restore of this backup
	// replays: never WAL of another epoch.
	Epoch     string    `json:"wal_epoch"`
	StartedAt time.Time `json:"started_at"`
	// StoppedAt is when PostgreSQL ended the backup: a restore to a time
	// after it can start from this backup.
	StoppedAt time.Time `json:"stopped_at"`
	// WALSavedAt is when the WAL up to StopLSN was confirmed in the bucket.
	WALSavedAt    time.Time `json:"wal_saved_at"`
	Archives      []Archive `json:"archives"`
	ManifestKey   string    `json:"backup_manifest,omitempty"` // PostgreSQL's backup manifest
	SizeBytes     int64     `json:"size_bytes"`                // plain tar bytes
	RepoSizeBytes int64     `json:"repo_size_bytes"`           // stored
}

// Archive is one tar archive of a backup.
type Archive struct {
	// OID is the tablespace's OID, 0 for the data directory.
	OID uint32 `json:"oid,omitempty"`
	// Location is where the tablespace was on the server.
	Location string `json:"location,omitempty"`
	Key      string `json:"key"`
	Size     int64  `json:"size"`
	Stored   int64  `json:"stored"`
	SHA256   string `json:"sha256"`
}

var labelRE = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}F$`)

// NewLabel names a backup like pgBackRest does (20260925-101500F), so the
// control plane and the restore paths treat both alike.
func NewLabel(now time.Time) string { return now.UTC().Format("20060102-150405") + "F" }

// ValidLabel reports whether s is a backup label.
func ValidLabel(s string) bool { return labelRE.MatchString(s) }

func backupKey(label, name string) string { return backupsDir + label + "/" + name }

// BackupOptions configure BaseBackup.
type BackupOptions struct {
	// Label names the backup ("" is NewLabel(now)).
	Label string
	// Spread lets the backup's checkpoint take its time instead of
	// starting at once (pgBackRest's start-fast, which Rowsafe turns on).
	Spread bool
	// WAL is the WAL stream (the Shipper): the backup waits until the WAL
	// it needs is in the bucket, in the epoch it started in.
	WAL WALWaiter
	// Logf, when set, gets progress lines for the task log.
	Logf func(format string, args ...any)
}

func (o BackupOptions) logf(format string, args ...any) {
	if o.Logf != nil {
		o.Logf(format, args...)
	}
}

// WALWaiter is what a backup needs of the WAL stream (Shipper).
type WALWaiter interface {
	// Epoch is the epoch the stream writes now ("" before it streams).
	Epoch() string
	// WaitWAL returns once the WAL from from to to is in epoch without a
	// gap, or an error (also when the stream moved to another epoch).
	WaitWAL(ctx context.Context, epoch string, from, to LSN) error
}

// BaseBackup takes a full backup into st.
func (s Source) BaseBackup(ctx context.Context, st *Store, o BackupOptions) (*Manifest, error) {
	if o.WAL == nil || o.WAL.Epoch() == "" {
		return nil, errors.New("a backup needs the WAL stream running")
	}
	epoch := o.WAL.Epoch()
	label := o.Label
	if label == "" {
		label = NewLabel(time.Now())
	}
	if !ValidLabel(label) {
		return nil, fmt.Errorf("invalid backup label %q", label)
	}
	settings, err := s.ReadSettings(ctx)
	if err != nil {
		return nil, err
	}
	if err := settings.Err(); err != nil {
		return nil, err
	}
	rc, err := s.replication(ctx)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	sys, err := rc.identifySystem(ctx)
	if err != nil {
		return nil, err
	}
	if err := st.ensureMarker(ctx, sys.SystemID, settings.SegmentSize); err != nil {
		return nil, err
	}
	if have, err := st.list(ctx, backupKey(label, manifestObj)); err != nil {
		return nil, err
	} else if len(have) > 0 {
		return nil, fmt.Errorf("a backup named %s already exists", label)
	}
	m := &Manifest{Label: label, Type: "full", Method: Method, ServerVersion: settings.Version, VersionNum: settings.VersionNum,
		SystemIdentifier: sys.SystemID, SegmentSize: settings.SegmentSize, Epoch: epoch, StartedAt: time.Now().UTC()}
	o.logf("starting backup %s (PostgreSQL %s)", label, settings.Version)
	if err := s.runBaseBackup(ctx, rc, st, settings.VersionNum, m, o); err != nil {
		// What was uploaded has no manifest: it is never restored, and
		// expiry removes it.
		_ = st.remove(context.WithoutCancel(ctx), archiveKeys(m))
		return nil, err
	}
	o.logf("PostgreSQL ended the backup at %s; waiting until the WAL up to there is in the bucket", m.StopLSN)
	if err := o.WAL.WaitWAL(ctx, epoch, m.StartLSN, m.StopLSN); err != nil {
		_ = st.remove(context.WithoutCancel(ctx), archiveKeys(m))
		return nil, fmt.Errorf("the backup's files are uploaded, but the WAL it needs (%s to %s) isn't confirmed in the bucket: %w",
			m.StartLSN, m.StopLSN, err)
	}
	if err := VerifyWAL(ctx, st, epoch, m.StartLSN, m.StopLSN, m.StopTimeline, m.SegmentSize); err != nil {
		_ = st.remove(context.WithoutCancel(ctx), archiveKeys(m))
		return nil, err
	}
	m.WALSavedAt = time.Now().UTC()
	if err := st.putJSON(ctx, backupKey(label, manifestObj), m); err != nil {
		return nil, err
	}
	o.logf("backup %s complete: %s read, %s stored", label, humanBytes(m.SizeBytes), humanBytes(m.RepoSizeBytes))
	return m, nil
}

func archiveKeys(m *Manifest) []string {
	var keys []string
	for _, a := range m.Archives {
		keys = append(keys, a.Key)
	}
	if m.ManifestKey != "" {
		keys = append(keys, m.ManifestKey)
	}
	return keys
}

// quoteLiteral quotes a replication command's string option. Only labels
// matching labelRE reach it; it still doubles quotes.
func quoteLiteral(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func baseBackupCommand(versionNum int, label string, spread bool) string {
	if versionNum >= 150000 {
		checkpoint := "fast"
		if spread {
			checkpoint = "spread"
		}
		return fmt.Sprintf("BASE_BACKUP (LABEL %s, CHECKPOINT '%s', WAIT false, TABLESPACE_MAP true, MANIFEST 'yes')",
			quoteLiteral(label), checkpoint)
	}
	cmd := "BASE_BACKUP LABEL " + quoteLiteral(label)
	if !spread {
		cmd += " FAST"
	}
	return cmd + " NOWAIT TABLESPACE_MAP MANIFEST 'yes'"
}

// upload streams one archive into the bucket while BASE_BACKUP sends it.
type upload struct {
	pw   *io.PipeWriter
	done chan error
	res  putResult
}

func startUpload(ctx context.Context, st *Store, key string) *upload {
	pr, pw := io.Pipe()
	u := &upload{pw: pw, done: make(chan error, 1)}
	go func() {
		res, err := st.put(ctx, key, pr)
		u.res = res
		pr.CloseWithError(errors.Join(err, errors.New("upload stopped")))
		u.done <- err
	}()
	return u
}

func (u *upload) write(p []byte) error {
	_, err := u.pw.Write(p)
	return err
}

func (u *upload) finish() (putResult, error) {
	u.pw.Close()
	err := <-u.done
	return u.res, err
}

func (u *upload) abort(err error) {
	u.pw.CloseWithError(err)
	<-u.done
}

// runBaseBackup sends BASE_BACKUP and uploads what comes back.
func (s Source) runBaseBackup(ctx context.Context, rc *replConn, st *Store, versionNum int, m *Manifest, o BackupOptions) error {
	if err := rc.send(&pgproto3.Query{String: baseBackupCommand(versionNum, m.Label, o.Spread)}); err != nil {
		return err
	}
	var (
		sets      [][][][]byte // result sets: start position, tablespaces, end position
		rows      [][][]byte
		inSet     bool
		copies    int // CopyOutResponses seen (PostgreSQL 13 and 14: one per archive, then the manifest)
		cur       *upload
		curArch   *Archive
		curIsMan  bool
		tblspaces []Archive
		failed    error
	)
	finishCur := func() error {
		if cur == nil {
			return nil
		}
		res, err := cur.finish()
		cur = nil
		if err != nil {
			return err
		}
		if curIsMan {
			curIsMan = false
			return nil
		}
		curArch.Size, curArch.Stored, curArch.SHA256 = res.Plain, res.Stored, res.SHA256
		m.SizeBytes += res.Plain
		m.RepoSizeBytes += res.Stored
		m.Archives = append(m.Archives, *curArch)
		o.logf("stored %s: %s (%s in the bucket)", archiveName(*curArch), humanBytes(res.Plain), humanBytes(res.Stored))
		curArch = nil
		return nil
	}
	startArchive := func(a Archive) {
		a.Key = backupKey(m.Label, archiveFile(a))
		m.Archives = slices.DeleteFunc(m.Archives, func(x Archive) bool { return x.Key == a.Key })
		curArch = &a
		cur = startUpload(ctx, st, a.Key) // an upload that doesn't finish stores nothing
	}
	startManifest := func() {
		m.ManifestKey = backupKey(m.Label, "backup_manifest.zst")
		curIsMan = true
		cur = startUpload(ctx, st, m.ManifestKey)
	}
	fail := func(err error) error {
		if cur != nil {
			cur.abort(err)
			cur = nil
		}
		return err
	}
	for {
		msg, err := rc.c.ReceiveMessage(ctx)
		if err != nil {
			return fail(err)
		}
		if failed != nil {
			// After an error PostgreSQL still ends the command; read on to
			// ReadyForQuery.
			if _, ok := msg.(*pgproto3.ReadyForQuery); ok {
				return fail(failed)
			}
			continue
		}
		switch msg := msg.(type) {
		case *pgproto3.RowDescription:
			rows, inSet = nil, true
		case *pgproto3.DataRow:
			row := make([][]byte, len(msg.Values))
			for i, v := range msg.Values {
				if v != nil {
					row[i] = append([]byte{}, v...)
				}
			}
			rows = append(rows, row)
		case *pgproto3.CommandComplete:
			if inSet {
				sets = append(sets, rows)
				inSet = false
				switch len(sets) {
				case 1:
					if m.StartLSN, m.StartTimeline, err = positionRow(rows); err != nil {
						return fail(err)
					}
					o.logf("backup started at %s (timeline %d)", m.StartLSN, m.StartTimeline)
				case 2:
					if tblspaces, err = tablespaceRows(rows); err != nil {
						return fail(err)
					}
				case 3:
					if m.StopLSN, m.StopTimeline, err = positionRow(rows); err != nil {
						return fail(err)
					}
				}
			}
		case *pgproto3.CopyOutResponse:
			copies++
			if versionNum < 150000 {
				if err := finishCur(); err != nil {
					return fail(err)
				}
				if copies <= len(tblspaces) {
					startArchive(tblspaces[copies-1])
				} else {
					startManifest()
				}
			}
		case *pgproto3.CopyData:
			if versionNum < 150000 {
				if cur == nil {
					return fail(errors.New("BASE_BACKUP sent data outside an archive"))
				}
				if err := cur.write(msg.Data); err != nil {
					return fail(err)
				}
				continue
			}
			if len(msg.Data) == 0 {
				continue
			}
			switch msg.Data[0] {
			case 'n': // new archive: name, tablespace location
				if err := finishCur(); err != nil {
					return fail(err)
				}
				a, err := parseNewArchive(msg.Data[1:])
				if err != nil {
					return fail(err)
				}
				startArchive(a)
			case 'm': // the backup manifest follows
				if err := finishCur(); err != nil {
					return fail(err)
				}
				startManifest()
			case 'd':
				if cur == nil {
					return fail(errors.New("BASE_BACKUP sent data outside an archive"))
				}
				if err := cur.write(msg.Data[1:]); err != nil {
					return fail(err)
				}
			case 'p': // progress
			}
		case *pgproto3.CopyDone:
			if err := finishCur(); err != nil {
				return fail(err)
			}
		case *pgproto3.ErrorResponse:
			failed = fmt.Errorf("PostgreSQL stopped the backup: %w", pgconn.ErrorResponseToPgError(msg))
			if cur != nil {
				cur.abort(failed)
				cur = nil
			}
		case *pgproto3.ReadyForQuery:
			if err := finishCur(); err != nil {
				return fail(err)
			}
			if len(sets) < 3 || m.StopLSN == 0 {
				return errors.New("BASE_BACKUP ended without its end position")
			}
			if !slices.ContainsFunc(m.Archives, func(a Archive) bool { return a.OID == 0 }) {
				return errors.New("BASE_BACKUP sent no data directory")
			}
			m.StoppedAt = time.Now().UTC()
			return nil
		}
	}
}

func archiveFile(a Archive) string {
	if a.OID == 0 {
		return "base.tar.zst"
	}
	return strconv.FormatUint(uint64(a.OID), 10) + ".tar.zst"
}

func archiveName(a Archive) string {
	if a.OID == 0 {
		return "the data directory"
	}
	return fmt.Sprintf("tablespace %d", a.OID)
}

// parseNewArchive reads a 'n' message: "base.tar" or "<oid>.tar", then the
// tablespace's location.
func parseNewArchive(b []byte) (Archive, error) {
	name, rest, ok := strings.Cut(string(b), "\x00")
	if !ok {
		return Archive{}, errors.New("malformed archive message")
	}
	loc, _, _ := strings.Cut(rest, "\x00")
	if name == "base.tar" {
		return Archive{}, nil
	}
	oid, err := strconv.ParseUint(strings.TrimSuffix(name, ".tar"), 10, 32)
	if err != nil || !strings.HasSuffix(name, ".tar") || oid == 0 {
		return Archive{}, fmt.Errorf("unexpected archive %q", name)
	}
	return Archive{OID: uint32(oid), Location: loc}, nil
}

func positionRow(rows [][][]byte) (LSN, uint32, error) {
	if len(rows) != 1 || len(rows[0]) < 2 {
		return 0, 0, errors.New("BASE_BACKUP: unexpected position")
	}
	l, err := ParseLSN(string(rows[0][0]))
	if err != nil {
		return 0, 0, err
	}
	t, err := strconv.ParseUint(string(rows[0][1]), 10, 32)
	if err != nil {
		return 0, 0, fmt.Errorf("BASE_BACKUP: unexpected timeline %q", rows[0][1])
	}
	return l, uint32(t), nil
}

// tablespaceRows reads the tablespace list (oid, location, size): the
// data directory has no oid, and comes last.
func tablespaceRows(rows [][][]byte) ([]Archive, error) {
	var out []Archive
	for _, r := range rows {
		if len(r) < 2 {
			return nil, errors.New("BASE_BACKUP: unexpected tablespace list")
		}
		if r[0] == nil {
			out = append(out, Archive{})
			continue
		}
		oid, err := strconv.ParseUint(string(r[0]), 10, 32)
		if err != nil || oid == 0 {
			return nil, fmt.Errorf("BASE_BACKUP: unexpected tablespace %q", r[0])
		}
		out = append(out, Archive{OID: uint32(oid), Location: string(r[1])})
	}
	return out, nil
}

// Backups lists the complete backups, oldest first.
func Backups(ctx context.Context, st *Store) ([]Manifest, error) {
	objs, err := st.list(ctx, backupsDir)
	if err != nil {
		return nil, err
	}
	var out []Manifest
	for _, o := range objs {
		if !strings.HasSuffix(o.Key, "/"+manifestObj) {
			continue
		}
		var m Manifest
		if err := st.getJSON(ctx, o.Key, &m); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b Manifest) int { return a.StoppedAt.Compare(b.StoppedAt) })
	return out, nil
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
