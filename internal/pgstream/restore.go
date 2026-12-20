package pgstream

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/rowsafe/rowsafe/internal/pgbackrest"
)

// Restores. A backup's archives are unpacked into a new data directory
// (tablespaces each into a directory of their own, written into
// tablespace_map so PostgreSQL links them at start), and the recovery
// settings point restore_command at the agent (rowsafe-agent wal-get),
// which reads WAL back from the bucket. Started with pg_ctl, PostgreSQL
// replays the WAL up to the target (a time, a Mark, or everything there
// is) and promotes itself. Restore a copy, Proof and, later, rewinding in
// place all start from here.

// Target is the point a restore stops at. The zero Target restores
// everything the bucket holds (the latest point).
type Target struct {
	Time *time.Time // the last commit at or before this time
	Mark string     // a Mark's name
	// XID stops just before this transaction (Time is its commit time,
	// used to pick the backup).
	XID uint32
	// Backup is the label to start from ("" picks the newest one that
	// ended before the target).
	Backup string
	// Timeline is recovery_target_timeline: "" (latest), "current" or a
	// number.
	Timeline string
}

func (t Target) latest() bool { return t.Time == nil && t.Mark == "" && t.XID == 0 }

var timelineRE = regexp.MustCompile(`^(current|latest|[0-9]{1,10})$`)

func (t Target) validate() error {
	switch {
	case t.XID != 0 && (t.Time == nil || t.Mark != ""):
		return errors.New("a transaction to stop before comes with its commit time, and without a Mark")
	case t.Time != nil && t.Mark != "":
		return errors.New("give a time or a Mark, not both")
	case t.Mark != "" && !MarkNameRE.MatchString(t.Mark):
		return fmt.Errorf("invalid Mark name %q", t.Mark)
	case t.Backup != "" && !ValidLabel(t.Backup):
		return fmt.Errorf("invalid backup label %q", t.Backup)
	case t.Timeline != "" && !timelineRE.MatchString(t.Timeline):
		return fmt.Errorf("invalid timeline %q", t.Timeline)
	}
	return nil
}

// RestoreOptions configure Restore.
type RestoreOptions struct {
	// DataDir is the new data directory (missing or empty).
	DataDir string
	// TablespaceDir holds the tablespaces, one directory per OID (needed
	// when the backup has tablespaces).
	TablespaceDir string
	Target        Target
	// RestoreCommand is restore_command (RestoreCommandLine).
	RestoreCommand string
	Logf           func(format string, args ...any)
}

func (o RestoreOptions) logf(format string, args ...any) {
	if o.Logf != nil {
		o.Logf(format, args...)
	}
}

// RestoreResult says what was restored.
type RestoreResult struct {
	Backup        Manifest
	RestoredBytes int64
}

// PickBackup chooses the backup a restore to t starts from.
func PickBackup(ctx context.Context, st *Store, t Target) (Manifest, error) {
	if err := t.validate(); err != nil {
		return Manifest{}, err
	}
	all, err := Backups(ctx, st)
	if err != nil {
		return Manifest{}, err
	}
	if len(all) == 0 {
		return Manifest{}, errors.New("there is no complete backup to restore from yet")
	}
	fits := func(Manifest) bool { return true }
	switch {
	case t.Mark != "":
		mk, err := ReadMark(ctx, st, t.Mark)
		if errors.Is(err, ErrNotFound) {
			return Manifest{}, fmt.Errorf("the Mark %q isn't in the bucket (it may be older than the oldest backup kept)", t.Mark)
		}
		if err != nil {
			return Manifest{}, err
		}
		// Only a backup of the Mark's own run of WAL leads to it.
		fits = func(m Manifest) bool { return m.Epoch == mk.Epoch && m.StopLSN <= mk.LSN }
	case t.Time != nil:
		fits = func(m Manifest) bool { return m.StoppedAt.Before(*t.Time) }
	}
	if t.Backup != "" {
		for _, m := range all {
			if m.Label == t.Backup {
				if !fits(m) {
					return Manifest{}, fmt.Errorf("the backup %s can't be restored to that point (it ended after it, or belongs to another run of WAL)", t.Backup)
				}
				return m, nil
			}
		}
		return Manifest{}, fmt.Errorf("the backup %s is no longer in the bucket (retention may have removed it); pick a later point", t.Backup)
	}
	for i := len(all) - 1; i >= 0; i-- {
		if fits(all[i]) {
			return all[i], nil
		}
	}
	return Manifest{}, fmt.Errorf("the oldest backup kept (%s, %s) ended after that point: pick a later one",
		all[0].Label, all[0].StoppedAt.UTC().Format(time.RFC3339))
}

// Restore restores a backup and writes the recovery settings; start the
// directory with pg_ctl to replay the WAL.
func Restore(ctx context.Context, st *Store, o RestoreOptions) (*RestoreResult, error) {
	if o.RestoreCommand == "" {
		return nil, errors.New("no restore_command given")
	}
	if !filepath.IsAbs(o.DataDir) || (o.TablespaceDir != "" && !filepath.IsAbs(o.TablespaceDir)) {
		return nil, errors.New("restore directories must be absolute paths")
	}
	m, err := PickBackup(ctx, st, o.Target)
	if err != nil {
		return nil, err
	}
	if err := emptyDir(o.DataDir); err != nil {
		return nil, err
	}
	res := &RestoreResult{Backup: m}
	var tsMap strings.Builder
	for _, a := range m.Archives {
		dir := o.DataDir
		if a.OID != 0 {
			if o.TablespaceDir == "" {
				return nil, fmt.Errorf("the backup has tablespace %d and no directory was given for tablespaces", a.OID)
			}
			dir = filepath.Join(o.TablespaceDir, strconv.FormatUint(uint64(a.OID), 10))
			if err := emptyDir(dir); err != nil {
				return nil, err
			}
			tsMap.WriteString(strconv.FormatUint(uint64(a.OID), 10) + " " + escapeTablespacePath(dir) + "\n")
		}
		o.logf("restoring %s of backup %s (%s)", archiveName(a), m.Label, humanBytes(a.Size))
		n, err := extract(ctx, st, a, dir)
		if err != nil {
			return nil, err
		}
		res.RestoredBytes += n
	}
	// tablespace_map (written by BASE_BACKUP with the old locations):
	// PostgreSQL makes pg_tblspc's links from it at start.
	mapPath := filepath.Join(o.DataDir, "tablespace_map")
	if tsMap.Len() > 0 {
		if err := writePrivateFile(mapPath, []byte(tsMap.String())); err != nil {
			return nil, err
		}
	} else {
		_ = os.Remove(mapPath)
	}
	if _, err := os.Stat(filepath.Join(o.DataDir, "backup_label")); err != nil {
		return nil, fmt.Errorf("the restored backup has no backup_label: %w", err)
	}
	for _, d := range []string{"pg_wal", filepath.Join("pg_wal", "archive_status")} {
		if err := mkdirPrivate(filepath.Join(o.DataDir, d)); err != nil {
			return nil, err
		}
	}
	if err := writeRecoveryConf(o.DataDir, o.Target, o.RestoreCommand); err != nil {
		return nil, err
	}
	return res, nil
}

// emptyDir creates dir (0700), or checks that it is empty.
func emptyDir(dir string) error {
	entries, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return mkdirPrivate(dir)
	case err != nil:
		return err
	case len(entries) > 0:
		return fmt.Errorf("%s is not empty", dir)
	}
	return chmodPrivate(dir)
}

// escapeTablespacePath writes a path the way tablespace_map wants it:
// backslashes, CR and LF escaped with a backslash.
func escapeTablespacePath(p string) string {
	var b strings.Builder
	for _, c := range p {
		if c == '\\' || c == '\n' || c == '\r' {
			b.WriteByte('\\')
		}
		b.WriteRune(c)
	}
	return b.String()
}

// extract unpacks a tar archive from the bucket into dir.
func extract(ctx context.Context, st *Store, a Archive, dir string) (int64, error) {
	r, err := st.open(ctx, a.Key)
	if err != nil {
		return 0, fmt.Errorf("opening %s: %w", a.Key, err)
	}
	defer r.Close()
	sum := &countingHash{h: newSHA256()}
	tr := tar.NewReader(io.TeeReader(r, sum))
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return total, fmt.Errorf("reading %s: %w", a.Key, err)
		}
		name, ok := safeEntry(h.Name)
		if !ok {
			return total, fmt.Errorf("unexpected file name %q in the backup", h.Name)
		}
		target := filepath.Join(dir, filepath.FromSlash(name))
		switch h.Typeflag {
		case tar.TypeDir:
			if err := mkdirPrivate(target); err != nil {
				return total, err
			}
		case tar.TypeReg:
			if err := mkdirPrivate(filepath.Dir(target)); err != nil {
				return total, err
			}
			f, err := openPrivate(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
			if err != nil {
				return total, err
			}
			n, err := io.Copy(f, tr)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return total, fmt.Errorf("restoring %s: %w", name, err)
			}
			total += n
		case tar.TypeSymlink:
			// Only pg_tblspc's links, which TABLESPACE_MAP replaces.
			if !strings.HasPrefix(name, "pg_tblspc/") {
				return total, fmt.Errorf("unexpected link %q in the backup", h.Name)
			}
		default:
			return total, fmt.Errorf("unexpected entry %q (type %c) in the backup", h.Name, h.Typeflag)
		}
	}
	// The rest of the stream (BASE_BACKUP leaves out tar's end blocks, or
	// sends them): read it so the checksum covers everything.
	if _, err := io.Copy(io.Discard, io.TeeReader(r, sum)); err != nil {
		return total, err
	}
	if a.SHA256 != "" && sum.hex() != a.SHA256 {
		return total, fmt.Errorf("%s doesn't match its checksum: the backup is damaged", a.Key)
	}
	return total, nil
}

// safeEntry checks a tar entry name stays inside the target directory.
func safeEntry(name string) (string, bool) {
	name = strings.TrimPrefix(name, "./")
	clean := path.Clean(name)
	if name == "" || clean == "." || path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") ||
		strings.ContainsAny(clean, "\\:\x00") {
		return "", false
	}
	return clean, true
}

// writeRecoveryConf writes recovery.signal and the recovery settings at the
// end of postgresql.auto.conf (read last: they win).
func writeRecoveryConf(dataDir string, t Target, restoreCommand string) error {
	for _, f := range []string{"standby.signal", "recovery.signal"} {
		_ = os.Remove(filepath.Join(dataDir, f))
	}
	if err := writePrivateFile(filepath.Join(dataDir, "recovery.signal"), nil); err != nil {
		return err
	}
	lines := [][2]string{{"restore_command", restoreCommand}}
	tl := t.Timeline
	if tl == "" {
		tl = "latest"
	}
	lines = append(lines, [2]string{"recovery_target_timeline", tl})
	switch {
	case t.Mark != "":
		lines = append(lines, [2]string{"recovery_target_name", t.Mark})
	case t.XID != 0:
		lines = append(lines, [2]string{"recovery_target_xid", strconv.FormatUint(uint64(t.XID), 10)},
			[2]string{"recovery_target_inclusive", "off"})
	case t.Time != nil:
		lines = append(lines, [2]string{"recovery_target_time", t.Time.UTC().Format("2006-01-02 15:04:05.999999") + "+00"})
	}
	if !t.latest() {
		lines = append(lines, [2]string{"recovery_target_action", "promote"})
	}
	// A restored copy never archives WAL anywhere (production's own
	// settings came with the data directory).
	lines = append(lines, [2]string{"archive_mode", "off"})
	var b strings.Builder
	b.WriteString("\n# Rowsafe restore (last setting wins).\n")
	for _, l := range lines {
		fmt.Fprintf(&b, "%s = %s\n", l[0], confQuote(l[1]))
	}
	f, err := openPrivate(filepath.Join(dataDir, "postgresql.auto.conf"), os.O_CREATE|os.O_APPEND|os.O_WRONLY)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(b.String()); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// confQuote quotes a postgresql.conf value: backslashes are escapes there
// (Windows paths need them doubled), quotes are doubled.
func confQuote(v string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, "'", "''").Replace(v) + "'"
}

// RestoreCommandLine is restore_command for the agent at exe reading the
// bucket with the settings in configPath (WriteWALGetConfig): no secret
// is on the command line.
func RestoreCommandLine(exe, configPath string) (string, error) {
	for _, p := range []string{exe, configPath} {
		if !filepath.IsAbs(p) || strings.ContainsAny(p, "\"'%$`\n\r") || (runtime.GOOS != "windows" && strings.Contains(p, `\`)) {
			return "", fmt.Errorf("can't use %q in restore_command", p)
		}
	}
	return fmt.Sprintf(`"%s" wal-get --config "%s" %%f "%%p"`, exe, configPath), nil
}

// WALGetConfig is what wal-get reads: the bucket, its passphrase and the
// database's folder. The file holds secrets: 0600, never in a data
// directory.
type WALGetConfig struct {
	Repo        pgbackrest.Repo `json:"repo"`
	Stanza      string          `json:"stanza"`
	SegmentSize uint64          `json:"wal_segment_size"`
	// Epoch is the restored backup's run of WAL (Manifest.Epoch): only its
	// WAL is ever handed to PostgreSQL.
	Epoch string `json:"wal_epoch"`
}

// WriteWALGetConfig writes c to path (0600).
func WriteWALGetConfig(path string, c WALGetConfig) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := writePrivateFile(tmp, b); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadWALGetConfig reads it.
func ReadWALGetConfig(path string) (WALGetConfig, error) {
	var c WALGetConfig
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("reading %s: %w", path, err)
	}
	return c, nil
}

// Exit codes of wal-get. PostgreSQL ends recovery when restore_command
// fails with a code up to 125 ("no such file": the end of the WAL), and
// stops with an error above it: a bucket that can't be read must not end
// a restore early with changes missing.
const (
	WALGetOK       = 0
	WALGetNotFound = 1
	WALGetFatal    = 200
)

// RunWALGet is the wal-get command: it fetches name into dest, trying
// again a few times when the bucket doesn't answer, and returns the exit
// code with a message for stderr.
func RunWALGet(ctx context.Context, configPath, name, dest string) (int, string) {
	c, err := ReadWALGetConfig(configPath)
	if err != nil {
		return WALGetFatal, err.Error()
	}
	if !ValidEpoch(c.Epoch) {
		return WALGetFatal, fmt.Sprintf("%s names no WAL epoch", configPath)
	}
	st, err := OpenStore(c.Repo, c.Stanza)
	if err != nil {
		return WALGetFatal, err.Error()
	}
	var last error
	for attempt := range 4 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return WALGetFatal, ctx.Err().Error()
			case <-time.After(time.Duration(attempt*attempt) * 2 * time.Second):
			}
		}
		err := WALGet(ctx, st, c.Epoch, name, dest, c.SegmentSize)
		switch {
		case err == nil:
			return WALGetOK, ""
		case errors.Is(err, ErrNotFound):
			return WALGetNotFound, ""
		}
		last = err
	}
	return WALGetFatal, "reading " + name + " from the bucket failed: " + last.Error()
}
