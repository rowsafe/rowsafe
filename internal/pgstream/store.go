package pgstream

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/rowsafe/rowsafe/internal/objstore"
	"github.com/rowsafe/rowsafe/internal/pgbackrest"
)

// The bucket. Everything of one database lives in its folder,
// <ROWSAFE_REPO_PATH_PREFIX>/<stanza>/ (the folder Rowsafe Storage keeps per
// database), and every object is compressed (zstd) and then encrypted on
// this server (objstore.Seal, the passphrase in ROWSAFE_REPO_CIPHER_PASS,
// which never leaves it), like the other engines whose backups Rowsafe
// writes itself:
//
//	rowsafe-pgstream.json                      what this folder is (system identifier)
//	backups/<label>/base.tar.zst               the data directory (tar, as BASE_BACKUP sends it)
//	backups/<label>/<tablespace oid>.tar.zst   each tablespace
//	backups/<label>/backup_manifest.zst        PostgreSQL's backup manifest
//	backups/<label>/manifest.json              Rowsafe's, written last: the backup is complete
//	wal/<epoch>/<segment>.zst                  a complete WAL segment (000000010000000A000000FF)
//	wal/<epoch>/<segment>.part/<from>-<to>.zst bytes [from, to) of a segment not complete yet
//	wal/<epoch>/<tli>.history.zst              a timeline's history file
//	marks/<name>.json                          a Mark (restore point): position and time
//
// Names say where in the log, never what is in it.

const (
	markerKey   = "rowsafe-pgstream.json"
	backupsDir  = "backups/"
	walDir      = "wal/"
	marksDir    = "marks/"
	manifestObj = "manifest.json"
	partSuffix  = ".part/"
)

// Store is one database's folder in the bucket.
type Store struct {
	st   *objstore.Store
	pass string
}

var folderRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)

// OpenStore opens the folder of a database (its stanza, or repo.Folder
// when its backups were started afresh in another folder).
func OpenStore(repo pgbackrest.Repo, stanza string) (*Store, error) {
	if repo.SFTP() {
		return nil, objstore.ErrSFTPRepo
	}
	if repo.Posix() {
		return nil, errors.New("this backup method needs a bucket (ROWSAFE_REPO_TYPE=s3)")
	}
	if err := repo.Validate(); err != nil {
		return nil, err
	}
	folder := cmp.Or(repo.Folder, stanza)
	if !folderRE.MatchString(folder) {
		return nil, fmt.Errorf("invalid backup folder name %q", folder)
	}
	st, err := objstore.New(repo, folder)
	if err != nil {
		return nil, err
	}
	return &Store{st: st, pass: repo.CipherPass}, nil
}

// newStore wraps an objstore.Store (tests).
func newStore(st *objstore.Store, pass string) *Store { return &Store{st: st, pass: pass} }

// Location names the folder (for messages and caches).
func (s *Store) Location() string { return s.st.Location() }

// newEncoder is a zstd encoder that stays gentle on the server's CPU.
func newEncoder(w io.Writer) (*zstd.Encoder, error) {
	return zstd.NewWriter(w, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(1),
		zstd.WithLowerEncoderMem(true))
}

// putResult is what a streamed upload stored.
type putResult struct {
	Plain  int64  // bytes read from the source
	Stored int64  // bytes stored (compressed, encrypted)
	SHA256 string // of the plain bytes, hex
}

type countingHash struct {
	h hash.Hash
	n int64
}

func (c *countingHash) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return c.h.Write(p)
}

func newSHA256() hash.Hash { return sha256.New() }

func (c *countingHash) hex() string { return hex.EncodeToString(c.h.Sum(nil)) }

// put streams src, compressed and sealed, into key. Nothing is stored
// unless src reads to io.EOF.
func (s *Store) put(ctx context.Context, key string, src io.Reader) (putResult, error) {
	sum := &countingHash{h: sha256.New()}
	pr, pw := io.Pipe()
	go func() {
		sw, err := objstore.Seal(pw, s.pass)
		if err == nil {
			var zw *zstd.Encoder
			if zw, err = newEncoder(sw); err == nil {
				_, err = io.Copy(zw, io.TeeReader(src, sum))
				if cerr := zw.Close(); err == nil {
					err = cerr
				}
			}
			if cerr := sw.Close(); err == nil {
				err = cerr
			}
		}
		pw.CloseWithError(err) // nil: EOF, the upload completes
	}()
	n, err := s.st.Put(ctx, key, pr)
	pr.CloseWithError(errors.New("upload stopped"))
	if err != nil {
		return putResult{}, err
	}
	return putResult{Plain: sum.n, Stored: n, SHA256: hex.EncodeToString(sum.h.Sum(nil))}, nil
}

// putBytes stores a small object.
func (s *Store) putBytes(ctx context.Context, key string, data []byte) error {
	_, err := s.put(ctx, key, bytes.NewReader(data))
	return err
}

func (s *Store) putJSON(ctx context.Context, key string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return s.putBytes(ctx, key, data)
}

// ErrNotFound: no such object.
var ErrNotFound = objstore.ErrNotFound

// open opens key for reading its plain bytes. A wrong passphrase or
// altered data fails the read (objstore.ErrBadPassphrase).
func (s *Store) open(ctx context.Context, key string) (io.ReadCloser, error) {
	rc, err := s.st.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	pr, err := objstore.Open(rc, s.pass)
	if err != nil {
		rc.Close()
		return nil, err
	}
	zr, err := zstd.NewReader(pr, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true))
	if err != nil {
		rc.Close()
		return nil, err
	}
	return &stackReader{Reader: zr, close: func() error { zr.Close(); return rc.Close() }}, nil
}

type stackReader struct {
	io.Reader
	close func() error
}

func (r *stackReader) Close() error { return r.close() }

// getBytes reads a small object (at most 64 MiB).
func (s *Store) getBytes(ctx context.Context, key string) ([]byte, error) {
	r, err := s.open(ctx, key)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, 64<<20))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", key, err)
	}
	return b, nil
}

func (s *Store) getJSON(ctx context.Context, key string, v any) error {
	b, err := s.getBytes(ctx, key)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("reading %s: %w", key, err)
	}
	return nil
}

// list returns the objects under prefix (relative keys), sorted by key.
func (s *Store) list(ctx context.Context, prefix string) ([]objstore.Object, error) {
	return s.st.List(ctx, prefix)
}

// remove deletes objects in order and stops at the first failure (callers
// put what must go first, such as a manifest, first).
func (s *Store) remove(ctx context.Context, keys []string) error {
	for _, k := range keys {
		if err := s.st.Delete(ctx, k); err != nil {
			return err
		}
	}
	return nil
}

// marker is rowsafe-pgstream.json: which PostgreSQL server the folder's
// backups are of. A folder never mixes two servers' WAL.
type marker struct {
	Engine           string    `json:"engine"`
	Method           string    `json:"method"`
	SystemIdentifier string    `json:"system_identifier"`
	SegmentSize      uint64    `json:"wal_segment_size"`
	CreatedAt        time.Time `json:"created_at"`
}

// ErrOtherServer: the folder holds the backups of another PostgreSQL
// server (another system identifier).
var ErrOtherServer = errors.New("the backup folder holds the backups of another PostgreSQL server")

// ensureMarker writes the marker, or checks that an existing one is this
// server's (and that the passphrase opens it).
func (s *Store) ensureMarker(ctx context.Context, sysID string, segSize uint64) error {
	var m marker
	err := s.getJSON(ctx, markerKey, &m)
	switch {
	case err == nil:
		if m.SystemIdentifier != sysID {
			return fmt.Errorf("%w (%s): pick another backup folder for this one", ErrOtherServer, s.Location())
		}
		if m.SegmentSize != 0 && m.SegmentSize != segSize {
			return fmt.Errorf("the backups in %s were made with %d-byte WAL segments, this server writes %d-byte ones", s.Location(), m.SegmentSize, segSize)
		}
		return nil
	case errors.Is(err, ErrNotFound):
		return s.putJSON(ctx, markerKey, marker{Engine: "postgresql", Method: Method, SystemIdentifier: sysID,
			SegmentSize: segSize, CreatedAt: time.Now().UTC()})
	case errors.Is(err, objstore.ErrBadPassphrase):
		return fmt.Errorf("the backups in %s were encrypted with another passphrase than this server's ROWSAFE_REPO_CIPHER_PASS", s.Location())
	}
	return err
}

// readMarker reads the marker.
func (s *Store) readMarker(ctx context.Context) (marker, error) {
	var m marker
	err := s.getJSON(ctx, markerKey, &m)
	return m, err
}

// Method is this backup method's name (ROWSAFE_PG_BACKUP_METHOD=stream).
const Method = "stream"

// Epochs. The WAL in the bucket is kept in runs that are known to be one
// unbroken history: wal/<epoch>/. A new epoch starts whenever the shipper
// can't prove the server's WAL continues what is stored: the first start,
// a gap (the slot was missing, invalidated or moved by someone else), or
// WAL that went back (a server restored from a snapshot, a failover to a
// replica that was behind, a restored copy promoted in its place). A
// backup, a Mark and a restore use one epoch only, so WAL of an abandoned
// history can never be mixed into a restore.
var epochRE = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}-[0-9]{6}$`)

// NewEpoch names a new epoch (sortable: its start time, in microseconds).
func NewEpoch(now time.Time) string {
	now = now.UTC()
	return now.Format("20060102-150405-") + fmt.Sprintf("%06d", now.Nanosecond()/1000)
}

// ValidEpoch reports whether s names an epoch.
func ValidEpoch(s string) bool { return epochRE.MatchString(s) }

func epochDir(epoch string) string { return walDir + epoch + "/" }

func segmentKey(epoch, name string) string { return epochDir(epoch) + name + ".zst" }

func partPrefix(epoch, name string) string { return epochDir(epoch) + name + partSuffix }

func partKey(epoch, name string, from, to uint64) string {
	return fmt.Sprintf("%s%08X-%08X.zst", partPrefix(epoch, name), from, to)
}

func historyKey(epoch string, tli uint32) string { return epochDir(epoch) + HistoryName(tli) + ".zst" }

// keyEpoch reads the epoch of a wal/<epoch>/... key.
func keyEpoch(key string) (epoch, rest string, ok bool) {
	r, found := strings.CutPrefix(key, walDir)
	if !found {
		return "", "", false
	}
	epoch, rest, found = strings.Cut(r, "/")
	return epoch, rest, found && ValidEpoch(epoch)
}

// parsePartKey reads wal/<epoch>/<segment>.part/<from>-<to>.zst.
func parsePartKey(key string) (epoch, segment string, from, to uint64, ok bool) {
	epoch, rest, found := keyEpoch(key)
	if !found {
		return "", "", 0, 0, false
	}
	seg, piece, found := strings.Cut(rest, partSuffix)
	if !found || !segmentRE.MatchString(seg) {
		return "", "", 0, 0, false
	}
	var f, t uint64
	if n, err := fmt.Sscanf(piece, "%08X-%08X.zst", &f, &t); n != 2 || err != nil || t <= f || piece != fmt.Sprintf("%08X-%08X.zst", f, t) {
		return "", "", 0, 0, false
	}
	return epoch, seg, f, t, true
}

// parseSegmentKey reads wal/<epoch>/<segment>.zst.
func parseSegmentKey(key string) (epoch, name string, ok bool) {
	epoch, rest, found := keyEpoch(key)
	if !found {
		return "", "", false
	}
	name, found = strings.CutSuffix(rest, ".zst")
	return epoch, name, found && segmentRE.MatchString(name)
}
