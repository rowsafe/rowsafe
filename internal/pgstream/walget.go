package pgstream

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/rowsafe/rowsafe/internal/objstore"
)

// Reading WAL back: what restore_command asks for during a restore
// (rowsafe-agent wal-get), and the checks that a backup's WAL is there.

// walPiece is a stored part of a segment: bytes [From, To).
type walPiece struct {
	Key      string
	From, To uint64
}

// segmentObjects is what the bucket holds of one segment.
type segmentObjects struct {
	Complete bool
	Pieces   []walPiece
}

// indexWAL groups the listed objects of one epoch by segment name (objects
// of other epochs are left out).
func indexWAL(epoch string, objs []objstore.Object) map[string]*segmentObjects {
	idx := map[string]*segmentObjects{}
	get := func(name string) *segmentObjects {
		so := idx[name]
		if so == nil {
			so = &segmentObjects{}
			idx[name] = so
		}
		return so
	}
	for _, o := range objs {
		if e, name, ok := parseSegmentKey(o.Key); ok {
			if e == epoch {
				get(name).Complete = true
			}
			continue
		}
		if e, name, from, to, ok := parsePartKey(o.Key); ok && e == epoch {
			so := get(name)
			so.Pieces = append(so.Pieces, walPiece{Key: o.Key, From: from, To: to})
		}
	}
	return idx
}

// coverPlan picks pieces that together hold [0, upTo) of a segment, in
// order, each used from where the previous one ends; covered is how far
// they reach from 0 (pieces overlap after the agent restarted mid-segment).
func coverPlan(pieces []walPiece) (plan []walPiece, covered uint64) {
	ps := slices.Clone(pieces)
	slices.SortFunc(ps, func(a, b walPiece) int {
		switch {
		case a.From != b.From:
			if a.From < b.From {
				return -1
			}
			return 1
		case a.To > b.To:
			return -1
		case a.To < b.To:
			return 1
		}
		return 0
	})
	for {
		best := -1
		for i, p := range ps {
			if p.From <= covered && p.To > covered && (best < 0 || p.To > ps[best].To) {
				best = i
			}
		}
		if best < 0 {
			return plan, covered
		}
		plan = append(plan, ps[best])
		covered = ps[best].To
	}
}

// VerifyWAL checks that epoch holds every byte of WAL from from to to on
// timeline tli: complete segments, or pieces reaching to.
func VerifyWAL(ctx context.Context, st *Store, epoch string, from, to LSN, tli uint32, segSize uint64) error {
	if !ValidEpoch(epoch) {
		return fmt.Errorf("invalid WAL epoch %q", epoch)
	}
	if to <= from {
		return nil
	}
	objs, err := st.list(ctx, epochDir(epoch))
	if err != nil {
		return err
	}
	idx := indexWAL(epoch, objs)
	last := segNo(to-1, segSize)
	for n := segNo(from, segSize); n <= last; n++ {
		name := SegmentName(tli, n, segSize)
		so := idx[name]
		if so != nil && so.Complete {
			continue
		}
		need := segSize
		if n == last {
			need = uint64(to - segStart(n, segSize))
		}
		if so != nil {
			if _, covered := coverPlan(so.Pieces); covered >= need {
				continue
			}
		}
		return fmt.Errorf("WAL segment %s is missing from the bucket", name)
	}
	return nil
}

// errPiecesMoved: pieces listed for a segment were gone when read (the
// shipper uploaded the complete segment meanwhile and removed them). Read
// again; never taken for "not in the bucket".
var errPiecesMoved = errors.New("the pieces of a WAL segment changed while it was read")

// FetchWAL writes the WAL file name (a segment, or a timeline history
// file) of epoch to w, as restore_command must hand it to PostgreSQL. A
// segment only partly in the bucket (the newest one) is padded with zeros
// to its full size, like pg_receivewal's .partial files: PostgreSQL reads
// up to the last complete record and stops there. It returns ErrNotFound
// only when the bucket has nothing of the file, and errPiecesMoved when
// what it listed went away while it read (w then holds a part: start
// again).
func FetchWAL(ctx context.Context, st *Store, epoch, name string, segSize uint64, w io.Writer) error {
	if !ValidEpoch(epoch) {
		return fmt.Errorf("invalid WAL epoch %q", epoch)
	}
	if tli, ok := parseHistoryName(name); ok {
		return copyObject(ctx, st, historyKey(epoch, tli), w)
	}
	if _, _, ok := ParseSegmentName(name, segSize); !ok {
		return ErrNotFound // .partial, .backup and anything else: not kept
	}
	err := copyObject(ctx, st, segmentKey(epoch, name), w)
	if !errors.Is(err, ErrNotFound) {
		return err
	}
	objs, err := st.list(ctx, partPrefix(epoch, name))
	if err != nil {
		return err
	}
	so := indexWAL(epoch, objs)[name]
	if so == nil {
		// Nothing listed: maybe the complete segment arrived (and its
		// pieces went) between the two looks.
		if err := copyObject(ctx, st, segmentKey(epoch, name), w); !errors.Is(err, ErrNotFound) {
			return err
		}
		return ErrNotFound
	}
	plan, covered := coverPlan(so.Pieces)
	if covered == 0 {
		return ErrNotFound
	}
	if covered > segSize {
		return fmt.Errorf("WAL segment %s: pieces reach past its end", name)
	}
	var pos uint64
	for _, p := range plan {
		r, err := st.open(ctx, p.Key)
		if errors.Is(err, ErrNotFound) {
			return errPiecesMoved
		}
		if err != nil {
			return err
		}
		if skip := pos - p.From; skip > 0 {
			if _, err := io.CopyN(io.Discard, r, int64(skip)); err != nil {
				r.Close()
				return fmt.Errorf("reading %s: %w", p.Key, err)
			}
		}
		n, err := io.CopyN(w, r, int64(p.To-pos))
		r.Close()
		if err != nil {
			return fmt.Errorf("reading %s: %w", p.Key, err)
		}
		pos += uint64(n)
	}
	_, err = io.CopyN(w, zeroReader{}, int64(segSize-pos))
	return err
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func copyObject(ctx context.Context, st *Store, key string, w io.Writer) error {
	r, err := st.open(ctx, key)
	if err != nil {
		return err
	}
	defer r.Close()
	if _, err := io.Copy(w, r); err != nil {
		return fmt.Errorf("reading %s: %w", key, err)
	}
	return nil
}

// WALGet is restore_command: it writes the WAL file name of epoch to path
// (relative to the current directory, PostgreSQL's data directory),
// atomically, or returns ErrNotFound. It never leaves a part of a file at
// path.
func WALGet(ctx context.Context, st *Store, epoch, name, path string, segSize uint64) error {
	if strings.ContainsAny(name, `/\`) || name == "" {
		return fmt.Errorf("invalid WAL file name %q", name)
	}
	if !validSegmentSize(segSize) {
		return fmt.Errorf("invalid WAL segment size %d", segSize)
	}
	tmp := path + ".rowsafe-tmp"
	f, err := openPrivate(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY)
	if err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		err = FetchWAL(ctx, st, epoch, name, segSize, f)
		if !errors.Is(err, errPiecesMoved) || attempt == 4 {
			break
		}
		// Start the file again from what the bucket holds now.
		if err = f.Truncate(0); err == nil {
			_, err = f.Seek(0, io.SeekStart)
		}
		if err != nil {
			break
		}
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// readHistory reads timeline tli's history file from epoch.
func readHistory(ctx context.Context, st *Store, epoch string, tli uint32) ([]timelineSwitch, error) {
	var buf bytes.Buffer
	if err := copyObject(ctx, st, historyKey(epoch, tli), &buf); err != nil {
		return nil, err
	}
	return parseHistory(buf.Bytes())
}
