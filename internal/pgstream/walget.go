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

// indexWAL groups the listed wal/ objects by segment name.
func indexWAL(objs []objstore.Object) map[string]*segmentObjects {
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
		if name, ok := parseSegmentKey(o.Key); ok {
			get(name).Complete = true
			continue
		}
		if name, from, to, ok := parsePartKey(o.Key); ok {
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

// VerifyWAL checks that the bucket holds every byte of WAL from from to to
// on timeline tli: complete segments, or pieces reaching to.
func VerifyWAL(ctx context.Context, st *Store, from, to LSN, tli uint32, segSize uint64) error {
	if to <= from {
		return nil
	}
	objs, err := st.list(ctx, walDir)
	if err != nil {
		return err
	}
	idx := indexWAL(objs)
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

// FetchWAL writes the WAL file name (a segment, or a timeline history
// file) to w, as restore_command must hand it to PostgreSQL. A segment
// only partly in the bucket (the newest one) is padded with zeros to its
// full size, like pg_receivewal's .partial files: PostgreSQL reads up to
// the last complete record and stops there. It returns ErrNotFound when
// the bucket doesn't have the file.
func FetchWAL(ctx context.Context, st *Store, name string, segSize uint64, w io.Writer) error {
	if tli, ok := parseHistoryName(name); ok {
		return copyObject(ctx, st, historyKey(tli), w)
	}
	if _, _, ok := ParseSegmentName(name, segSize); !ok {
		return ErrNotFound // .partial, .backup and anything else: not kept
	}
	err := copyObject(ctx, st, segmentKey(name), w)
	if !errors.Is(err, ErrNotFound) {
		return err
	}
	objs, err := st.list(ctx, partPrefix(name))
	if err != nil {
		return err
	}
	so := indexWAL(objs)[name]
	if so == nil {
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

// WALGet is restore_command: it writes the WAL file name to path (relative
// to the current directory, PostgreSQL's data directory), atomically, or
// returns ErrNotFound. It never leaves a part of a file at path.
func WALGet(ctx context.Context, st *Store, name, path string, segSize uint64) error {
	if strings.ContainsAny(name, `/\`) || name == "" {
		return fmt.Errorf("invalid WAL file name %q", name)
	}
	if !validSegmentSize(segSize) {
		return fmt.Errorf("invalid WAL segment size %d", segSize)
	}
	tmp := path + ".rowsafe-tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	err = FetchWAL(ctx, st, name, segSize, f)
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

// readHistory reads timeline tli's history file from the bucket.
func readHistory(ctx context.Context, st *Store, tli uint32) ([]timelineSwitch, error) {
	var buf bytes.Buffer
	if err := copyObject(ctx, st, historyKey(tli), &buf); err != nil {
		return nil, err
	}
	return parseHistory(buf.Bytes())
}
