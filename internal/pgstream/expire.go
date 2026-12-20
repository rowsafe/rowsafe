package pgstream

import (
	"context"
	"strings"
	"time"
)

// Retention, as pgBackRest's repo1-retention-full: the newest RetentionFull
// full backups stay; older ones go, with the WAL only they needed (every
// segment before the oldest kept backup's start, on any timeline) and the
// Marks before the oldest kept backup's end, which nothing can restore to
// any more. Leftovers of failed backups (no manifest, two days old) and
// pieces of segments uploaded whole since go too. Timeline history files
// stay: they are tiny and restores look for them.

// DefaultRetentionFull is how many full backups stay when the database's
// setting is unset.
const DefaultRetentionFull = 2

// orphanAge is how old a backup's files without a manifest must be to be
// removed (a backup still running has none yet).
const orphanAge = 48 * time.Hour

// ExpireResult says what retention removed.
type ExpireResult struct {
	Backups  []string // labels
	Segments int      // WAL objects
	Marks    []string
	Kept     []string // the labels still there
}

// Expire applies retention.
func Expire(ctx context.Context, st *Store, retentionFull int) (ExpireResult, error) {
	var res ExpireResult
	if retentionFull < 1 {
		retentionFull = DefaultRetentionFull
	}
	all, err := Backups(ctx, st)
	if err != nil {
		return res, err
	}
	objs, err := st.list(ctx, "")
	if err != nil {
		return res, err
	}
	complete := map[string]bool{}
	for _, m := range all {
		complete[m.Label] = true
	}
	drop := map[string]bool{}
	if len(all) > retentionFull {
		for _, m := range all[:len(all)-retentionFull] {
			drop[m.Label] = true
			res.Backups = append(res.Backups, m.Label)
		}
		all = all[len(all)-retentionFull:]
	}
	for _, m := range all {
		res.Kept = append(res.Kept, m.Label)
	}
	var keys []string
	var oldest *Manifest
	if len(all) > 0 {
		oldest = &all[0]
	}
	segComplete := map[string]bool{}
	for _, o := range objs {
		if name, ok := parseSegmentKey(o.Key); ok {
			segComplete[name] = true
		}
	}
	for _, o := range objs {
		switch {
		case strings.HasPrefix(o.Key, backupsDir):
			label, _, _ := strings.Cut(strings.TrimPrefix(o.Key, backupsDir), "/")
			if drop[label] || (!complete[label] && time.Since(o.LastModified) > orphanAge) {
				if strings.HasSuffix(o.Key, "/"+manifestObj) {
					// The manifest first: a backup missing files must
					// never look complete.
					keys = append([]string{o.Key}, keys...)
				} else {
					keys = append(keys, o.Key)
				}
			}
		case strings.HasPrefix(o.Key, walDir):
			name, ok := parseSegmentKey(o.Key)
			piece := false
			if !ok {
				if name, _, _, ok = parsePartKey(o.Key); !ok {
					continue // history files
				}
				piece = true
			}
			if piece && segComplete[name] {
				keys = append(keys, o.Key)
				res.Segments++
				continue
			}
			if oldest == nil {
				continue
			}
			if _, n, ok := ParseSegmentName(name, oldest.SegmentSize); ok && n < segNo(oldest.StartLSN, oldest.SegmentSize) {
				keys = append(keys, o.Key)
				res.Segments++
			}
		}
	}
	if oldest != nil {
		marks, err := Marks(ctx, st)
		if err != nil {
			return res, err
		}
		for _, mk := range marks {
			if mk.LSN < oldest.StopLSN {
				keys = append(keys, markKey(mk.Name))
				res.Marks = append(res.Marks, mk.Name)
			}
		}
	}
	return res, st.remove(ctx, keys)
}
