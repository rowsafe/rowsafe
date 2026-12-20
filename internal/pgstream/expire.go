package pgstream

import (
	"context"
	"strings"
	"time"
)

// Retention, as pgBackRest's repo1-retention-full: the newest RetentionFull
// full backups stay; older ones go, with the WAL only they needed (in each
// epoch, every segment before its oldest kept backup's start, on any
// timeline; epochs no kept backup uses, whole, except the newest one) and
// the Marks no kept backup can restore to any more. Leftovers of failed
// backups (no manifest, two days old) and pieces of segments uploaded whole
// since go too. Timeline history files of kept epochs stay: they are tiny
// and restores look for them.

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
	// Per epoch, the oldest kept backup: the WAL before its start goes.
	// Epochs no kept backup uses go whole, except the newest, which the
	// shipper may still be writing (its first backup isn't made yet).
	oldest := map[string]Manifest{}
	for _, m := range all {
		if _, ok := oldest[m.Epoch]; !ok {
			oldest[m.Epoch] = m
		}
	}
	newest := ""
	for _, o := range objs {
		if e, _, ok := keyEpoch(o.Key); ok && e > newest {
			newest = e
		}
	}
	segComplete := map[string]bool{}
	for _, o := range objs {
		if e, name, ok := parseSegmentKey(o.Key); ok {
			segComplete[e+"/"+name] = true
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
			epoch, _, ok := keyEpoch(o.Key)
			if !ok {
				continue
			}
			first, kept := oldest[epoch]
			if !kept {
				if epoch != newest {
					keys = append(keys, o.Key) // history files too: nothing restores from this epoch
					res.Segments++
				}
				continue
			}
			_, name, ok := parseSegmentKey(o.Key)
			piece := false
			if !ok {
				if _, name, _, _, ok = parsePartKey(o.Key); !ok {
					continue // history files
				}
				piece = true
			}
			if piece && segComplete[epoch+"/"+name] {
				keys = append(keys, o.Key)
				res.Segments++
				continue
			}
			if _, n, ok := ParseSegmentName(name, first.SegmentSize); ok && n < segNo(first.StartLSN, first.SegmentSize) {
				keys = append(keys, o.Key)
				res.Segments++
			}
		}
	}
	marks, err := Marks(ctx, st)
	if err != nil {
		return res, err
	}
	for _, mk := range marks {
		first, kept := oldest[mk.Epoch]
		if !kept && mk.Epoch == newest {
			continue // a backup made later in this epoch can restore to it
		}
		if !kept || mk.LSN < first.StopLSN {
			keys = append(keys, markKey(mk.Name))
			res.Marks = append(res.Marks, mk.Name)
		}
	}
	return res, st.remove(ctx, keys)
}
