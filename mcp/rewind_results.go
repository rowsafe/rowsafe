package mcp

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/rowsafe/rowsafe/protocol"
)

const maxRewindTables = 50
const maxRewindRelated = 10

// Rewind results expose schema names and counts, without row values, SQL,
// connection details or raw engine messages.
type RewindTableCounts struct {
	Database       string                 `json:"database"`
	Table          string                 `json:"table"`
	Missing        int64                  `json:"missing_in_production"`
	Changed        int64                  `json:"changed"`
	Added          int64                  `json:"only_in_production"`
	Related        []protocol.RewindTable `json:"related,omitempty"`
	RelatedOmitted int                    `json:"related_omitted,omitempty"`
	Skipped        string                 `json:"skipped,omitempty"`
	Note           string                 `json:"note,omitempty"`
	SizeBytes      int64                  `json:"size_bytes,omitempty"`
}

type RewindCompareView struct {
	CopyID        string              `json:"copy_id"`
	Tables        []RewindTableCounts `json:"tables"`
	TablesOmitted int                 `json:"tables_omitted,omitempty"`
}

type RewindRowsCount struct {
	Database  string `json:"database"`
	Table     string `json:"table"`
	Inserted  int64  `json:"inserted"`
	Updated   int64  `json:"updated"`
	Conflicts int64  `json:"conflicts"`
}

type RewindRowsView struct {
	Partial       bool              `json:"partial" jsonschema:"the task failed after reporting table outcomes. Some databases may already have committed changes"`
	Tables        []RewindRowsCount `json:"tables"`
	TablesOmitted int               `json:"tables_omitted,omitempty"`
}

type RewindCopyResultView struct {
	CopyID      string     `json:"copy_id"`
	RecoveredTo *time.Time `json:"recovered_to,omitempty"`
	SizeBytes   int64      `json:"size_bytes"`
	Databases   int        `json:"databases"`
	Expires     time.Time  `json:"expires"`
}

type RewindOperationView struct {
	RewindID    string     `json:"rewind_id"`
	RecoveredTo *time.Time `json:"recovered_to,omitempty"`
	KeptUntil   *time.Time `json:"kept_until,omitempty"`
	RolledBack  bool       `json:"rolled_back"`
	DurationMs  int64      `json:"duration_ms"`
}

// Free text from failed comparisons may contain engine errors with SQL or
// values. Return a useful category and direct users to the dashboard for detail.
func rewindSkipReason(reason string) string {
	s := strings.ToLower(reason)
	switch {
	case s == "":
		return ""
	case strings.Contains(s, "primary key"):
		return "The primary key is missing or changed, so rows could not be matched."
	case strings.Contains(s, "too large") || strings.Contains(s, "too big") || strings.Contains(s, "up to"):
		return "The comparison limit was reached. Compare a smaller selection."
	case s == "not in the copy":
		return "This table is absent from the copy."
	case strings.Contains(s, "view") || strings.Contains(s, "time series"):
		return "This table type cannot be compared."
	default:
		return "This table could not be compared. Check the Rewind details in the Rowsafe dashboard."
	}
}

func rewindResult(t protocol.TaskView, d *TaskDetail) {
	// Pending tasks cannot establish a completed recovery or comparison result.
	if len(t.Result) == 0 {
		return
	}
	// A failed operation can still report committed databases or a rollback.
	if t.Status != protocol.StatusSucceeded {
		if t.Status != protocol.StatusFailed {
			return
		}
		switch t.Type {
		case protocol.TaskRewindRows, protocol.TaskRewindInPlace, protocol.TaskRewindUndo:
		default:
			return
		}
	}
	switch t.Type {
	case protocol.TaskRewindCompare:
		var r protocol.RewindCompareResult
		if json.Unmarshal(t.Result, &r) != nil || r.CopyID == "" || r.Tables == nil {
			return
		}
		v := &RewindCompareView{CopyID: truncate(r.CopyID, 256), Tables: []RewindTableCounts{}, TablesOmitted: max(0, len(r.Tables)-maxRewindTables)}
		for _, x := range r.Tables[:min(len(r.Tables), maxRewindTables)] {
			row := RewindTableCounts{Database: truncate(x.DB, 256), Table: truncate(x.Table, 256), Missing: x.MissingInProduction, Changed: x.Changed, Added: x.OnlyInProduction, Skipped: rewindSkipReason(x.Skipped), SizeBytes: x.SizeBytes, RelatedOmitted: max(0, len(x.Related)-maxRewindRelated)}
			if x.Note != "" {
				row.Note = "The comparison has qualifications. Check the Rewind details in the Rowsafe dashboard before choosing a recovery."
			}
			for _, rel := range x.Related[:min(len(x.Related), maxRewindRelated)] {
				row.Related = append(row.Related, protocol.RewindTable{DB: truncate(rel.DB, 256), Table: truncate(rel.Table, 256)})
			}
			v.Tables = append(v.Tables, row)
		}
		d.RewindCompare = v
	case protocol.TaskRewindRows:
		var r protocol.RewindRowsResult
		if json.Unmarshal(t.Result, &r) != nil || r.Tables == nil {
			return
		}
		v := &RewindRowsView{Partial: t.Status == protocol.StatusFailed, Tables: []RewindRowsCount{}, TablesOmitted: max(0, len(r.Tables)-maxRewindTables)}
		for _, x := range r.Tables[:min(len(r.Tables), maxRewindTables)] {
			v.Tables = append(v.Tables, RewindRowsCount{Database: truncate(x.DB, 256), Table: truncate(x.Table, 256), Inserted: x.Inserted, Updated: x.Updated, Conflicts: x.Conflicts})
		}
		d.RewindRows = v
	case protocol.TaskRewindCopy:
		var r protocol.RewindCopyResult
		if json.Unmarshal(t.Result, &r) != nil || r.CopyID == "" {
			return
		}
		d.RewindCopy = &RewindCopyResultView{CopyID: truncate(r.CopyID, 256), RecoveredTo: r.RecoveredTo, SizeBytes: r.SizeBytes, Databases: len(r.Databases), Expires: r.Expires}
	case protocol.TaskRewindInPlace:
		var r protocol.RewindInPlaceResult
		if json.Unmarshal(t.Result, &r) != nil || r.RewindID == "" {
			return
		}
		d.RewindOperation = &RewindOperationView{RewindID: truncate(r.RewindID, 256), RecoveredTo: r.RecoveredTo, KeptUntil: r.KeptUntil, RolledBack: r.RolledBack, DurationMs: r.DurationMs}
	case protocol.TaskRewindUndo:
		var r protocol.RewindUndoResult
		if json.Unmarshal(t.Result, &r) != nil || r.RewindID == "" {
			return
		}
		d.RewindOperation = &RewindOperationView{RewindID: truncate(r.RewindID, 256), KeptUntil: r.KeptUntil, RolledBack: r.RolledBack, DurationMs: r.DurationMs}
	}
}

func writeRewindResult(b *textBuilder, d TaskDetail) {
	if r := d.RewindCompare; r != nil {
		b.line("Comparison of copy %s with production. Counts describe the task's observation.", r.CopyID)
		for _, x := range r.Tables {
			if x.Skipped != "" {
				b.line("%s.%s was skipped. %s", x.Database, x.Table, x.Skipped)
			} else {
				b.line("%s.%s has %d missing in production, %d changed, %d only in production.", x.Database, x.Table, x.Missing, x.Changed, x.Added)
			}
			for _, rel := range x.Related {
				b.line("Related table %s.%s.", rel.DB, rel.Table)
			}
			if x.RelatedOmitted > 0 {
				b.line("%d more related tables omitted.", x.RelatedOmitted)
			}
			if x.Note != "" {
				b.line("%s", x.Note)
			}
		}
		if r.TablesOmitted > 0 {
			b.line("%d more tables omitted. Review all tables in the Rowsafe dashboard.", r.TablesOmitted)
		}
		b.line("Review the affected and related tables before authorizing any recovery.")
	}
	if r := d.RewindRows; r != nil {
		if r.Partial {
			b.line("Partial recovery. The task failed and earlier databases may already have committed changes. Check the reported tables before any retry.")
		}
		for _, x := range r.Tables {
			label := "conflicts"
			if x.Conflicts == 1 {
				label = "conflict"
			}
			b.line("%s.%s reports %d inserted, %d updated and %d %s.", x.Database, x.Table, x.Inserted, x.Updated, x.Conflicts, label)
		}
		if r.TablesOmitted > 0 {
			b.line("%d more tables omitted. Review all results in the Rowsafe dashboard.", r.TablesOmitted)
		}
		b.line("Check the task status and conflicts before concluding that recovery completed.")
	}
	if r := d.RewindCopy; r != nil {
		b.line("Copy %s reports %s across %d databases.", r.CopyID, humanBytes(r.SizeBytes), r.Databases)
		if !r.Expires.IsZero() {
			b.line("Expires %s.", r.Expires.UTC().Format(time.RFC3339))
		}
		if r.RecoveredTo != nil {
			b.line("Recovered through %s.", r.RecoveredTo.UTC().Format(time.RFC3339))
		}
	}
	if r := d.RewindOperation; r != nil {
		b.line("Rewind %s reports rollback=%t.", r.RewindID, r.RolledBack)
		if r.KeptUntil != nil {
			b.line("Data is kept until %s.", r.KeptUntil.UTC().Format(time.RFC3339))
		}
		if r.RecoveredTo != nil {
			b.line("Recovered through %s.", r.RecoveredTo.UTC().Format(time.RFC3339))
		}
	}
}
