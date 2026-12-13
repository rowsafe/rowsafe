package mcp

import (
	"context"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/rowsafe/rowsafe/protocol"
)

// Rewind is read-only here. Guard's rule: AI agents never restore over
// production by themselves. Copies, bringing rows back and rewinding a
// database are done by people in the dashboard (Rewind) or with
// `rowsafe rewind`, after confirming, or by an assistant once they agree
// (request_change, approval_tools.go).

// rewindGuidance is what an assistant tells the user when something went
// wrong.
const rewindGuidance = "If data was lost or damaged, tell the user they can Rewind in the Rowsafe dashboard (Rewind tab): restore a copy at an available recovery point or Mark, compare it with production and bring the missing rows back with one click, or rewind the whole database. `rowsafe rewind` does the same from a terminal. Never restore anything on your own. If the user wants you to do it, request_change (restore_copy, compare_copy, bring_back_rows, rewind_in_place) does it once they agree."

type RewindWindowView struct {
	Database string `json:"database"`
	// Earliest and Latest bound the recovery window.
	Earliest *time.Time `json:"earliest,omitempty" jsonschema:"earliest recovery time reported by the agent"`
	Latest   *time.Time `json:"latest,omitempty" jsonschema:"latest recovery time reported by the agent"`
	Marks    []string   `json:"marks,omitempty" jsonschema:"the newest restore points (Marks), newest first"`
	// Copy is the database's restored copy, if any.
	Copy *RewindCopyView `json:"copy,omitempty"`
	// Kept lists data kept aside by rewinds of the whole database (Undo).
	Kept             []RewindKeptView `json:"kept,omitempty"`
	CanRewindInPlace bool             `json:"can_rewind_in_place" jsonschema:"whether the whole database can be rewound in place on its server (the user does it)"`
	InPlaceReason    string           `json:"in_place_reason,omitempty"`
	Guidance         string           `json:"guidance"`
}

type RewindCopyView struct {
	TaskID      string     `json:"task_id,omitempty"`
	Error       string     `json:"error,omitempty"`
	ID          string     `json:"id"`
	Status      string     `json:"status" jsonschema:"restoring, ready, failed or removed"`
	TargetTime  *time.Time `json:"target_time,omitempty"`
	TargetMark  string     `json:"target_mark,omitempty"`
	RecoveredTo *time.Time `json:"recovered_to,omitempty" jsonschema:"the commit time of the last change in the copy"`
	SizeBytes   int64      `json:"size_bytes"`
	Expires     time.Time  `json:"expires" jsonschema:"when Rowsafe deletes the copy by itself"`
}

type RewindKeptView struct {
	RewindID  string     `json:"rewind_id"`
	Status    string     `json:"status" jsonschema:"before_rewind (Undo is possible) or after_undo"`
	SizeBytes int64      `json:"size_bytes"`
	Expires   *time.Time `json:"expires,omitempty"`
}

func (t *tools) addRewindReadTools(s *sdk.Server) {
	sdk.AddTool(s, &sdk.Tool{
		Name: "rewind_window",
		Description: "Shows a database's recovery options for its engine, including the recovery window, the newest Marks (restore points), " +
			"a restored copy if one exists, and data kept aside by a rewind of the whole database. Read-only: it restores nothing. " +
			t.scopedText(
				"Recovery options are available in the Rowsafe dashboard under Rewind.",
				"Restoring a copy, bringing rows back and rewinding a database are the user's call (Rewind in the dashboard, `rowsafe rewind`, or your request_change once they agree).",
			),
		Annotations: readOnly("Rewind window"),
	}, t.rewindWindow)
}

func (t *tools) rewindWindow(ctx context.Context, _ *sdk.CallToolRequest, in databaseInput) (*sdk.CallToolResult, RewindWindowView, error) {
	d, err := t.c.Database(ctx, in.Database)
	if err != nil {
		return nil, RewindWindowView{}, apiError(err)
	}
	info, err := t.c.RewindInfo(ctx, d.ID)
	if err != nil {
		return nil, RewindWindowView{}, apiError(err)
	}
	out := RewindWindowView{Database: d.Name, Earliest: info.Earliest, Latest: info.Latest,
		CanRewindInPlace: info.CanRewindInPlace, InPlaceReason: info.InPlaceReason, Guidance: t.scopedText("Review the recovery window, available Marks and copy status. For recovery, use Rewind in the Rowsafe dashboard. Recovery options depend on the database engine. Never restore anything on your own.", rewindGuidance)}
	for i, m := range info.Marks {
		if i == 10 {
			break
		}
		out.Marks = append(out.Marks, m.Name)
	}
	if c := info.Copy; c != nil {
		out.Copy = &RewindCopyView{ID: c.ID, Status: c.Status, TargetTime: c.Target.Time, TargetMark: c.Target.Mark,
			RecoveredTo: c.RecoveredTo, SizeBytes: c.SizeBytes, Expires: c.Expires, TaskID: truncate(c.TaskID, 256)}
		if c.Error != "" {
			out.Copy.Error = "The copy failed. Check its task or the Rewind details in the Rowsafe dashboard."
		}
	}
	for _, k := range info.Kept {
		out.Kept = append(out.Kept, RewindKeptView{RewindID: k.RewindID, Status: k.Status, SizeBytes: k.SizeBytes, Expires: k.Expires})
	}

	var b textBuilder
	if info.Earliest != nil && info.Latest != nil && protocol.EngineHas(d.Engine, protocol.FeaturePointInTime) {
		b.line("%s can be rewound to any second from %s to %s.", d.Name, info.Earliest.UTC().Format(time.RFC3339), info.Latest.UTC().Format(time.RFC3339))
	} else if info.Earliest != nil && info.Latest != nil {
		b.line("%s has backup recovery options from %s to %s. This engine restores saved backups and Marks.", d.Name, info.Earliest.UTC().Format(time.RFC3339), info.Latest.UTC().Format(time.RFC3339))
	} else {
		b.line("%s has no recovery window yet (it starts with the first backup).", d.Name)
	}
	if len(out.Marks) > 0 {
		b.line("Newest Marks: %s.", joinNames(out.Marks))
	}
	if c := out.Copy; c != nil {
		b.line("A copy exists (%s, %s), deleted by itself at %s.", c.Status, humanBytes(c.SizeBytes), c.Expires.UTC().Format(time.RFC3339))
		if c.TaskID != "" {
			b.line("Follow the copy with get_task using task_id %q.", c.TaskID)
		}
		if c.Error != "" {
			b.line("%s", c.Error)
		}
	}
	for _, k := range out.Kept {
		if k.Status == protocol.RewindKeptBefore {
			b.line("The database was rewound in place (%s); the data from before is kept, so the user can undo it.", k.RewindID)
		}
	}
	b.line("Next: %s", out.Guidance)
	return text(b), out, nil
}

func joinNames(s []string) string {
	out := ""
	for i, n := range s {
		if i > 0 {
			out += ", "
		}
		out += n
	}
	return out
}
