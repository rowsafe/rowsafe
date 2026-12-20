package pgstream

import (
	"context"
	"time"

	"github.com/rowsafe/rowsafe/protocol"
)

// ArchiverMode is protocol.ArchiverStats.Mode for a database whose WAL
// streams to the bucket: the Spool fields then describe WAL PostgreSQL has
// written that isn't in the bucket yet (what the replication slot holds).
const ArchiverMode = "stream"

// stallAfter is how long WAL may wait for its upload before it is reported
// as stalled.
const stallAfter = 5 * time.Minute

// SlotState is the replication slot as PostgreSQL reports it.
type SlotState struct {
	Exists bool
	// Behind is how much WAL the slot holds back (bytes from its position
	// to PostgreSQL's current one): it stays in pg_wal until uploaded.
	Behind    int64
	WALStatus string
	Active    bool
}

// SlotState reads the slot (for reports: it shows the WAL kept for the
// bucket even while the agent is away).
func (s Source) SlotState(ctx context.Context) (SlotState, error) {
	conn, err := s.connect(ctx)
	if err != nil {
		return SlotState{}, err
	}
	defer conn.Close(context.WithoutCancel(ctx))
	si, err := s.readSlot(ctx, conn)
	if err != nil {
		return SlotState{}, err
	}
	return SlotState{Exists: si.Exists, Behind: si.Behind, WALStatus: si.WALStatus, Active: si.Active}, nil
}

// ArchiverStats reports the stream the way the control plane reads
// PostgreSQL's pg_stat_archiver: ArchiveMode "on" once WAL streams,
// "off" while PostgreSQL's settings don't allow it; uploads counted as
// archived files, failed uploads as failures; Error only when PostgreSQL
// can't be reached.
func (st Status) ArchiverStats(slot *SlotState) protocol.ArchiverStats {
	a := protocol.ArchiverStats{
		ArchivedCount: st.ArchivedCount, FailedCount: st.FailedCount,
		LastArchivedTime: st.LastArchivedAt, LastFailedTime: st.LastFailedAt,
		Mode: ArchiverMode, LastPushedWAL: st.LastSegment, PushFailedCount: st.FailedCount,
	}
	switch {
	case st.Settings != "":
		a.ArchiveMode = "off"
		a.LastPushError = st.Settings
	case st.Streaming || st.ArchivedCount > 0:
		a.ArchiveMode = "on"
	}
	if st.ConnError {
		a.Error = st.Error
	} else if st.Error != "" {
		a.LastPushError = st.Error
	}
	if st.Gap != "" && a.LastPushError == "" {
		a.LastPushError = st.Gap
	}
	if st.ServerEnd > st.Uploaded {
		a.SpoolBytes = int64(st.ServerEnd - st.Uploaded)
	}
	if slot != nil && slot.Behind > a.SpoolBytes {
		a.SpoolBytes = slot.Behind
	}
	if !st.Waiting.IsZero() {
		w := st.Waiting.UTC()
		a.SpoolOldestTime = &w
		a.SpoolStalled = time.Since(st.Waiting) > stallAfter
	}
	if !st.Streaming && slot != nil && slot.Exists && slot.Behind > 0 && st.Settings == "" {
		// Nothing uploads while WAL piles up behind the slot.
		a.SpoolStalled = a.SpoolStalled || (st.LastArchivedAt != nil && time.Since(*st.LastArchivedAt) > stallAfter)
	}
	if slot != nil && slot.WALStatus == "lost" {
		a.SpoolStalled = true
		a.LastPushError = "PostgreSQL removed WAL the replication slot held (max_slot_wal_keep_size): the next full backup starts a new unbroken run"
	}
	return a
}
