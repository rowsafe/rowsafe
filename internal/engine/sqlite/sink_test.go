package sqlite

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// A sink's upload error is reported only while it is the newest event:
// once the bucket took a write since, the heartbeat stops repeating it.
func TestSinkErrorOnlyWhileFailing(t *testing.T) {
	now := time.Now().UTC()
	at := func(d time.Duration) *time.Time { x := now.Add(d); return &x }
	k := &sink{name: sinkPrimary}
	s := &shipper{sinks: map[string]*sink{sinkPrimary: k}}

	k.st = sinkState{LastTxnAt: at(-time.Hour), LastFailedAt: at(-time.Minute), Failed: 3, LastError: "can't reach your bucket: x"}
	if got := s.archiverStats(sinkPrimary); got.Error == "" || !got.LastFailedTime.After(*got.LastArchivedTime) {
		t.Errorf("failing: %+v", got)
	}
	// An idle database whose bucket confirmed the stream since (an agent
	// from before the fix kept LastError).
	k.st.CaughtUpAt = at(0)
	if got := s.archiverStats(sinkPrimary); got.Error != "" || got.LastArchivedTime.Before(*got.LastFailedTime) {
		t.Errorf("recovered: %+v", got)
	}
	// The -wal file can't be read: said, with nothing failing in the bucket.
	k.st.LastError = ""
	s.err = errors.New("reading the -wal file: permission denied")
	if got := s.archiverStats(sinkPrimary); !strings.Contains(got.Error, "-wal") {
		t.Errorf("shipper error: %+v", got)
	}
	// Copying off (rollback journal): no error.
	s.off = "journal_mode is delete"
	if got := s.archiverStats(sinkPrimary); got.Error != "" || got.ArchiveMode != "off" {
		t.Errorf("off: %+v", got)
	}
}

func TestPlainBucketError(t *testing.T) {
	for err, want := range map[error]string{
		context.DeadlineExceeded:                                   "can't reach",
		errors.New("Put \"https://x\": context deadline exceeded"): "can't reach",
		errors.New("dial tcp: lookup x: no such host"):             "can't reach",
		errors.New("read: connection reset by peer"):               "can't reach",
		errors.New("403 Forbidden"):                                "uploading to your bucket failed",
	} {
		if got := plainBucketError(err); !strings.HasPrefix(got, want) {
			t.Errorf("%v: %q", err, got)
		}
	}
}
