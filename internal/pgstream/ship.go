package pgstream

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"hash"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
)

// WAL streaming. The shipper is a replication client, like pg_receivewal:
// it streams WAL from a physical replication slot (START_REPLICATION SLOT
// rowsafe PHYSICAL) into a local file per segment and uploads it,
// compressed and encrypted:
//
//   - a complete segment is uploaded at once, as one object;
//   - the segment being written is uploaded in pieces ([from, to) byte
//     ranges) once its oldest waiting bytes are MaxDelay old (50 seconds),
//     so the bucket is about a minute behind at most, like the MySQL
//     shipper and archive_timeout, without making PostgreSQL switch
//     segments (a quiet server uploads nothing);
//   - a Mark or a backup asks for an upload up to a position and waits.
//
// The slot keeps every byte PostgreSQL hasn't been told is safe: the
// standby status updates report as flushed only what is in the bucket, so
// WAL is never lost when the agent, the bucket or the network is away; it
// waits in pg_wal (the slot's lag is reported, Pulse warns about it). No
// archive_command and no restart: wal_level=replica and max_wal_senders,
// PostgreSQL's defaults, are all it needs.
//
// The WAL in the bucket is kept in epochs (store.go): runs known to be one
// unbroken history. After a restart the shipper only goes on in the same
// epoch once it has proved the server's WAL continues what is stored: the
// server's timeline history must contain the stored position, and the last
// bytes stored (up to 8 KiB, the "tail", whose SHA-256 is in state.json)
// must come again, unchanged, from the server. That is why the slot is only
// told the WAL before the tail is safe: the server always sends the tail
// again. Anything else starts a new epoch (a gap: the next full backup
// covers it), so WAL of an abandoned history (a server rolled back to a
// snapshot, a failover to a replica that was behind) is never mixed into a
// restore. Bytes already stored aren't uploaded again. Timeline switches
// end the stream; it goes on with the next timeline (its history file
// uploaded first) from the start of the segment where it begins.

// ShipperConfig configures a Shipper.
type ShipperConfig struct {
	Source Source
	// Store opens the bucket. It is called again for every session, so
	// renewed credentials (Rowsafe Storage) are picked up.
	Store func() (*Store, error)
	// SpoolDir holds the segment being received and complete segments
	// waiting to be uploaded (created 0700; emptied at each start).
	SpoolDir string
	Log      *slog.Logger
	// MaxDelay is how long received WAL may wait before it is uploaded
	// (default 50 seconds).
	MaxDelay time.Duration
	// MaxQueued is how many complete segments may wait to be uploaded
	// before receiving pauses (default 4); the rest waits in pg_wal.
	MaxQueued int
}

// Shipper streams one PostgreSQL server's WAL into its bucket folder.
type Shipper struct {
	cfg ShipperConfig

	mu        sync.Mutex
	state     shipState
	loaded    bool
	segSize   uint64
	tli       uint32
	received  LSN    // the next byte expected from the server
	serverEnd LSN    // the server's WAL end, as last sent
	uploaded  LSN    // every byte before it is in the bucket
	upTli     uint32 // the timeline of the WAL just before uploaded
	floor     LSN    // the slot's position when this connection started
	// The tail check of this connection (see above): nothing is uploaded
	// and nothing is reported safe until verified.
	verified   bool
	verifyFrom LSN
	verifyTo   LSN
	verifyWant string
	verifyTli  uint32
	verifyHash hash.Hash
	cur        *spoolSeg
	jobs       []spoolJob
	forceTo    LSN
	pending    time.Time // when the oldest bytes of cur not uploaded yet arrived
	streaming  bool
	lastErr    string
	connErr    bool
	settings   string // why streaming can't work ("" when it can)
	restart    bool   // settings needs a PostgreSQL restart
	lastSeg    string
	wake       chan struct{}
	changed    chan struct{} // closed and replaced when uploaded or streaming changes
}

// shipState is kept in SpoolDir/state.json.
type shipState struct {
	SystemID string `json:"system_identifier,omitempty"`
	// Epoch is the run of WAL being written (wal/<epoch>/).
	Epoch    string `json:"epoch,omitempty"`
	Uploaded LSN    `json:"uploaded"`
	// Timeline is the timeline of the WAL just before Uploaded.
	Timeline uint32 `json:"timeline,omitempty"`
	// TailSHA256 is the SHA-256 of the bytes [tailStart(Uploaded),
	// Uploaded) as uploaded ("" when the epoch holds no WAL yet).
	TailSHA256 string `json:"tail_sha256,omitempty"`
	// NewEpoch, when set, says why the next connection must start a new
	// epoch (decided by a connection that found the WAL changed).
	NewEpoch string `json:"new_epoch,omitempty"`
	// Since is where the unbroken run of WAL in the bucket starts (0: no
	// run yet). A backup that started before it can't be restored.
	Since          LSN        `json:"since"`
	Gap            string     `json:"gap,omitempty"`
	ArchivedCount  int64      `json:"archived_count"`
	FailedCount    int64      `json:"failed_count"`
	LastArchivedAt *time.Time `json:"last_archived_at,omitempty"`
	LastFailedAt   *time.Time `json:"last_failed_at,omitempty"`
}

// spoolSeg is a segment being received.
type spoolSeg struct {
	name        string
	tli         uint32
	n           uint64
	path        string
	f           *os.File
	received    uint64 // bytes of the segment received
	uploadedOff uint64 // bytes of the segment in the bucket
}

// spoolJob is an upload waiting its turn: a complete segment, or the last
// piece of a segment cut short by a timeline switch.
type spoolJob struct {
	name        string
	tli         uint32
	n           uint64
	path        string
	complete    bool
	uploadedOff uint64
	upTo        uint64
}

// NewShipper returns a shipper; Run starts it.
func NewShipper(cfg ShipperConfig) *Shipper {
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	cfg.MaxDelay = cmp.Or(cfg.MaxDelay, 50*time.Second)
	cfg.MaxQueued = cmp.Or(cfg.MaxQueued, 4)
	return &Shipper{cfg: cfg, wake: make(chan struct{}, 1), changed: make(chan struct{})}
}

func (s *Shipper) statePath() string { return filepath.Join(s.cfg.SpoolDir, "state.json") }

func (s *Shipper) loadState() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loaded {
		return
	}
	s.loaded = true
	if b, err := os.ReadFile(s.statePath()); err == nil {
		_ = json.Unmarshal(b, &s.state)
	}
}

// saveState writes the state; call with s.mu held.
func (s *Shipper) saveState() {
	b, err := json.Marshal(s.state)
	if err != nil {
		return
	}
	tmp := s.statePath() + ".tmp"
	if err := writePrivateFile(tmp, b); err != nil {
		return
	}
	_ = os.Rename(tmp, s.statePath())
}

// notify wakes the waiters; call with s.mu held.
func (s *Shipper) notify() {
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *Shipper) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// errSettings: PostgreSQL's settings don't allow streaming (not a failure
// of the shipper: reported as "archiving off").
type errSettings struct{ msg string }

func (e *errSettings) Error() string { return e.msg }

// errNewEpoch ends a connection that found the server's WAL doesn't
// continue what is stored; the next one starts a new epoch at once.
var errNewEpoch = errors.New("the WAL in the bucket isn't this server's history any more")

// tailBytes is how much of the last uploaded WAL is checked again after a
// restart.
const tailBytes = 8192

// tailStart is where the tail of WAL stored up to u starts: the last
// tailBytes, within u's segment.
func tailStart(u LSN, segSize uint64) LSN {
	if u == 0 {
		return 0
	}
	seg := segStart(segNo(u-1, segSize), segSize)
	if u-seg > tailBytes {
		return u - tailBytes
	}
	return seg
}

// slotRecreateReason says why the slot must be made (again): "" when it
// can be used as it is.
func slotRecreateReason(slot slotInfo) string {
	switch {
	case !slot.Exists:
		return "the replication slot was missing"
	case slot.Invalidated != "":
		return "PostgreSQL invalidated the replication slot (" + slot.Invalidated + ")"
	case slot.WALStatus == "lost":
		return "PostgreSQL removed WAL the replication slot held (max_slot_wal_keep_size)"
	case slot.RestartLSN == 0:
		return "the replication slot held no WAL"
	}
	return ""
}

// continueEpoch decides whether a connection goes on with the stored state
// (old, adjusted) or starts a new epoch: fresh on a first start, or with
// reason (the gap, in plain words) when the server's WAL can't be proved
// to continue what is stored. start is the slot's position; slotWhy says
// what happened to the slot when start is past the stored WAL.
func continueEpoch(old shipState, start LSN, slotWhy string, sys systemInfo, history []timelineSwitch, segSize uint64) (shipState, string, bool) {
	tail := old.Uploaded
	if old.TailSHA256 != "" {
		tail = tailStart(old.Uploaded, segSize)
	}
	switch {
	case old.Epoch == "" || old.SystemID != sys.SystemID:
		return old, "", true
	case old.NewEpoch != "":
		return old, old.NewEpoch, false
	case !onLineage(old.Timeline, old.Uploaded, sys, history):
		return old, fmt.Sprintf("PostgreSQL's WAL doesn't continue what was saved: the bucket has WAL up to %s on timeline %d, the server is at %s on timeline %d "+
			"(restored from a snapshot, or another server took over); the next full backup starts a new restore window",
			old.Uploaded, old.Timeline, sys.XLogPos, sys.Timeline), false
	case old.TailSHA256 == "":
		// The epoch holds no WAL yet (so no backup either): it just
		// starts where the slot is now.
		old.Since = segStart(segNo(start, segSize), segSize)
		old.Uploaded, old.Timeline = old.Since, timelineOf(old.Since, sys.Timeline, history)
		return old, "", false
	case start > tail:
		return old, fmt.Sprintf("WAL from %s to %s wasn't saved (%s); the next full backup covers it", old.Uploaded, start, slotWhy), false
	}
	return old, "", false
}

// onLineage reports whether WAL up to pos on timeline tli is part of the
// server's history: tli is its timeline or one it came from, and pos isn't
// past where tli ended (or past the server's WAL on its own timeline).
func onLineage(tli uint32, pos LSN, sys systemInfo, history []timelineSwitch) bool {
	if tli == 0 {
		return false
	}
	if tli == sys.Timeline {
		return pos <= sys.XLogPos
	}
	for _, h := range history {
		if h.TLI == tli {
			return pos <= h.Switch
		}
	}
	return false
}

// errConn: PostgreSQL couldn't be reached (reported as the archiver's
// Error, which the control plane reads as "database unreachable").
type errConn struct{ err error }

func (e *errConn) Error() string { return e.err.Error() }
func (e *errConn) Unwrap() error { return e.err }

// Run streams until ctx is done, starting again after failures.
func (s *Shipper) Run(ctx context.Context) {
	s.loadState()
	if err := mkdirPrivate(s.cfg.SpoolDir); err != nil {
		s.fail(fmt.Errorf("creating %s: %w", s.cfg.SpoolDir, err))
	}
	backoff := 2 * time.Second
	for ctx.Err() == nil {
		started := time.Now()
		err := s.session(ctx)
		s.mu.Lock()
		s.streaming, s.verified = false, false
		s.notify()
		s.mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, errNewEpoch) {
			s.cfg.Log.Warn("PostgreSQL's WAL doesn't continue what is in the bucket; starting a new run of WAL", "err", err)
			continue
		}
		s.fail(err)
		if time.Since(started) > 5*time.Minute {
			backoff = 2 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
}

// fail records why streaming stopped.
func (s *Shipper) fail(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var se *errSettings
	var ce *errConn
	switch {
	case errors.As(err, &se):
		s.settings, s.lastErr, s.connErr = se.msg, "", false
	case errors.As(err, &ce):
		s.lastErr, s.connErr = err.Error(), true
	default:
		s.lastErr, s.connErr = err.Error(), false
		now := time.Now().UTC()
		s.state.FailedCount++
		s.state.LastFailedAt = &now
		s.saveState()
	}
	s.cfg.Log.Warn("streaming WAL to the bucket stopped; retrying", "err", err)
}

// session is one replication connection's life.
func (s *Shipper) session(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	conn, err := s.cfg.Source.connect(ctx)
	if err != nil {
		return &errConn{err}
	}
	defer conn.Close(context.WithoutCancel(ctx))
	settings, err := readSettings(ctx, conn)
	if err != nil {
		return &errConn{err}
	}
	if problems, restart := settings.Problems(); len(problems) > 0 {
		s.mu.Lock()
		s.restart = restart
		s.mu.Unlock()
		return &errSettings{strings.Join(problems, "; ")}
	}
	s.mu.Lock()
	s.settings, s.restart = "", false
	s.mu.Unlock()
	rc, err := s.cfg.Source.replication(ctx)
	if err != nil {
		return &errConn{err}
	}
	defer rc.Close()
	sys, err := rc.identifySystem(ctx)
	if err != nil {
		return err
	}
	st, err := s.cfg.Store()
	if err != nil {
		return err
	}
	if err := st.ensureMarker(ctx, sys.SystemID, settings.SegmentSize); err != nil {
		return err
	}

	// The slot: create it when missing, or when PostgreSQL removed WAL it
	// should have kept (max_slot_wal_keep_size) or invalidated it
	// otherwise (PostgreSQL 17+: idle_replication_slot_timeout...).
	slot, err := s.cfg.Source.readSlot(ctx, conn)
	if err != nil {
		return err
	}
	if slot.Active {
		return fmt.Errorf("the replication slot %s is in use by another connection (is another database entry backing up this server?)", s.cfg.Source.slot())
	}
	why := slotRecreateReason(slot)
	if why != "" {
		if slot.Exists {
			s.cfg.Log.Warn("making the replication slot again", "slot", s.cfg.Source.slot(), "why", why)
			if err := rc.dropSlot(ctx, s.cfg.Source.slot()); err != nil {
				return err
			}
		}
		if err := rc.createSlot(ctx, s.cfg.Source.slot()); err != nil {
			return fmt.Errorf("creating the replication slot %s: %w", s.cfg.Source.slot(), err)
		}
		if slot, err = s.cfg.Source.readSlot(ctx, conn); err != nil {
			return err
		}
		if slot.RestartLSN == 0 {
			return errors.New("the new replication slot holds no WAL")
		}
	} else {
		why = "something else moved the replication slot past it"
	}
	start := slot.RestartLSN
	segSize := settings.SegmentSize

	// The server's history, to check the stored WAL is part of it.
	var history []timelineSwitch
	if sys.Timeline > 1 {
		content, err := rc.timelineHistory(ctx, sys.Timeline)
		if err != nil {
			return err
		}
		if history, err = parseHistory(content); err != nil {
			return err
		}
	}

	// Same epoch, or a new one.
	s.mu.Lock()
	old := s.state
	s.mu.Unlock()
	old, reason, fresh := continueEpoch(old, start, why, sys, history, segSize)
	tail := old.Uploaded
	if old.TailSHA256 != "" {
		tail = tailStart(old.Uploaded, segSize)
	}
	s.mu.Lock()
	if fresh || reason != "" {
		epoch, err := newEpochAfter(ctx, st, time.Now())
		if err != nil {
			s.mu.Unlock()
			return err
		}
		since := segStart(segNo(start, segSize), segSize)
		gap := old.Gap
		if reason != "" {
			gap = reason
		}
		if fresh {
			gap = ""
		}
		s.state = shipState{SystemID: sys.SystemID, Epoch: epoch, Uploaded: since, Since: since,
			Timeline: timelineOf(since, sys.Timeline, history), Gap: gap,
			ArchivedCount: old.ArchivedCount, FailedCount: old.FailedCount,
			LastArchivedAt: old.LastArchivedAt, LastFailedAt: old.LastFailedAt}
		s.verified = true
		if reason != "" {
			s.cfg.Log.Warn("starting a new run of WAL in the bucket", "epoch", epoch, "why", reason)
		}
	} else {
		s.state = old
		s.verified = old.TailSHA256 == ""
		s.verifyFrom, s.verifyTo, s.verifyWant, s.verifyTli = tail, old.Uploaded, old.TailSHA256, old.Timeline
		s.verifyHash = sha256.New()
	}
	s.uploaded, s.upTli, s.floor = s.state.Uploaded, s.state.Timeline, start
	s.segSize = segSize
	s.saveState()
	epoch := s.state.Epoch
	s.mu.Unlock()

	// History files first: a restore following the newest timeline looks
	// for each one in turn.
	if sys.Timeline > 1 {
		if _, err := s.uploadHistory(ctx, rc, st, epoch, sys.Timeline); err != nil {
			return err
		}
	}
	tli := timelineOf(start, sys.Timeline, history)
	pos := segStart(segNo(start, segSize), segSize)

	if err := s.clearSpool(); err != nil {
		return err
	}
	s.mu.Lock()
	s.tli, s.received, s.cur, s.jobs, s.pending = tli, pos, nil, nil, time.Time{}
	s.lastErr, s.connErr = "", false
	s.mu.Unlock()

	upErr := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		upErr <- s.uploader(ctx, st)
	}()
	defer func() {
		cancel()
		wg.Wait()
		s.closeCur()
	}()

	for {
		if err := rc.startReplication(ctx, s.cfg.Source.slot(), tli, pos); err != nil {
			return err
		}
		s.mu.Lock()
		s.streaming = true
		s.notify()
		s.mu.Unlock()
		s.cfg.Log.Info("streaming WAL", "timeline", tli, "from", pos.String())
		next, nextStart, err := s.stream(ctx, rc, upErr, func(ctx context.Context) error { return s.checkNotSync(ctx, conn, rc) })
		if err != nil {
			return err
		}
		// The timeline ended: what was received of its last segment goes up
		// as a piece; the next timeline starts again at that segment.
		s.endTimeline(nextStart)
		if _, err := s.uploadHistory(ctx, rc, st, epoch, next); err != nil {
			return err
		}
		tli, pos = next, segStart(segNo(nextStart, segSize), segSize)
		s.mu.Lock()
		s.tli, s.received = tli, pos
		s.mu.Unlock()
	}
}

// newEpochAfter names a new epoch later than every epoch in the bucket
// (epochs sort by name; a clock set back must not make an old run look
// newest).
func newEpochAfter(ctx context.Context, st *Store, now time.Time) (string, error) {
	objs, err := st.list(ctx, walDir)
	if err != nil {
		return "", err
	}
	newest := ""
	for _, o := range objs {
		if e, _, ok := keyEpoch(o.Key); ok && e > newest {
			newest = e
		}
	}
	e := NewEpoch(now)
	if e > newest {
		return e, nil
	}
	t, err := time.Parse("20060102-150405-000000", newest)
	if err != nil {
		return "", err
	}
	return NewEpoch(t.Add(time.Microsecond)), nil
}

// checkNotSync stops the stream when PostgreSQL treats it as a synchronous
// standby (synchronous_standby_names): commits would wait for the bucket.
func (s *Shipper) checkNotSync(ctx context.Context, conn *pgx.Conn, rc *replConn) error {
	var state string
	err := conn.QueryRow(ctx, `SELECT coalesce(sync_state, '') FROM pg_stat_replication WHERE pid = $1`, int32(rc.c.PID())).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return &errConn{err}
	}
	switch state {
	case "sync", "quorum", "potential":
		var names string
		_ = conn.QueryRow(ctx, `SELECT current_setting('synchronous_standby_names')`).Scan(&names)
		return &errSettings{fmt.Sprintf("PostgreSQL made Rowsafe's WAL stream a synchronous standby (%s, synchronous_standby_names = %q), so commits would wait for the bucket; "+
			"list your standbys by name in synchronous_standby_names (a reload, no restart)", state, names)}
	}
	return nil
}

// uploadHistory puts the history files of timelines 2 to tli into epoch
// (those missing) and returns tli's history.
func (s *Shipper) uploadHistory(ctx context.Context, rc *replConn, st *Store, epoch string, tli uint32) ([]timelineSwitch, error) {
	objs, err := st.list(ctx, epochDir(epoch))
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, o := range objs {
		have[o.Key] = true
	}
	var current []timelineSwitch
	for t := uint32(2); t <= tli; t++ {
		if have[historyKey(epoch, t)] && t != tli {
			continue
		}
		content, err := rc.timelineHistory(ctx, t)
		if err != nil {
			if t == tli {
				return nil, err
			}
			s.cfg.Log.Warn("PostgreSQL no longer has an old timeline's history file", "timeline", t, "err", err)
			continue
		}
		if t == tli {
			if current, err = parseHistory(content); err != nil {
				return nil, err
			}
		}
		if !have[historyKey(epoch, t)] {
			if err := st.putBytes(ctx, historyKey(epoch, t), content); err != nil {
				return nil, err
			}
		}
	}
	return current, nil
}

func (s *Shipper) clearSpool() error {
	entries, err := os.ReadDir(s.cfg.SpoolDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if segmentRE.MatchString(e.Name()) || strings.HasSuffix(e.Name(), ".rowsafe-tmp") {
			if err := os.Remove(filepath.Join(s.cfg.SpoolDir, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Shipper) closeCur() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != nil && s.cur.f != nil {
		s.cur.f.Close()
		s.cur.f = nil
	}
	s.cur = nil
}

const statusEvery = 10 * time.Second

// stream receives WAL until the timeline ends (next timeline and where it
// starts) or an error.
func (s *Shipper) stream(ctx context.Context, rc *replConn, upErr <-chan error, check func(context.Context) error) (uint32, LSN, error) {
	var lastStatus time.Time
	var lastFlushed LSN
	sendStatus := func() error {
		s.mu.Lock()
		w, f := s.received, s.safeFlush()
		s.mu.Unlock()
		lastStatus, lastFlushed = time.Now(), f
		return rc.sendStatus(w, f)
	}
	var lastCheck time.Time
	for {
		select {
		case err := <-upErr:
			return 0, 0, err
		default:
		}
		if time.Since(lastCheck) >= statusEvery {
			lastCheck = time.Now()
			if err := check(ctx); err != nil {
				return 0, 0, err
			}
		}
		s.mu.Lock()
		// While the tail check runs, nothing is uploaded: keep reading to
		// reach the tail.
		paused := s.verified && len(s.jobs) >= s.cfg.MaxQueued
		flushed := s.safeFlush()
		s.mu.Unlock()
		if time.Since(lastStatus) >= statusEvery || flushed != lastFlushed {
			if err := sendStatus(); err != nil {
				return 0, 0, err
			}
		}
		if paused {
			// Uploads are behind: stop reading (PostgreSQL keeps the WAL)
			// but keep answering, so the connection stays.
			select {
			case <-ctx.Done():
				return 0, 0, ctx.Err()
			case err := <-upErr:
				return 0, 0, err
			case <-time.After(time.Second):
			}
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, time.Second)
		msg, err := rc.c.ReceiveMessage(rctx)
		cancel()
		if err != nil {
			if pgconn.Timeout(err) && ctx.Err() == nil {
				continue
			}
			return 0, 0, err
		}
		switch m := msg.(type) {
		case *pgproto3.CopyData:
			if len(m.Data) == 0 {
				continue
			}
			switch m.Data[0] {
			case msgXLogData:
				xd, err := parseXLogData(m.Data)
				if err != nil {
					return 0, 0, err
				}
				if err := s.write(xd); err != nil {
					return 0, 0, err
				}
			case msgKeepalive:
				ka, err := parseKeepalive(m.Data)
				if err != nil {
					return 0, 0, err
				}
				s.mu.Lock()
				s.serverEnd = max(s.serverEnd, ka.ServerEnd)
				s.mu.Unlock()
				if ka.ReplyRequested {
					if err := sendStatus(); err != nil {
						return 0, 0, err
					}
				}
			}
		case *pgproto3.CopyDone:
			if err := rc.send(&pgproto3.CopyDone{}); err != nil {
				return 0, 0, err
			}
			next, start, ok, err := rc.endOfStreaming(ctx)
			if err != nil {
				return 0, 0, err
			}
			if !ok {
				return 0, 0, errors.New("PostgreSQL ended the WAL stream")
			}
			return next, start, nil
		case *pgproto3.ErrorResponse:
			return 0, 0, fmt.Errorf("PostgreSQL stopped the WAL stream: %w", pgconn.ErrorResponseToPgError(m))
		}
	}
}

// safeFlush is the position reported to PostgreSQL as safe (the slot keeps
// WAL from there on): what is in the bucket, less the tail (sent again
// after a restart, for the tail check), never past what this connection
// received and never behind where the slot was. Call with s.mu held.
func (s *Shipper) safeFlush() LSN {
	f := s.uploaded
	if s.state.TailSHA256 != "" {
		f = tailStart(s.uploaded, s.segSize)
	}
	if !s.verified {
		f = s.verifyFrom
	}
	return max(min(f, s.received), s.floor)
}

// checkTail feeds received bytes [pos, pos+len(data)) to the tail check;
// call with s.mu held.
func (s *Shipper) checkTail(pos LSN, data []byte) error {
	if s.verified {
		return nil
	}
	end := pos + LSN(len(data))
	if lo, hi := max(pos, s.verifyFrom), min(end, s.verifyTo); lo < hi {
		s.verifyHash.Write(data[lo-pos : hi-pos])
	}
	if end < s.verifyTo {
		return nil
	}
	got := hex.EncodeToString(s.verifyHash.Sum(nil))
	if got != s.verifyWant || s.tli != s.verifyTli {
		s.state.NewEpoch = fmt.Sprintf("PostgreSQL's WAL before %s differs from what was saved (restored from a snapshot, or another server took over); "+
			"the next full backup starts a new restore window", s.verifyTo)
		s.saveState()
		return fmt.Errorf("%w: the WAL before %s on timeline %d changed", errNewEpoch, s.verifyTo, s.tli)
	}
	s.verified = true
	s.notify()
	s.poke()
	return nil
}

// write puts received WAL into the spool.
func (s *Shipper) write(xd xlogData) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.serverEnd = max(s.serverEnd, xd.ServerEnd)
	pos, data := xd.Start, xd.Data
	if pos > s.received {
		return fmt.Errorf("the WAL stream skipped from %s to %s", s.received, pos)
	}
	if skip := uint64(s.received - pos); skip > 0 {
		if skip >= uint64(len(data)) {
			return nil
		}
		data, pos = data[skip:], s.received
	}
	for len(data) > 0 {
		n := segNo(pos, s.segSize)
		off := uint64(pos - segStart(n, s.segSize))
		if s.cur == nil || s.cur.n != n {
			if off != 0 {
				return fmt.Errorf("the WAL stream started inside segment %s", SegmentName(s.tli, n, s.segSize))
			}
			name := SegmentName(s.tli, n, s.segSize)
			path := filepath.Join(s.cfg.SpoolDir, name)
			f, err := openPrivate(path, os.O_CREATE|os.O_TRUNC|os.O_RDWR)
			if err != nil {
				return err
			}
			s.cur = &spoolSeg{name: name, tli: s.tli, n: n, path: path, f: f}
			if s.upTli == s.tli && s.uploaded > segStart(n, s.segSize) {
				// Its first bytes are in the bucket already: never again.
				s.cur.uploadedOff = min(uint64(s.uploaded-segStart(n, s.segSize)), s.segSize)
			}
		}
		k := min(uint64(len(data)), s.segSize-off)
		if _, err := s.cur.f.WriteAt(data[:k], int64(off)); err != nil {
			return fmt.Errorf("writing WAL to %s: %w", s.cur.path, err)
		}
		if err := s.checkTail(pos, data[:k]); err != nil {
			return err
		}
		if s.pending.IsZero() {
			s.pending = time.Now()
		}
		data, pos = data[k:], pos+LSN(k)
		s.cur.received = off + k
		if s.cur.received == s.segSize {
			if err := s.cur.f.Sync(); err != nil {
				return err
			}
			s.cur.f.Close()
			s.jobs = append(s.jobs, spoolJob{name: s.cur.name, tli: s.cur.tli, n: s.cur.n, path: s.cur.path, complete: true,
				uploadedOff: s.cur.uploadedOff})
			s.cur, s.pending = nil, time.Time{}
			s.poke()
		}
	}
	s.received = pos
	if s.forceTo > s.uploaded {
		s.poke()
	}
	return nil
}

// endTimeline queues the last piece of the old timeline's segment.
func (s *Shipper) endTimeline(switchAt LSN) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		return
	}
	upTo := uint64(switchAt - segStart(s.cur.n, s.segSize))
	if switchAt < segStart(s.cur.n, s.segSize) || upTo > s.cur.received {
		upTo = s.cur.received
	}
	s.cur.f.Close()
	s.jobs = append(s.jobs, spoolJob{name: s.cur.name, tli: s.cur.tli, n: s.cur.n, path: s.cur.path, uploadedOff: s.cur.uploadedOff, upTo: upTo})
	s.cur, s.pending = nil, time.Time{}
	s.poke()
}

// uploader uploads queued segments in order, then the current segment's
// new bytes when they are old enough or someone waits for them. A failed
// upload is tried again (nothing is skipped); only ctx stops it.
func (s *Shipper) uploader(ctx context.Context, st *Store) error {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	backoff := time.Second
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-s.wake:
		case <-tick.C:
		}
		for ctx.Err() == nil {
			did, err := s.uploadNext(ctx, st)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				s.uploadFailed(err)
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(backoff):
				}
				backoff = min(backoff*2, time.Minute)
				continue
			}
			backoff = time.Second
			if !did {
				break
			}
		}
	}
}

func (s *Shipper) uploadFailed(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	s.state.FailedCount++
	s.state.LastFailedAt = &now
	s.lastErr, s.connErr = "uploading WAL to the bucket failed: "+err.Error(), false
	s.saveState()
	s.cfg.Log.Warn("uploading WAL failed; retrying", "err", err)
}

// uploadNext does one upload; did is false when there was nothing to do.
func (s *Shipper) uploadNext(ctx context.Context, st *Store) (did bool, err error) {
	s.mu.Lock()
	if !s.verified {
		s.mu.Unlock()
		return false, nil
	}
	epoch := s.state.Epoch
	if len(s.jobs) > 0 {
		j := s.jobs[0]
		end := segStart(j.n, s.segSize) + LSN(j.upTo)
		if j.complete {
			end = segStart(j.n+1, s.segSize)
		}
		stored := end <= s.uploaded // sent again after a restart: in the bucket already
		s.mu.Unlock()
		if !stored {
			if err := s.uploadJob(ctx, st, epoch, j); err != nil {
				return false, err
			}
		}
		s.mu.Lock()
		s.jobs = s.jobs[1:]
		if !stored {
			s.uploadedTo(end, j.name, j.tli, j.path)
		}
		s.mu.Unlock()
		os.Remove(j.path)
		return true, nil
	}
	c := s.cur
	if c == nil || c.received <= c.uploadedOff ||
		(time.Since(s.pending) < s.cfg.MaxDelay && s.forceTo <= s.uploaded) {
		s.mu.Unlock()
		return false, nil
	}
	from, to, name, n, path, tli := c.uploadedOff, c.received, c.name, c.n, c.path, c.tli
	s.mu.Unlock()

	if err := s.uploadPiece(ctx, st, epoch, path, name, from, to); err != nil {
		return false, err
	}
	s.mu.Lock()
	if s.cur == c {
		c.uploadedOff = to
		if c.received > to {
			s.pending = time.Now()
		} else {
			s.pending = time.Time{}
		}
	}
	s.uploadedTo(segStart(n, s.segSize)+LSN(to), name, tli, path)
	s.mu.Unlock()
	return true, nil
}

// uploadedTo records progress up to end, the tail's hash read from the
// spool file path of end's segment; call with s.mu held.
func (s *Shipper) uploadedTo(end LSN, name string, tli uint32, path string) {
	now := time.Now().UTC()
	if end > s.uploaded {
		sum, err := fileSHA256(path, int64(tailStart(end, s.segSize)-segStart(segNo(end-1, s.segSize), s.segSize)),
			int64(end-tailStart(end, s.segSize)))
		if err != nil {
			// Without the tail's hash the next start can't prove the
			// WAL continues: it starts a new epoch (safe, costs a backup).
			s.cfg.Log.Warn("reading back uploaded WAL failed", "err", err)
			sum = "unreadable"
		}
		s.uploaded, s.upTli = end, tli
		s.state.TailSHA256 = sum
	}
	s.state.Uploaded, s.state.Timeline = s.uploaded, s.upTli
	s.state.ArchivedCount++
	s.state.LastArchivedAt = &now
	s.lastSeg = name
	if !s.connErr {
		s.lastErr = ""
	}
	s.saveState()
	s.notify()
}

// fileSHA256 hashes n bytes of path from off.
func fileSHA256(path string, off, n int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if m, err := io.Copy(h, io.NewSectionReader(f, off, n)); err != nil || m != n {
		return "", fmt.Errorf("reading %s: %d of %d bytes: %v", path, m, n, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *Shipper) uploadJob(ctx context.Context, st *Store, epoch string, j spoolJob) error {
	if !j.complete {
		if j.upTo > j.uploadedOff {
			return s.uploadPiece(ctx, st, epoch, j.path, j.name, j.uploadedOff, j.upTo)
		}
		return nil
	}
	f, err := os.Open(j.path)
	if err != nil {
		return err
	}
	res, err := st.put(ctx, segmentKey(epoch, j.name), io.LimitReader(f, int64(s.segSize)))
	f.Close()
	if err != nil {
		return err
	}
	if uint64(res.Plain) != s.segSize {
		return fmt.Errorf("WAL segment %s: %d bytes on disk, expected %d", j.name, res.Plain, s.segSize)
	}
	// The pieces uploaded before it completed aren't needed any more.
	if parts, err := st.list(ctx, partPrefix(epoch, j.name)); err == nil {
		var keys []string
		for _, p := range parts {
			keys = append(keys, p.Key)
		}
		_ = st.remove(ctx, keys)
	}
	return nil
}

func (s *Shipper) uploadPiece(ctx context.Context, st *Store, epoch, path, name string, from, to uint64) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	res, err := st.put(ctx, partKey(epoch, name, from, to), io.NewSectionReader(f, int64(from), int64(to-from)))
	if err != nil {
		return err
	}
	if uint64(res.Plain) != to-from {
		return fmt.Errorf("WAL segment %s: read %d bytes, expected %d", name, res.Plain, to-from)
	}
	return nil
}

// FlushTo returns once WAL up to lsn is in the bucket.
func (s *Shipper) FlushTo(ctx context.Context, lsn LSN) error {
	s.mu.Lock()
	if lsn > s.forceTo {
		s.forceTo = lsn
	}
	s.mu.Unlock()
	s.poke()
	for {
		s.mu.Lock()
		done := s.verified && s.uploaded >= lsn
		ch := s.changed
		why := s.lastErr
		if s.settings != "" {
			why = s.settings
		}
		s.mu.Unlock()
		if done {
			return nil
		}
		select {
		case <-ctx.Done():
			if why != "" {
				return fmt.Errorf("%w (%s)", ctx.Err(), why)
			}
			return ctx.Err()
		case <-ch:
		}
	}
}

// Epoch is the epoch the shipper writes ("" before its first connection).
func (s *Shipper) Epoch() string {
	s.loadState()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.Epoch
}

// WaitWAL returns once the WAL from from to to is in epoch without a gap
// (BackupOptions.WAL).
func (s *Shipper) WaitWAL(ctx context.Context, epoch string, from, to LSN) error {
	if err := s.FlushTo(ctx, to); err != nil {
		return err
	}
	s.mu.Lock()
	since, now := s.state.Since, s.state.Epoch
	s.mu.Unlock()
	if now != epoch {
		return errors.New("the WAL stream started a new run during the backup (the server's WAL changed or had a gap): take the backup again")
	}
	if since == 0 || since > from {
		return fmt.Errorf("the WAL stream started at %s, after the backup did (%s): take the backup again", since, from)
	}
	return nil
}

// WaitStreaming returns once the shipper streams (a backup must not start
// before the slot holds its WAL).
func (s *Shipper) WaitStreaming(ctx context.Context) error {
	for {
		s.mu.Lock()
		ok := s.streaming
		ch := s.changed
		why := s.lastErr
		if s.settings != "" {
			why = s.settings
		}
		s.mu.Unlock()
		if ok {
			return nil
		}
		select {
		case <-ctx.Done():
			if why != "" {
				return fmt.Errorf("WAL isn't streaming to the bucket: %s", why)
			}
			return fmt.Errorf("WAL isn't streaming to the bucket yet: %w", ctx.Err())
		case <-ch:
		}
	}
}

// Status is the shipper's state for reports.
type Status struct {
	Streaming bool
	// Settings says why PostgreSQL's settings don't allow streaming ("" when
	// they do); Restart that changing them takes a restart.
	Settings string
	Restart  bool
	// Error is the last failure ("" once streaming works again); ConnError
	// says PostgreSQL couldn't be reached.
	Error     string
	ConnError bool
	Gap       string
	Epoch     string
	SystemID  string
	Timeline  uint32
	Received  LSN
	Uploaded  LSN
	ServerEnd LSN
	// Waiting is when the oldest WAL received but not uploaded arrived
	// (zero when nothing waits).
	Waiting        time.Time
	LastSegment    string
	ArchivedCount  int64
	FailedCount    int64
	LastArchivedAt *time.Time
	LastFailedAt   *time.Time
}

// Status reports the shipper's state.
func (s *Shipper) Status() Status {
	s.loadState()
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{Streaming: s.streaming, Settings: s.settings, Restart: s.restart, Error: s.lastErr, ConnError: s.connErr,
		Gap: s.state.Gap, Epoch: s.state.Epoch, SystemID: s.state.SystemID, Timeline: s.tli, Received: s.received, Uploaded: s.uploaded, ServerEnd: s.serverEnd,
		LastSegment: s.lastSeg, ArchivedCount: s.state.ArchivedCount, FailedCount: s.state.FailedCount,
		LastArchivedAt: s.state.LastArchivedAt, LastFailedAt: s.state.LastFailedAt}
	if len(s.jobs) > 0 || (s.cur != nil && s.cur.received > s.cur.uploadedOff) {
		st.Waiting = s.pending
		if st.Waiting.IsZero() {
			st.Waiting = time.Now()
		}
	}
	return st
}

// ClearGap forgets a gap once a full backup made after it, in epoch (the
// current one), is complete.
func (s *Shipper) ClearGap(epoch string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Gap != "" && s.state.Epoch == epoch {
		s.state.Gap = ""
		s.saveState()
	}
}
