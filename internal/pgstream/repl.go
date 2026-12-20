package pgstream

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"

	"github.com/rowsafe/rowsafe/protocol"
)

// PostgreSQL's streaming replication protocol, the few commands Rowsafe
// needs (https://www.postgresql.org/docs/current/protocol-replication.html):
// IDENTIFY_SYSTEM, TIMELINE_HISTORY, CREATE_REPLICATION_SLOT,
// START_REPLICATION and BASE_BACKUP (basebackup.go), over a physical
// replication connection ("replication=true"). Commands carry no user
// input: slot names, labels and positions are checked or formatted here.

// replConn is a physical replication connection.
type replConn struct {
	c *pgconn.PgConn
}

// connectReplication opens a replication connection with cfg's address and
// credentials.
func connectReplication(ctx context.Context, cfg *pgconn.Config) (*replConn, error) {
	c := cfg.Copy()
	params := map[string]string{}
	for k, v := range c.RuntimeParams {
		params[k] = v
	}
	params["replication"] = "true"
	// A name of its own, so synchronous_standby_names can be checked
	// against it (syncStandbyProblem).
	params["application_name"] = WALSenderName
	c.RuntimeParams = params
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := pgconn.ConnectConfig(cctx, c)
	if err != nil {
		return nil, explainConnectError(err)
	}
	return &replConn{c: conn}, nil
}

// explainConnectError turns PostgreSQL's refusals into plain words.
func explainConnectError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "28000": // invalid_authorization_specification: no pg_hba.conf line
			return fmt.Errorf("PostgreSQL doesn't let Rowsafe make a replication connection (pg_hba.conf needs a \"replication\" line for its user): %w", err)
		case "42501": // insufficient_privilege
			return fmt.Errorf("PostgreSQL's user for Rowsafe needs the REPLICATION privilege: %w", err)
		case "53300": // too_many_connections
			return fmt.Errorf("PostgreSQL has no replication connection free (max_wal_senders): %w", err)
		}
	}
	return err
}

func (r *replConn) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = r.c.Close(ctx)
}

// query runs a replication command that answers with rows.
func (r *replConn) query(ctx context.Context, cmd string) ([][][]byte, error) {
	res, err := r.c.Exec(ctx, cmd).ReadAll()
	if err != nil {
		return nil, err
	}
	var rows [][][]byte
	for _, rr := range res {
		if rr.Err != nil {
			return nil, rr.Err
		}
		rows = append(rows, rr.Rows...)
	}
	return rows, nil
}

// systemInfo is IDENTIFY_SYSTEM's answer.
type systemInfo struct {
	SystemID string
	Timeline uint32
	XLogPos  LSN
}

func (r *replConn) identifySystem(ctx context.Context) (systemInfo, error) {
	rows, err := r.query(ctx, "IDENTIFY_SYSTEM")
	if err != nil {
		return systemInfo{}, fmt.Errorf("IDENTIFY_SYSTEM: %w", err)
	}
	if len(rows) != 1 || len(rows[0]) < 3 {
		return systemInfo{}, errors.New("IDENTIFY_SYSTEM: unexpected answer")
	}
	tli, err := strconv.ParseUint(string(rows[0][1]), 10, 32)
	if err != nil {
		return systemInfo{}, fmt.Errorf("IDENTIFY_SYSTEM: timeline %q", rows[0][1])
	}
	pos, err := ParseLSN(string(rows[0][2]))
	if err != nil {
		return systemInfo{}, err
	}
	return systemInfo{SystemID: string(rows[0][0]), Timeline: uint32(tli), XLogPos: pos}, nil
}

// timelineHistory reads timeline tli's history file (tli > 1).
func (r *replConn) timelineHistory(ctx context.Context, tli uint32) ([]byte, error) {
	rows, err := r.query(ctx, fmt.Sprintf("TIMELINE_HISTORY %d", tli))
	if err != nil {
		return nil, fmt.Errorf("TIMELINE_HISTORY %d: %w", tli, err)
	}
	if len(rows) != 1 || len(rows[0]) < 2 {
		return nil, fmt.Errorf("TIMELINE_HISTORY %d: unexpected answer", tli)
	}
	if string(rows[0][0]) != HistoryName(tli) {
		return nil, fmt.Errorf("TIMELINE_HISTORY %d: unexpected file %q", tli, rows[0][0])
	}
	return append([]byte(nil), rows[0][1]...), nil
}

var slotRE = regexp.MustCompile(`^[a-z0-9_]{1,63}$`)

// DefaultSlot is the replication slot Rowsafe streams WAL through.
const DefaultSlot = protocol.PGStreamSlot

// createSlot creates a physical slot that holds WAL from now on.
func (r *replConn) createSlot(ctx context.Context, slot string) error {
	if !slotRE.MatchString(slot) {
		return fmt.Errorf("invalid replication slot name %q", slot)
	}
	_, err := r.query(ctx, "CREATE_REPLICATION_SLOT "+slot+" PHYSICAL RESERVE_WAL")
	return err
}

// dropSlot drops a slot (not in use).
func (r *replConn) dropSlot(ctx context.Context, slot string) error {
	if !slotRE.MatchString(slot) {
		return fmt.Errorf("invalid replication slot name %q", slot)
	}
	_, err := r.query(ctx, "DROP_REPLICATION_SLOT "+slot)
	return err
}

func (r *replConn) send(msg pgproto3.FrontendMessage) error {
	r.c.Frontend().Send(msg)
	return r.c.Frontend().Flush()
}

// startReplication starts streaming WAL from start on timeline tli
// through slot. The connection is then in copy-both mode.
func (r *replConn) startReplication(ctx context.Context, slot string, tli uint32, start LSN) error {
	if !slotRE.MatchString(slot) {
		return fmt.Errorf("invalid replication slot name %q", slot)
	}
	cmd := fmt.Sprintf("START_REPLICATION SLOT %s PHYSICAL %s TIMELINE %d", slot, start, tli)
	if err := r.send(&pgproto3.Query{String: cmd}); err != nil {
		return err
	}
	for {
		msg, err := r.c.ReceiveMessage(ctx)
		if err != nil {
			return err
		}
		switch m := msg.(type) {
		case *pgproto3.CopyBothResponse:
			return nil
		case *pgproto3.ErrorResponse:
			return fmt.Errorf("START_REPLICATION: %w", pgconn.ErrorResponseToPgError(m))
		case *pgproto3.NoticeResponse, *pgproto3.ParameterStatus:
		default:
			return fmt.Errorf("START_REPLICATION: unexpected message %T", msg)
		}
	}
}

// Messages in copy-both mode.
const (
	msgXLogData  = 'w'
	msgKeepalive = 'k'
	msgStatus    = 'r'
)

// pgEpoch is PostgreSQL's epoch for timestamps in the protocol.
var pgEpoch = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// xlogData is one 'w' message: WAL bytes starting at Start.
type xlogData struct {
	Start     LSN
	ServerEnd LSN
	Data      []byte // only valid until the next message is read
}

func parseXLogData(b []byte) (xlogData, error) {
	if len(b) < 25 || b[0] != msgXLogData {
		return xlogData{}, errors.New("malformed WAL data message")
	}
	return xlogData{
		Start:     LSN(binary.BigEndian.Uint64(b[1:])),
		ServerEnd: LSN(binary.BigEndian.Uint64(b[9:])),
		Data:      b[25:],
	}, nil
}

// keepalive is one 'k' message.
type keepalive struct {
	ServerEnd      LSN
	ReplyRequested bool
}

func parseKeepalive(b []byte) (keepalive, error) {
	if len(b) < 18 || b[0] != msgKeepalive {
		return keepalive{}, errors.New("malformed keepalive message")
	}
	return keepalive{ServerEnd: LSN(binary.BigEndian.Uint64(b[1:])), ReplyRequested: b[17] != 0}, nil
}

// statusUpdate builds a standby status update: received (written) and
// safely stored (flushed, applied) positions. A physical slot keeps WAL
// from the flushed position on.
func statusUpdate(written, flushed LSN, now time.Time) []byte {
	b := make([]byte, 34)
	b[0] = msgStatus
	binary.BigEndian.PutUint64(b[1:], uint64(written))
	binary.BigEndian.PutUint64(b[9:], uint64(flushed))
	binary.BigEndian.PutUint64(b[17:], uint64(flushed))
	binary.BigEndian.PutUint64(b[25:], uint64(now.Sub(pgEpoch).Microseconds()))
	return b
}

func (r *replConn) sendStatus(written, flushed LSN) error {
	return r.send(&pgproto3.CopyData{Data: statusUpdate(written, flushed, time.Now())})
}

// endOfStreaming reads what follows the server's CopyDone at the end of a
// timeline (after replying with CopyDone): the next timeline and where it
// starts. ok is false when the server sent no such row.
func (r *replConn) endOfStreaming(ctx context.Context) (next uint32, start LSN, ok bool, err error) {
	for {
		msg, err := r.c.ReceiveMessage(ctx)
		if err != nil {
			return 0, 0, false, err
		}
		switch m := msg.(type) {
		case *pgproto3.DataRow:
			if len(m.Values) >= 2 {
				t, terr := strconv.ParseUint(string(m.Values[0]), 10, 32)
				l, lerr := ParseLSN(string(m.Values[1]))
				if terr == nil && lerr == nil {
					next, start, ok = uint32(t), l, true
				}
			}
		case *pgproto3.ErrorResponse:
			return 0, 0, false, pgconn.ErrorResponseToPgError(m)
		case *pgproto3.ReadyForQuery:
			return next, start, ok, nil
		case *pgproto3.CopyData:
			// WAL still in flight when the client stopped first.
		}
	}
}
