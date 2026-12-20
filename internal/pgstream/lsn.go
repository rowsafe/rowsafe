package pgstream

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// LSN is a position in PostgreSQL's write-ahead log.
type LSN uint64

// ParseLSN reads PostgreSQL's text form, "16/B374D848".
func ParseLSN(s string) (LSN, error) {
	hi, lo, ok := strings.Cut(strings.TrimSpace(s), "/")
	if !ok || hi == "" || lo == "" || len(hi) > 8 || len(lo) > 8 {
		return 0, fmt.Errorf("invalid WAL position %q", s)
	}
	h, err1 := strconv.ParseUint(hi, 16, 32)
	l, err2 := strconv.ParseUint(lo, 16, 32)
	if err1 != nil || err2 != nil {
		return 0, fmt.Errorf("invalid WAL position %q", s)
	}
	return LSN(h<<32 | l), nil
}

func (l LSN) String() string { return fmt.Sprintf("%X/%X", uint64(l)>>32, uint32(l)) }

// MarshalText writes the text form (JSON "16/B374D848").
func (l LSN) MarshalText() ([]byte, error) { return []byte(l.String()), nil }

// UnmarshalText reads the text form.
func (l *LSN) UnmarshalText(b []byte) error {
	v, err := ParseLSN(string(b))
	if err != nil {
		return err
	}
	*l = v
	return nil
}

// DefaultSegmentSize is PostgreSQL's default WAL segment size (16 MiB).
const DefaultSegmentSize = 16 << 20

// validSegmentSize: a power of two from 1 MiB to 1 GiB (initdb --wal-segsize).
func validSegmentSize(n uint64) bool {
	return n >= 1<<20 && n <= 1<<30 && n&(n-1) == 0
}

// segmentsPerXLogID is how many segments one "log" number (the middle
// eight hex digits of a segment name) holds.
func segmentsPerXLogID(segSize uint64) uint64 { return 0x100000000 / segSize }

// segNo is the number of the segment holding lsn.
func segNo(lsn LSN, segSize uint64) uint64 { return uint64(lsn) / segSize }

// segStart is where segment n starts.
func segStart(n, segSize uint64) LSN { return LSN(n * segSize) }

// SegmentName is the WAL file name of segment n on timeline tli, as
// PostgreSQL names it: 000000010000000A000000FF.
func SegmentName(tli uint32, n, segSize uint64) string {
	per := segmentsPerXLogID(segSize)
	return fmt.Sprintf("%08X%08X%08X", tli, n/per, n%per)
}

var segmentRE = regexp.MustCompile(`^[0-9A-F]{24}$`)

// ParseSegmentName reads a WAL segment file name.
func ParseSegmentName(name string, segSize uint64) (tli uint32, n uint64, ok bool) {
	if !segmentRE.MatchString(name) {
		return 0, 0, false
	}
	t, _ := strconv.ParseUint(name[:8], 16, 32)
	log, _ := strconv.ParseUint(name[8:16], 16, 32)
	seg, _ := strconv.ParseUint(name[16:], 16, 32)
	per := segmentsPerXLogID(segSize)
	if t == 0 || seg >= per {
		return 0, 0, false
	}
	return uint32(t), log*per + seg, true
}

var historyRE = regexp.MustCompile(`^[0-9A-F]{8}\.history$`)

// HistoryName is timeline tli's history file name: 00000002.history.
func HistoryName(tli uint32) string { return fmt.Sprintf("%08X.history", tli) }

// parseHistoryName reads a history file name.
func parseHistoryName(name string) (uint32, bool) {
	if !historyRE.MatchString(name) {
		return 0, false
	}
	t, _ := strconv.ParseUint(name[:8], 16, 32)
	return uint32(t), t > 1
}

// timelineSwitch is one line of a history file: timeline TLI ended at
// Switch (the next one starts there).
type timelineSwitch struct {
	TLI    uint32
	Switch LSN
}

// parseHistory reads a timeline history file ("1\t0/3000158\tno recovery
// target specified" lines), oldest timeline first.
func parseHistory(content []byte) ([]timelineSwitch, error) {
	var out []timelineSwitch
	sc := bufio.NewScanner(bytes.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			return nil, fmt.Errorf("unexpected timeline history line %q", line)
		}
		t, err := strconv.ParseUint(f[0], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("unexpected timeline history line %q", line)
		}
		l, err := ParseLSN(f[1])
		if err != nil {
			return nil, err
		}
		if len(out) > 0 && (uint32(t) <= out[len(out)-1].TLI || l < out[len(out)-1].Switch) {
			return nil, fmt.Errorf("timeline history out of order at %q", line)
		}
		out = append(out, timelineSwitch{TLI: uint32(t), Switch: l})
	}
	return out, sc.Err()
}

// timelineOf is the timeline that holds pos, given the current timeline
// and its history: the first one whose switch point is after pos.
func timelineOf(pos LSN, current uint32, history []timelineSwitch) uint32 {
	for _, h := range history {
		if pos < h.Switch {
			return h.TLI
		}
	}
	return current
}
