package pgstream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// Regression tests for the review of the stream method (one per finding).

const seg16 = 16 << 20

func TestTailStart(t *testing.T) {
	for u, want := range map[LSN]LSN{
		0:                 0,
		0x1000000 + 100:   0x1000000, // early in a segment: from its start
		0x1000000 + 20000: 0x1000000 + 20000 - tailBytes,
		0x2000000:         0x2000000 - tailBytes, // a segment boundary: the end of the previous one
	} {
		if got := tailStart(u, seg16); got != want {
			t.Errorf("tailStart(%s) = %s, want %s", u, got, want)
		}
	}
}

// #1 and #2: when the stored WAL can't be proved to continue on the
// server, a new epoch starts with the reason recorded as a gap.
func TestContinueEpoch(t *testing.T) {
	sys := systemInfo{SystemID: "7", Timeline: 2, XLogPos: 0x9000000}
	history := []timelineSwitch{{TLI: 1, Switch: 0x5000100}}
	base := shipState{SystemID: "7", Epoch: te, Uploaded: 0x8000000, Timeline: 2, TailSHA256: "x", Since: 0x1000000}
	cases := []struct {
		name   string
		mod    func(*shipState)
		start  LSN
		sys    systemInfo
		fresh  bool
		reason string
	}{
		{name: "continues", start: tailStart(0x8000000, seg16)},
		{name: "first start", mod: func(s *shipState) { s.Epoch = "" }, start: 0x100, fresh: true},
		{name: "another server", mod: func(s *shipState) { s.SystemID = "8" }, start: 0x100, fresh: true},
		{name: "decided before", mod: func(s *shipState) { s.NewEpoch = "the WAL changed" }, start: 0x100, reason: "the WAL changed"},
		{name: "server went back", start: 0x100, sys: systemInfo{SystemID: "7", Timeline: 2, XLogPos: 0x7000000}, reason: "doesn't continue"},
		{name: "old timeline past its switch", mod: func(s *shipState) { s.Timeline = 1; s.Uploaded = 0x5000200 }, start: 0x100, reason: "doesn't continue"},
		{name: "timeline not in the history", mod: func(s *shipState) { s.Timeline = 3 }, start: 0x100, reason: "doesn't continue"},
		{name: "old timeline before its switch", mod: func(s *shipState) { s.Timeline = 1; s.Uploaded = 0x5000100 }, start: 0x5000000},
		{name: "slot moved past the stored WAL", start: 0x8000010, reason: "WAL from 0/8000000 to 0/8000010 wasn't saved (moved)"},
		{name: "slot moved into the tail", start: 0x8000000 - 10, reason: "wasn't saved"},
	}
	for _, c := range cases {
		old := base
		if c.mod != nil {
			c.mod(&old)
		}
		s := sys
		if c.sys.SystemID != "" {
			s = c.sys
		}
		_, reason, fresh := continueEpoch(old, c.start, "moved", s, history, seg16)
		if fresh != c.fresh || (c.reason == "") != (reason == "") || !strings.Contains(reason, c.reason) {
			t.Errorf("%s: fresh %v reason %q", c.name, fresh, reason)
		}
	}
	// An epoch without WAL yet just moves to where the slot is.
	old := shipState{SystemID: "7", Epoch: te, Uploaded: 0x1000000, Since: 0x1000000, Timeline: 2}
	got, reason, fresh := continueEpoch(old, 0x3000100, "moved", sys, history, seg16)
	if reason != "" || fresh || got.Since != 0x3000000 || got.Uploaded != 0x3000000 {
		t.Errorf("empty epoch: %+v %q %v", got, reason, fresh)
	}
}

// #6: a slot PostgreSQL invalidated for any reason is made again.
func TestSlotRecreateReason(t *testing.T) {
	ok := slotInfo{Exists: true, RestartLSN: 0x100, WALStatus: "reserved"}
	if r := slotRecreateReason(ok); r != "" {
		t.Error(r)
	}
	for _, si := range []slotInfo{{}, {Exists: true, WALStatus: "lost", RestartLSN: 0x100},
		{Exists: true, RestartLSN: 0x100, WALStatus: "reserved", Invalidated: "idle_timeout"}, {Exists: true}} {
		if r := slotRecreateReason(si); r == "" {
			t.Errorf("%+v not made again", si)
		}
	}
	// PostgreSQL 18 shows an idle slot it invalidated as lost too: say why.
	if r := slotRecreateReason(slotInfo{Exists: true, RestartLSN: 1, WALStatus: "lost", Invalidated: "idle_timeout"}); !strings.Contains(r, "idle_timeout") {
		t.Error(r)
	}
}

// #1: the position reported safe never passes what this connection
// received, never goes behind the slot, and keeps the tail.
func TestSafeFlush(t *testing.T) {
	s := &Shipper{segSize: seg16, verified: true, uploaded: 0x2000000, received: 0x2100000, floor: 0x1000000}
	s.state.TailSHA256 = "x"
	if got := s.safeFlush(); got != 0x2000000-tailBytes {
		t.Errorf("verified: %s", got)
	}
	s.received = 0x1800000
	if got := s.safeFlush(); got != 0x1800000 {
		t.Errorf("past what was received: %s", got)
	}
	s.received = 0x1000000 - 0x100
	if got := s.safeFlush(); got != 0x1000000 {
		t.Errorf("behind the slot: %s", got)
	}
	s.verified, s.verifyFrom, s.received = false, 0x1500000, 0x2100000
	if got := s.safeFlush(); got != 0x1500000 {
		t.Errorf("unverified: %s", got)
	}
}

// #1: the tail is checked as it comes again.
func TestCheckTail(t *testing.T) {
	tail := bytes.Repeat([]byte("wal!"), 2048)
	sum := sha256.Sum256(tail)
	newShipper := func() *Shipper {
		s := NewShipper(ShipperConfig{SpoolDir: t.TempDir()})
		s.segSize, s.tli = seg16, 1
		s.verifyFrom, s.verifyTo, s.verifyWant, s.verifyTli = 0x1000, 0x1000+LSN(len(tail)), hex.EncodeToString(sum[:]), 1
		s.verifyHash = sha256.New()
		return s
	}
	s := newShipper()
	// In two pieces, the first starting before the tail.
	first := append(bytes.Repeat([]byte{0}, 0x100), tail[:3000]...)
	if err := s.checkTail(0x1000-0x100, first); err != nil || s.verified {
		t.Fatal(err, s.verified)
	}
	if err := s.checkTail(0x1000+3000, append(tail[3000:], 1, 2, 3)); err != nil || !s.verified {
		t.Fatal("same tail not accepted:", err)
	}
	s = newShipper()
	other := bytes.Clone(tail)
	other[100] ^= 1
	if err := s.checkTail(0x1000, other); !errors.Is(err, errNewEpoch) || s.verified || s.state.NewEpoch == "" {
		t.Fatalf("a changed tail: %v, state %+v", err, s.state)
	}
	s = newShipper()
	s.tli = 2
	if err := s.checkTail(0x1000, tail); !errors.Is(err, errNewEpoch) {
		t.Fatalf("the tail on another timeline: %v", err)
	}
}

func TestOnLineage(t *testing.T) {
	sys := systemInfo{Timeline: 3, XLogPos: 0x9000000}
	h := []timelineSwitch{{TLI: 1, Switch: 0x3000000}, {TLI: 2, Switch: 0x6000000}}
	for _, c := range []struct {
		tli  uint32
		pos  LSN
		want bool
	}{{3, 0x9000000, true}, {3, 0x9000001, false}, {2, 0x6000000, true}, {2, 0x6000001, false}, {1, 0x2000000, true}, {4, 0x100, false}, {0, 0x100, false}} {
		if got := onLineage(c.tli, c.pos, sys, h); got != c.want {
			t.Errorf("onLineage(%d, %s) = %v", c.tli, c.pos, got)
		}
	}
}

// #4: synchronous_standby_names that would match the WAL stream.
func TestSyncStandbyProblem(t *testing.T) {
	for v, bad := range map[string]bool{
		"": false, "standby1": false, "FIRST 1 (s1, s2)": false, `ANY 2 ("s1", s2)`: false,
		"*": true, "FIRST 1 (*)": true, "ANY 1 (s1, *)": true, "2 (s1, *)": true,
		"rowsafe-wal-stream": true, `"Rowsafe-Wal-Stream", s1`: true, `FIRST 1 ("rowsafe-wal-stream")`: true,
	} {
		if got := (Settings{SyncStandbyNames: v}).SyncStandbyProblem(); (got != "") != bad {
			t.Errorf("%q: %q", v, got)
		}
	}
	if p, _ := (Settings{VersionNum: 170000, WalLevel: "replica", MaxWalSenders: 10, MaxSlots: 10, Replication: true,
		SegmentSize: seg16, SyncStandbyNames: "*"}).Problems(); len(p) != 1 {
		t.Errorf("problems %v", p)
	}
}

// #3: pieces that go away while a restore reads them (the complete
// segment replaced them) are read again from the complete segment, never
// taken for the end of the WAL.
func TestFetchWALPiecesReplacedWhileReading(t *testing.T) {
	ctx := context.Background()
	st, srv := testStore(t)
	const segSize = 1 << 20
	name := SegmentName(1, 5, segSize)
	seg := bytes.Repeat([]byte("0123456789abcdef"), segSize/16)
	for _, p := range [][2]uint64{{0, 4000}, {4000, 9000}} {
		if err := st.putBytes(ctx, partKey(te, name, p[0], p[1]), seg[p[0]:p[1]]); err != nil {
			t.Fatal(err)
		}
	}
	var done atomic.Bool
	srv.Fail = func(r *http.Request) int {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, ".part/") && done.CompareAndSwap(false, true) {
			// The shipper, right now: the complete segment goes up, its
			// pieces go.
			if err := st.putBytes(ctx, segmentKey(te, name), seg); err != nil {
				t.Error(err)
			}
			objs, _ := st.list(ctx, partPrefix(te, name))
			var keys []string
			for _, o := range objs {
				keys = append(keys, o.Key)
			}
			if err := st.remove(ctx, keys); err != nil {
				t.Error(err)
			}
		}
		return 0
	}
	dest := filepath.Join(t.TempDir(), "RECOVERYXLOG")
	if err := WALGet(ctx, st, te, name, dest, segSize); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, seg) {
		t.Fatalf("got %d bytes (%v), want the complete segment", len(got), err)
	}
	if !done.Load() {
		t.Fatal("the race wasn't exercised")
	}
	// Exit codes: a WAL file the bucket has nothing of is "not found" (1);
	// anything else that fails is fatal (200), never "not found".
	if err := WALGet(ctx, st, te, SegmentName(1, 9, segSize), dest, segSize); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing segment: %v", err)
	}
	if errors.Is(errPiecesMoved, ErrNotFound) {
		t.Error("moved pieces must never read as not found")
	}
}

// #7: every file and directory this package writes goes through
// private*.go, the one place the Windows agent restricts with ACLs.
func TestPrivateFilesGoThroughOneHelper(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	banned := map[string]bool{"WriteFile": true, "OpenFile": true, "Create": true, "Mkdir": true, "MkdirAll": true, "Chmod": true, "CreateTemp": true, "MkdirTemp": true}
	for _, f := range files {
		if strings.HasPrefix(f, "private") || strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "os" && banned[sel.Sel.Name] {
					t.Errorf("%s uses os.%s: use the helpers in private.go", f, sel.Sel.Name)
				}
			}
			return true
		})
	}
}
