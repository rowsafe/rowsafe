package pgstream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rowsafe/rowsafe/internal/objstore/fakes3"
	"github.com/rowsafe/rowsafe/internal/pgbackrest"
)

const testPass = "correct horse battery staple 0123456789"

func testRepo(srv *fakes3.Server) pgbackrest.Repo {
	return pgbackrest.Repo{Endpoint: "http://" + srv.Host(), Bucket: srv.Bucket, Key: "k", KeySecret: "s",
		PathPrefix: "/rowsafe", Region: "us-east-1", CipherPass: testPass}
}

func testStore(t *testing.T) (*Store, *fakes3.Server) {
	t.Helper()
	srv := fakes3.New("bkt")
	t.Cleanup(srv.Close)
	st, err := OpenStore(testRepo(srv), "main")
	if err != nil {
		t.Fatal(err)
	}
	st.st.PartSize = 64 << 10
	return st, srv
}

func TestLSN(t *testing.T) {
	for _, s := range []string{"0/0", "16/B374D848", "FFFFFFFF/FFFFFFFF", "0/3000028"} {
		l, err := ParseLSN(s)
		if err != nil || l.String() != s {
			t.Errorf("%s -> %v %v", s, l, err)
		}
	}
	for _, s := range []string{"", "1", "/1", "1/", "G/0", "123456789/0"} {
		if _, err := ParseLSN(s); err == nil {
			t.Errorf("%q parsed", s)
		}
	}
	b, _ := json.Marshal(struct{ L LSN }{L: 0x16B374D848})
	if string(b) != `{"L":"16/B374D848"}` {
		t.Errorf("json %s", b)
	}
	var back struct{ L LSN }
	if err := json.Unmarshal(b, &back); err != nil || back.L != 0x16B374D848 {
		t.Errorf("json back %v %v", back.L, err)
	}
}

func TestSegmentNames(t *testing.T) {
	cases := []struct {
		tli     uint32
		lsn     LSN
		segSize uint64
		want    string
	}{
		{1, 0x3000028, 16 << 20, "000000010000000000000003"},
		{2, 0x16B374D848, 16 << 20, "0000000200000016000000B3"},
		{1, 0x16B374D848, 64 << 20, "00000001000000160000002C"},
		{3, 0x1FFFFFFFF, 16 << 20, "0000000300000001000000FF"},
	}
	for _, c := range cases {
		n := segNo(c.lsn, c.segSize)
		got := SegmentName(c.tli, n, c.segSize)
		if got != c.want {
			t.Errorf("%v: %s, want %s", c.lsn, got, c.want)
		}
		tli, back, ok := ParseSegmentName(got, c.segSize)
		if !ok || tli != c.tli || back != n {
			t.Errorf("parse %s: %d %d %v", got, tli, back, ok)
		}
	}
	for _, bad := range []string{"00000001000000000000000", "000000000000000000000001", "0000000100000000000001FF", "00000001000000000000000g"} {
		if _, _, ok := ParseSegmentName(bad, 16<<20); ok {
			t.Errorf("%s parsed", bad)
		}
	}
	if HistoryName(10) != "0000000A.history" {
		t.Error(HistoryName(10))
	}
	if tli, ok := parseHistoryName("0000000A.history"); !ok || tli != 10 {
		t.Error("history name")
	}
}

func TestHistory(t *testing.T) {
	h, err := parseHistory([]byte("1\t0/3000158\tno recovery target specified\n\n2\t0/5000000\tat restore point \"x\"\n"))
	if err != nil || len(h) != 2 {
		t.Fatal(h, err)
	}
	if got := timelineOf(0x2000000, 3, h); got != 1 {
		t.Error(got)
	}
	if got := timelineOf(0x3000158, 3, h); got != 2 {
		t.Error("the switch point belongs to the next timeline", got)
	}
	if got := timelineOf(0x6000000, 3, h); got != 3 {
		t.Error(got)
	}
	if _, err := parseHistory([]byte("2\t0/5\tx\n1\t0/6\ty\n")); err == nil {
		t.Error("out of order history accepted")
	}
}

// te is the epoch of the unit tests.
const te = "20261220-010203-000004"

func TestPartKeys(t *testing.T) {
	k := partKey(te, "000000010000000000000003", 0x10, 0x2000)
	if k != "wal/"+te+"/000000010000000000000003.part/00000010-00002000.zst" {
		t.Fatal(k)
	}
	e, seg, from, to, ok := parsePartKey(k)
	if !ok || e != te || seg != "000000010000000000000003" || from != 0x10 || to != 0x2000 {
		t.Fatal(seg, from, to, ok)
	}
	for _, bad := range []string{"wal/" + te + "/000000010000000000000003.zst", "wal/" + te + "/x.part/00000000-00000010.zst",
		"wal/" + te + "/000000010000000000000003.part/00000010-00000010.zst", "wal/" + te + "/000000010000000000000003.part/10-20.zst",
		"wal/000000010000000000000003.part/00000010-00002000.zst", "wal/2026/000000010000000000000003.part/00000010-00002000.zst"} {
		if _, _, _, _, ok := parsePartKey(bad); ok {
			t.Errorf("%s parsed", bad)
		}
	}
	if e, name, ok := parseSegmentKey("wal/" + te + "/000000010000000000000003.zst"); !ok || e != te || name != "000000010000000000000003" {
		t.Error("segment key")
	}
	if _, _, ok := parseSegmentKey("wal/000000010000000000000003.zst"); ok {
		t.Error("a key without an epoch parsed")
	}
	if e := NewEpoch(time.Date(2026, 12, 20, 1, 2, 3, 4567, time.UTC)); e != "20261220-010203-000004" || !ValidEpoch(e) {
		t.Error(e)
	}
}

func TestCoverPlan(t *testing.T) {
	ps := []walPiece{{Key: "a", From: 0, To: 100}, {Key: "b", From: 100, To: 200}, {Key: "c", From: 0, To: 150},
		{Key: "d", From: 150, To: 400}, {Key: "e", From: 500, To: 600}}
	plan, covered := coverPlan(ps)
	if covered != 400 {
		t.Fatal(covered)
	}
	var keys []string
	for _, p := range plan {
		keys = append(keys, p.Key)
	}
	if strings.Join(keys, ",") != "c,d" {
		t.Error(keys)
	}
	if _, covered := coverPlan([]walPiece{{From: 10, To: 20}}); covered != 0 {
		t.Error("a piece not starting at 0 covers nothing", covered)
	}
}

func TestStoreRoundTripIsEncrypted(t *testing.T) {
	ctx := context.Background()
	st, srv := testStore(t)
	plain := bytes.Repeat([]byte("customer row: alice@example.com\n"), 20000) // several parts
	res, err := st.put(ctx, "backups/x/base.tar.zst", bytes.NewReader(plain))
	if err != nil {
		t.Fatal(err)
	}
	if res.Plain != int64(len(plain)) || res.SHA256 == "" {
		t.Fatal(res)
	}
	raw, ok := srv.Object("rowsafe/main/backups/x/base.tar.zst")
	if !ok {
		t.Fatal(srv.Keys())
	}
	if bytes.Contains(raw, []byte("alice@example.com")) || bytes.Contains(raw, []byte("customer")) {
		t.Fatal("the bucket holds plaintext")
	}
	r, err := st.open(ctx, "backups/x/base.tar.zst")
	if err != nil {
		t.Fatal(err)
	}
	back, err := io.ReadAll(r)
	r.Close()
	if err != nil || !bytes.Equal(back, plain) {
		t.Fatal("round trip", err)
	}
	other := testRepo(srv)
	other.CipherPass = "another passphrase that is long enough"
	st2, err := OpenStore(other, "main")
	if err != nil {
		t.Fatal(err)
	}
	if r, err := st2.open(ctx, "backups/x/base.tar.zst"); err == nil {
		_, err = io.ReadAll(r)
		r.Close()
		if err == nil {
			t.Fatal("opened with the wrong passphrase")
		}
	}
	if _, err := st.open(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestMarker(t *testing.T) {
	ctx := context.Background()
	st, _ := testStore(t)
	if err := st.ensureMarker(ctx, "7300000000000000001", 16<<20); err != nil {
		t.Fatal(err)
	}
	if err := st.ensureMarker(ctx, "7300000000000000001", 16<<20); err != nil {
		t.Fatal(err)
	}
	if err := st.ensureMarker(ctx, "7300000000000000002", 16<<20); !errors.Is(err, ErrOtherServer) {
		t.Fatal("another server's WAL would mix in:", err)
	}
}

func TestFetchWALFromPieces(t *testing.T) {
	ctx := context.Background()
	st, _ := testStore(t)
	const segSize = 1 << 20
	seg := make([]byte, segSize)
	for i := range seg {
		seg[i] = byte(i*7 + 3)
	}
	name := "000000010000000000000005"
	// Pieces as two agent runs upload them: [0,1000) [1000,3000), then
	// again from 0 after a restart: [0,2500) [2500,4000).
	for _, p := range [][2]uint64{{0, 1000}, {1000, 3000}, {0, 2500}, {2500, 4000}} {
		if err := st.putBytes(ctx, partKey(te, name, p[0], p[1]), seg[p[0]:p[1]]); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if err := FetchWAL(ctx, st, te, name, segSize, &buf); err != nil {
		t.Fatal(err)
	}
	got := buf.Bytes()
	if len(got) != segSize {
		t.Fatalf("%d bytes, want a full segment", len(got))
	}
	if !bytes.Equal(got[:4000], seg[:4000]) {
		t.Fatal("wrong bytes")
	}
	if !bytes.Equal(got[4000:], make([]byte, segSize-4000)) {
		t.Fatal("the rest must be zeros")
	}
	if err := VerifyWAL(ctx, st, te, 0x5*segSize, 0x5*segSize+4000, 1, segSize); err != nil {
		t.Fatal(err)
	}
	if err := VerifyWAL(ctx, st, te, 0x5*segSize, 0x5*segSize+4001, 1, segSize); err == nil {
		t.Fatal("a byte past the pieces passed")
	}
	// The complete segment wins.
	if err := st.putBytes(ctx, segmentKey(te, name), seg); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := FetchWAL(ctx, st, te, name, segSize, &buf); err != nil || !bytes.Equal(buf.Bytes(), seg) {
		t.Fatal("complete segment", err)
	}
	if err := FetchWAL(ctx, st, te, "000000010000000000000006", segSize, &buf); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := FetchWAL(ctx, st, te, "00000002.history", segSize, &buf); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := st.putBytes(ctx, historyKey(te, 2), []byte("1\t0/5000000\tx\n")); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := FetchWAL(ctx, st, te, "00000002.history", segSize, &buf); err != nil || buf.String() != "1\t0/5000000\tx\n" {
		t.Fatal(err, buf.String())
	}
	dir := t.TempDir()
	dest := filepath.Join(dir, "RECOVERYXLOG")
	if err := WALGet(ctx, st, te, name, dest, segSize); err != nil {
		t.Fatal(err)
	}
	if err := WALGet(ctx, st, te, "000000010000000000000007", filepath.Join(dir, "x"), segSize); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if matches, _ := filepath.Glob(filepath.Join(dir, "*.rowsafe-tmp")); len(matches) > 0 {
		t.Fatal("left", matches)
	}
}

func TestExpire(t *testing.T) {
	ctx := context.Background()
	st, srv := testStore(t)
	const segSize = 16 << 20
	day := 24 * time.Hour
	base := time.Now().Add(-10 * day).UTC()
	for i, l := range []LSN{0x1000028, 0x5000028, 0x9000028} {
		label := NewLabel(base.Add(time.Duration(i) * day))
		m := Manifest{Label: label, Type: "full", Epoch: te, SegmentSize: segSize, StartLSN: l, StopLSN: l + 0x100,
			StoppedAt: base.Add(time.Duration(i) * day), Archives: []Archive{{Key: backupKey(label, "base.tar.zst")}}}
		if err := st.putBytes(ctx, m.Archives[0].Key, []byte("tar")); err != nil {
			t.Fatal(err)
		}
		if err := st.putJSON(ctx, backupKey(label, manifestObj), m); err != nil {
			t.Fatal(err)
		}
	}
	for n := uint64(0); n < 12; n++ {
		name := SegmentName(1, n, segSize)
		if err := st.putBytes(ctx, segmentKey(te, name), []byte("wal")); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.putBytes(ctx, partKey(te, SegmentName(1, 11, segSize), 0, 10), []byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	if err := st.putBytes(ctx, partKey(te, SegmentName(1, 12, segSize), 0, 10), []byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	if err := st.putBytes(ctx, historyKey(te, 2), []byte("1\t0/1\tx\n")); err != nil {
		t.Fatal(err)
	}
	// An older epoch nothing restores from any more, and a newer one the
	// shipper writes now (no backup yet).
	const older, newer = "20261101-000000-000000", "20261230-000000-000000"
	for _, k := range []string{segmentKey(older, SegmentName(1, 20, segSize)), historyKey(older, 2), partKey(newer, SegmentName(2, 1, segSize), 0, 10)} {
		if err := st.putBytes(ctx, k, []byte("0123456789")); err != nil {
			t.Fatal(err)
		}
	}
	for _, mk := range []MarkRecord{{Name: "old", LSN: 0x2000000, Epoch: te}, {Name: "new", LSN: 0x6000000, Epoch: te},
		{Name: "other-run", LSN: 0x7000000, Epoch: older}, {Name: "current-run", LSN: 0x1000100, Epoch: newer}} {
		if err := st.putJSON(ctx, markKey(mk.Name), mk); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Expire(ctx, st, 2)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(res.Marks)
	if len(res.Backups) != 1 || len(res.Kept) != 2 || strings.Join(res.Marks, ",") != "old,other-run" {
		t.Fatalf("%+v", res)
	}
	keys := strings.Join(srv.Keys(), "\n")
	for _, gone := range []string{SegmentName(1, 4, segSize) + ".zst", SegmentName(1, 11, segSize) + ".part/", "marks/old.json", res.Backups[0],
		"wal/" + older + "/", "marks/other-run.json"} {
		if strings.Contains(keys, gone) {
			t.Errorf("%s is still there", gone)
		}
	}
	for _, kept := range []string{SegmentName(1, 5, segSize) + ".zst", SegmentName(1, 12, segSize) + ".part/", te + "/00000002.history", "marks/new.json", res.Kept[0],
		"wal/" + newer + "/" + SegmentName(2, 1, segSize), "marks/current-run.json"} {
		if !strings.Contains(keys, kept) {
			t.Errorf("%s was removed", kept)
		}
	}
}

func TestPaths(t *testing.T) {
	for in, want := range map[string]string{"base/1/123": "base/1/123", "./PG_VERSION": "PG_VERSION", "pg_wal/": "pg_wal"} {
		if got, ok := safeEntry(in); !ok || got != want {
			t.Errorf("%s -> %s %v", in, got, ok)
		}
	}
	for _, bad := range []string{"../etc/passwd", "/etc/passwd", "a/../../b", "", ".", `a\b`, "C:/x"} {
		if _, ok := safeEntry(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	if got := escapeTablespacePath(`C:\data\ts 1`); got != `C:\\data\\ts 1` {
		t.Error(got)
	}
	exe, cfg := "/opt/rowsafe/rowsafe-agent", "/var/lib/rowsafe/drills/x/wal-get.json"
	if runtime.GOOS == "windows" {
		exe, cfg = `C:\Program Files\Rowsafe\rowsafe-agent.exe`, `C:\ProgramData\Rowsafe\x\wal-get.json`
	}
	cmd, err := RestoreCommandLine(exe, cfg)
	if err != nil || cmd != `"`+exe+`" wal-get --config "`+cfg+`" %f "%p"` {
		t.Error(cmd, err)
	}
	for _, bad := range []string{"relative/agent", "/tmp/a$b", `/tmp/a"b`, "/tmp/50%"} {
		if _, err := RestoreCommandLine(bad, cfg); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestManifestJSON(t *testing.T) {
	m := Manifest{Label: "20261220-101500F", StartLSN: 0x3000028, StopLSN: 0x3000100, StartTimeline: 1, StopTimeline: 1,
		Archives: []Archive{{Key: "backups/20261220-101500F/base.tar.zst"}, {OID: 16400, Location: "/srv/ts", Key: "backups/20261220-101500F/16400.tar.zst"}}}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"start_lsn":"0/3000028"`) {
		t.Error(string(b))
	}
	var back Manifest
	if err := json.Unmarshal(b, &back); err != nil || back.StopLSN != m.StopLSN || len(back.Archives) != 2 {
		t.Fatal(err, back)
	}
	if archiveFile(back.Archives[1]) != "16400.tar.zst" || archiveFile(back.Archives[0]) != "base.tar.zst" {
		t.Error("archive names")
	}
	if !ValidLabel(NewLabel(time.Now())) || ValidLabel("20261220-101500F'; DROP") {
		t.Error("labels")
	}
	if got := baseBackupCommand(170000, "20261220-101500F", false); got != "BASE_BACKUP (LABEL '20261220-101500F', CHECKPOINT 'fast', WAIT false, TABLESPACE_MAP true, MANIFEST 'yes')" {
		t.Error(got)
	}
	if got := baseBackupCommand(140000, "20261220-101500F", true); got != "BASE_BACKUP LABEL '20261220-101500F' NOWAIT TABLESPACE_MAP MANIFEST 'yes'" {
		t.Error(got)
	}
}

func TestStatusUpdateAndMessages(t *testing.T) {
	now := pgEpoch.Add(2 * time.Second)
	b := statusUpdate(0x3000100, 0x3000000, now)
	if len(b) != 34 || b[0] != 'r' || b[33] != 0 {
		t.Fatal(b)
	}
	w := []byte{'w', 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 'h', 'i'}
	xd, err := parseXLogData(w)
	if err != nil || xd.Start != 0x3000000 || string(xd.Data) != "hi" {
		t.Fatal(xd, err)
	}
	k := []byte{'k', 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	ka, err := parseKeepalive(k)
	if err != nil || ka.ServerEnd != 9 || !ka.ReplyRequested {
		t.Fatal(ka, err)
	}
}

func TestConfQuote(t *testing.T) {
	for in, want := range map[string]string{
		`"C:\Program Files\Rowsafe\rowsafe-agent.exe" wal-get`: `'"C:\\Program Files\\Rowsafe\\rowsafe-agent.exe" wal-get'`,
		`it's`:               `'it''s'`,
		`/usr/bin/x %f "%p"`: `'/usr/bin/x %f "%p"'`,
	} {
		if got := confQuote(in); got != want {
			t.Errorf("confQuote(%q) = %s, want %s", in, got, want)
		}
	}
}
