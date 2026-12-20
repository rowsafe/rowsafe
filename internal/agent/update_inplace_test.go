package agent

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/rowsafe/rowsafe/protocol"
)

// In-place updates (Windows) run here with the agent stand-in scripts: the
// binary sits in the install folder itself, no symbolic link.

func newExeSwapEnv(t *testing.T) *updateEnv {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in agent is a shell script")
	}
	e := newUpdateEnv(t)
	// The installer's layout: the binary itself, no versions folder.
	live := filepath.Join(e.install, binaryName)
	if err := os.Remove(live); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(e.install, "versions")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(live, fakeAgent("0.1.0", true), 0o755); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *updateEnv) inPlaceUpdater(version string, fsys binFS) (*Updater, error) {
	u := e.updater0(version)
	u.InPlace, u.fs = true, fsys
	return u, u.Startup()
}

func (e *updateEnv) updater0(version string) *Updater {
	u := e.updater(version) // its Startup ran without InPlace: harmless here
	u.probation, u.report = nil, nil
	return u
}

func (e *updateEnv) mustInPlace(version string) *Updater {
	e.t.Helper()
	u, err := e.inPlaceUpdater(version, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

func (e *updateEnv) live() string {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join(e.install, binaryName))
	if err != nil {
		e.t.Fatal(err)
	}
	return string(b)
}

func TestInPlaceUpdateHappyPath(t *testing.T) {
	e := newExeSwapEnv(t)
	old := e.mustInPlace("0.1.0")
	old.OnHeartbeat(e.offer("0.2.0", fakeAgent("0.2.0", true), nil))
	if err := old.Tick(context.Background()); !errors.Is(err, ErrRestartForUpdate) {
		t.Fatalf("expected restart, got %v", err)
	}
	if e.live() != string(fakeAgent("0.2.0", true)) {
		t.Fatal("the new version isn't in place")
	}
	if b, _ := os.ReadFile(filepath.Join(e.install, binaryName+".old")); string(b) != string(fakeAgent("0.1.0", true)) {
		t.Fatal("the running version wasn't set aside")
	}
	if b, _ := os.ReadFile(filepath.Join(e.install, "versions", "0.1.0", binaryName)); string(b) != string(fakeAgent("0.1.0", true)) {
		t.Fatal("no copy of the running version for a rollback")
	}

	// The service manager starts the new binary: the old one goes, probation starts.
	e.now = e.now.Add(5 * time.Second)
	nu := e.mustInPlace("0.2.0")
	if fileExists(filepath.Join(e.install, binaryName+".old")) {
		t.Error(".old not removed at start")
	}
	if !nu.InProbation() {
		t.Fatal("new version should start on probation")
	}
	nu.OnHeartbeat(nil)
	e.now = e.now.Add(ProbationConfirmAfter)
	if err := nu.Tick(context.Background()); err != nil || nu.InProbation() {
		t.Fatalf("not confirmed: %v", err)
	}
	if r := nu.Report(); r.State != protocol.UpdateConfirmed {
		t.Fatalf("report = %+v", r)
	}
}

func TestInPlaceStartGuardRollsBack(t *testing.T) {
	e := newExeSwapEnv(t)
	old := e.mustInPlace("0.1.0")
	old.OnHeartbeat(e.offer("0.2.0", fakeAgent("0.2.0", true), nil))
	if err := old.Tick(context.Background()); !errors.Is(err, ErrRestartForUpdate) {
		t.Fatal(err)
	}
	// 0.2.0 starts and dies before it confirms, three times.
	for i := range 3 {
		if _, err := e.inPlaceUpdater("0.2.0", nil); err != nil {
			t.Fatalf("start %d: %v", i+1, err)
		}
		if e.live() != string(fakeAgent("0.2.0", true)) {
			t.Fatalf("rolled back too early after %d starts", i+1)
		}
	}
	if _, err := e.inPlaceUpdater("0.2.0", nil); !errors.Is(err, ErrRestartForUpdate) {
		t.Fatalf("fourth start: want a restart into the previous version, got %v", err)
	}
	if e.live() != string(fakeAgent("0.1.0", true)) {
		t.Fatal("the previous version isn't back")
	}
	back := e.mustInPlace("0.1.0")
	if r := back.Report(); r == nil || r.State != protocol.UpdateRolledBack || r.ToVersion != "0.2.0" {
		t.Fatalf("report = %+v", r)
	}
	if !back.recentlyFailed("0.2.0") {
		t.Error("0.2.0 should be remembered as failed")
	}
}

func TestInPlaceProbationDeadlineRollsBack(t *testing.T) {
	e := newExeSwapEnv(t)
	old := e.mustInPlace("0.1.0")
	old.OnHeartbeat(e.offer("0.2.0", fakeAgent("0.2.0", true), nil))
	if err := old.Tick(context.Background()); !errors.Is(err, ErrRestartForUpdate) {
		t.Fatal(err)
	}
	nu := e.mustInPlace("0.2.0")
	e.now = e.now.Add(ProbationDeadline + time.Second)
	if err := nu.Tick(context.Background()); !errors.Is(err, ErrRestartForUpdate) {
		t.Fatalf("expected self-rollback restart, got %v", err)
	}
	if e.live() != string(fakeAgent("0.1.0", true)) {
		t.Fatal("the previous version isn't back")
	}
}

// failFS fails one rename.
type failFS struct {
	osBinFS
	failRename string // the destination whose rename fails
	renamed    []string
}

func (f *failFS) Rename(oldpath, newpath string) error {
	if newpath == f.failRename {
		f.failRename = "" // once
		return &fs.PathError{Op: "rename", Path: newpath, Err: errors.New("in use")}
	}
	f.renamed = append(f.renamed, filepath.Base(oldpath)+">"+filepath.Base(newpath))
	return os.Rename(oldpath, newpath)
}

// When the new binary can't take the name, the running one goes back.
func TestInPlaceReplaceRestoresOnFailure(t *testing.T) {
	e := newExeSwapEnv(t)
	live := filepath.Join(e.install, binaryName)
	f := &failFS{failRename: live}
	u, err := e.inPlaceUpdater("0.1.0", f)
	if err != nil {
		t.Fatal(err)
	}
	e.writeVersion("0.2.0", fakeAgent("0.2.0", true))
	if err := u.swapLink(filepath.Join("versions", "0.2.0", binaryName)); err == nil {
		t.Fatal("expected the switch to fail")
	}
	if e.live() != string(fakeAgent("0.1.0", true)) {
		t.Fatal("the running version wasn't put back")
	}
	if fileExists(live + ".new") {
		t.Error("the copy was left behind")
	}
	if len(f.renamed) != 2 || f.renamed[0] != binaryName+">"+binaryName+".old" || f.renamed[1] != binaryName+".old>"+binaryName {
		t.Errorf("renames: %v", f.renamed)
	}
	for _, bad := range []string{"../../bin/sh", "/bin/sh", "versions/0.1.0/other"} {
		if err := u.swapLink(bad); err == nil {
			t.Errorf("swapLink(%q) should fail", bad)
		}
	}
}
