package agent

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Self-update without symbolic links (Windows; the layout is described in
// update.go). Everything here works on any OS with InPlace set, so tests
// run it on Linux and macOS too.

// binFS is the file operations an in-place switch uses (tests fail them).
type binFS interface {
	Stat(name string) (fs.FileInfo, error)
	Rename(oldpath, newpath string) error
	Remove(name string) error
	CopyFile(src, dst string) error
	Glob(pattern string) ([]string, error)
}

type osBinFS struct{}

func (osBinFS) Stat(name string) (fs.FileInfo, error) { return os.Stat(name) }
func (osBinFS) Rename(oldpath, newpath string) error  { return os.Rename(oldpath, newpath) }
func (osBinFS) Remove(name string) error              { return os.Remove(name) }
func (osBinFS) Glob(pattern string) ([]string, error) { return filepath.Glob(pattern) }
func (osBinFS) CopyFile(src, dst string) error        { return copyFile(src, dst) }
func (u *Updater) binFS() binFS {
	if u.fs != nil {
		return u.fs
	}
	return osBinFS{}
}

// copyFile copies src to a new file dst (which must not exist), synced.
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	return out.Close()
}

// oldPath is where a switch sets the running binary aside.
func (u *Updater) oldPath() string { return u.linkPath() + ".old" }

// currentRel is the running version's binary relative to InstallDir: the
// symbolic link's target, or (InPlace) versions/<version>/<binary>, which
// is copied from the running binary first if it isn't there (an installer
// puts the binary straight in InstallDir), so a rollback has it.
func (u *Updater) currentRel() (string, error) {
	if !u.InPlace {
		return os.Readlink(u.linkPath())
	}
	rel := filepath.Join("versions", normVersion(u.Version), binaryName)
	fsys := u.binFS()
	if _, err := fsys.Stat(filepath.Join(u.InstallDir, rel)); err == nil {
		return rel, nil
	}
	if err := os.MkdirAll(filepath.Join(u.InstallDir, "versions", normVersion(u.Version)), 0o755); err != nil {
		return "", err
	}
	if err := fsys.CopyFile(u.linkPath(), filepath.Join(u.InstallDir, rel)); err != nil {
		return "", fmt.Errorf("keeping a copy of the running version: %w", err)
	}
	return rel, nil
}

// replaceBinary puts InstallDir/rel (checked by swapLink) in place of the
// running binary: copy it next to it, set the running one aside as .old,
// move the copy in. If the last step fails the running binary goes back.
func (u *Updater) replaceBinary(rel string) error {
	fsys := u.binFS()
	live, next := u.linkPath(), u.linkPath()+".new"
	_ = fsys.Remove(next)
	if err := fsys.CopyFile(filepath.Join(u.InstallDir, rel), next); err != nil {
		return fmt.Errorf("copying the new version next to the running one: %w", err)
	}
	old := u.oldPath()
	if err := fsys.Remove(old); err != nil && !errors.Is(err, os.ErrNotExist) {
		// Still held (the process before the last switch hasn't quite
		// exited): set this one aside under another name.
		old = old + "." + strconv.FormatInt(u.Now().UnixNano(), 10)
	}
	if _, err := fsys.Stat(live); err == nil {
		if err := fsys.Rename(live, old); err != nil {
			_ = fsys.Remove(next)
			return fmt.Errorf("setting the running version aside: %w", err)
		}
	}
	if err := fsys.Rename(next, live); err != nil {
		if rerr := fsys.Rename(old, live); rerr != nil {
			return fmt.Errorf("putting the new version in place: %v; and putting the running one back: %v (reinstall the agent)", err, rerr)
		}
		_ = fsys.Remove(next)
		return fmt.Errorf("putting the new version in place: %w", err)
	}
	return nil
}

// removeOld deletes the binaries earlier switches set aside (they may
// still be held for a moment by the process that just exited: then the
// next start does it).
func (u *Updater) removeOld() {
	fsys := u.binFS()
	olds, _ := fsys.Glob(u.oldPath() + ".*")
	for _, p := range append([]string{u.oldPath()}, olds...) {
		if err := fsys.Remove(p); err == nil {
			u.Log.Info("removed the agent version set aside by the last update", "file", p)
		}
	}
}

// maxBoots is how many starts a new version gets before the start guard
// switches back (ROWSAFE_UPDATE_MAX_BOOTS in scripts/rowsafe-agent-guard).
const maxBoots = 3

// startGuard is scripts/rowsafe-agent-guard for in-place updates: each
// start of a version on probation counts; past max, the previous version
// goes back in place and the start is recorded as a guard rollback (the
// version started next reports it). It reports whether it switched back;
// it never fails the start otherwise.
func (u *Updater) startGuard(max int) bool {
	pending := u.pendingDir()
	if _, err := os.Stat(pending); err != nil {
		return false
	}
	data, _ := os.ReadFile(filepath.Join(pending, "boots"))
	boots, _ := strconv.Atoi(strings.TrimSpace(string(data)))
	boots++
	_ = os.WriteFile(filepath.Join(pending, "boots"), []byte(strconv.Itoa(boots)+"\n"), 0o600)
	if boots <= max {
		return false
	}
	read := func(name string) string {
		b, _ := os.ReadFile(filepath.Join(pending, name))
		return strings.TrimSpace(string(b))
	}
	previous, target := read("previous"), read("target")
	if err := u.swapLink(previous); err != nil {
		u.Log.Error("the start guard couldn't switch back to the previous agent version", "previous", previous, "err", err)
		return false
	}
	_ = os.WriteFile(u.guardRollback(), []byte(fmt.Sprintf("%s %d\n", target, boots)), 0o600)
	_ = os.RemoveAll(pending)
	u.Log.Error("agent version failed to start too many times; switched back", "target", target, "boots", boots, "previous", previous)
	return true
}
