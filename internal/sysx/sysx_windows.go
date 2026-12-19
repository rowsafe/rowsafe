package sysx

import (
	"errors"
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

// ONoFollow: Windows opens links' targets; the agent doesn't rely on it there.
const ONoFollow = 0

// Kill: sig 0 checks that the process exists; any other signal ends it
// (Windows has no signals for other processes). A negative pid is the
// process itself (no process groups).
func Kill(pid int, sig syscall.Signal) error {
	if pid < 0 {
		pid = -pid
	}
	if sig == 0 {
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
		if err != nil {
			if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
				return syscall.EPERM // it exists, as another account's
			}
			return syscall.ESRCH
		}
		defer windows.CloseHandle(h)
		var code uint32
		if windows.GetExitCodeProcess(h, &code) == nil && code != 259 /* STILL_ACTIVE */ {
			return syscall.ESRCH
		}
		return nil
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Kill()
}

// DiskUsage is the size and free space of path's volume.
func DiskUsage(path string) (Usage, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return Usage{}, err
	}
	var u Usage
	if err := windows.GetDiskFreeSpaceEx(p, &u.Avail, &u.Total, &u.Free); err != nil {
		return Usage{}, err
	}
	return u, nil
}

// StatOf: Windows files have no Unix owner or mode.
func StatOf(fs.FileInfo) (Stat, bool) { return Stat{}, false }

// Writable reports whether this process may write in dir.
func Writable(dir string) bool {
	f, err := os.CreateTemp(dir, ".rowsafe-write-test-*")
	if err != nil {
		return false
	}
	name := f.Name()
	f.Close()
	os.Remove(name)
	return true
}

// NewProcessGroup starts a command in a process group of its own.
func NewProcessGroup() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
}

// NewSession: a process group of its own (Windows has no sessions to make).
func NewSession() *syscall.SysProcAttr { return NewProcessGroup() }

// Access: the path exists and, when mode asks for write access (W_OK 2),
// a file can be created in it (a folder).
func Access(path string, mode uint32) error {
	if _, err := os.Stat(path); err != nil {
		return err
	}
	if mode&2 != 0 && !Writable(path) {
		return syscall.EACCES
	}
	return nil
}
