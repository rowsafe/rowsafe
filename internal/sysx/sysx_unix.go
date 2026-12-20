//go:build !windows

package sysx

import (
	"io/fs"
	"syscall"
)

// ONoFollow opens a file without following a symbolic link at its name.
const ONoFollow = syscall.O_NOFOLLOW

// Kill sends sig to pid (a negative pid: its process group); sig 0 only
// checks that the process exists.
func Kill(pid int, sig syscall.Signal) error { return syscall.Kill(pid, sig) }

// DiskUsage is the size and free space of path's filesystem.
func DiskUsage(path string) (Usage, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return Usage{}, err
	}
	bs := uint64(st.Bsize) //nolint:unconvert // int64 on linux, uint32 on darwin
	return Usage{Total: uint64(st.Blocks) * bs, Free: uint64(st.Bfree) * bs, Avail: uint64(st.Bavail) * bs}, nil
}

// StatOf is the Unix details of a file (false when there are none).
func StatOf(fi fs.FileInfo) (Stat, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return Stat{}, false
	}
	return Stat{UID: st.Uid, GID: st.Gid, Nlink: uint64(st.Nlink), Dev: uint64(st.Dev), Ino: uint64(st.Ino), Mode: uint32(st.Mode)}, true //nolint:unconvert // widths differ by OS
}

// Writable reports whether this process may write in dir (a volume mounted
// read-only answers EROFS).
func Writable(dir string) bool { return syscall.Access(dir, 2 /* W_OK */) == nil }

// NewProcessGroup starts a command in a process group of its own.
func NewProcessGroup() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }

// NewSession starts a command in a session of its own.
func NewSession() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }

// Access checks this process's access to path (mode: R_OK 4, W_OK 2,
// X_OK 1), like access(2).
func Access(path string, mode uint32) error { return syscall.Access(path, mode) }
