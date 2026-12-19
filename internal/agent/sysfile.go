package agent

import (
	"errors"
	"os"
	"syscall"

	"github.com/rowsafe/rowsafe/internal/sysx"
)

// File and process details that differ between Unix and Windows
// (internal/sysx). On Windows the tasks that use them are refused before
// they start (platform.go).

// fileUID is a file's owner (-1 when unknown).
func fileUID(info os.FileInfo) int {
	if st, ok := sysx.StatOf(info); ok {
		return int(st.UID)
	}
	return -1
}

// devOf is the device a file is on (0 when unknown).
func devOf(info os.FileInfo) uint64 {
	st, _ := sysx.StatOf(info)
	return st.Dev
}

// nlinkOf is a file's number of names (hard links; 0 when unknown).
func nlinkOf(info os.FileInfo) uint64 {
	st, _ := sysx.StatOf(info)
	return st.Nlink
}

// copyGroup gives path the group of info's file (best effort).
func copyGroup(path string, info os.FileInfo) {
	if st, ok := sysx.StatOf(info); ok {
		_ = os.Lchown(path, -1, int(st.GID))
	}
}

// writable reports whether the agent may write in dir (a volume mounted
// read-only answers EROFS).
func writable(dir string) bool { return sysx.Writable(dir) }

// stopProcess asks a process to stop at once (SIGQUIT: PostgreSQL's
// immediate shutdown), or kills it (SIGKILL) when hard.
func stopProcess(pid int, hard bool) error {
	if hard {
		return sysx.Kill(pid, syscall.SIGKILL)
	}
	return sysx.Kill(pid, syscall.SIGQUIT)
}

// processAlive reports whether a process runs (perhaps as another user).
func processAlive(pid int) bool {
	err := sysx.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
