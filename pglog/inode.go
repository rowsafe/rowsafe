//go:build !windows

package pglog

import (
	"os"
	"syscall"
)

func inode(_ string, fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}
