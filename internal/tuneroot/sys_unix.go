//go:build !windows

package tuneroot

import (
	"io/fs"
	"syscall"
)

const oNoFollow = syscall.O_NOFOLLOW

type fileOwner struct {
	uid, gid int
	nlink    uint64
}

func ownerOf(fi fs.FileInfo) (fileOwner, bool) {
	sys, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileOwner{}, false
	}
	return fileOwner{uid: int(sys.Uid), gid: int(sys.Gid), nlink: uint64(sys.Nlink)}, true
}
