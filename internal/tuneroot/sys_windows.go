package tuneroot

import "io/fs"

// Root's tuning helper is Linux-only; on Windows it compiles but the agent
// never asks it for anything.

const oNoFollow = 0

type fileOwner struct {
	uid, gid int
	nlink    uint64
}

func ownerOf(fs.FileInfo) (fileOwner, bool) { return fileOwner{}, false }
