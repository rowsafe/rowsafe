// Package sysx holds the few operating system calls that differ between
// Unix and Windows, so the packages that use them build for both. On
// Windows the agent only monitors and runs SQL: the code that stops
// scratch servers, checks file owners or counts hard links is never
// reached there (the agent refuses those tasks first), so the Windows
// versions only need to be safe, not equivalent.
package sysx

// Usage is a filesystem's size, free space and the space available to
// this user, in bytes.
type Usage struct {
	Total, Free, Avail uint64
}

// Stat is what Unix tells about a file beyond fs.FileInfo.
type Stat struct {
	UID, GID uint32
	Nlink    uint64
	Dev, Ino uint64
	Mode     uint32 // st_mode, with the file type bits
}
