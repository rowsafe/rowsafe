//go:build !windows

package sqliteroot

import (
	"bytes"
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// tightenOne changes one path's mode through an open file.
func tightenOne(p, kind string, inUse func() []opener) (before, after uint32, err error) {
	var lst unix.Stat_t
	if err := unix.Lstat(p, &lst); err != nil {
		return 0, 0, plainErr(err)
	}
	folder := kind == KindFolder
	switch typ := lst.Mode & unix.S_IFMT; {
	case typ == unix.S_IFLNK:
		return 0, 0, errors.New("is a symbolic link; Rowsafe only changes the real file")
	case folder && typ != unix.S_IFDIR:
		return 0, 0, errors.New("is not a folder")
	case !folder && typ != unix.S_IFREG:
		return 0, 0, errors.New("is not a regular file")
	}
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	if folder {
		flags |= unix.O_DIRECTORY
	}
	fd, err := unix.Open(p, flags, 0)
	if err != nil {
		return 0, 0, plainErr(err)
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return 0, 0, plainErr(err)
	}
	if st.Dev != lst.Dev || st.Ino != lst.Ino {
		return 0, 0, errors.New("changed while Rowsafe looked at it")
	}
	if !folder && st.Nlink != 1 {
		return 0, 0, fmt.Errorf("has %d hard links; Rowsafe only changes a file with one", st.Nlink)
	}
	if kind == KindCopy {
		head := make([]byte, len(Header))
		if n, _ := unix.Pread(fd, head, 0); n != len(head) || !bytes.Equal(head, Header) {
			return 0, 0, errors.New("is not a SQLite database")
		}
	}
	before = uint32(st.Mode) & 0o7777
	after = before &^ 0o007
	if folder {
		after = before
		if before&0o1000 == 0 {
			after = before &^ 0o002
		}
	}
	if after == before {
		return before, after, nil
	}
	if who := othersInUse(inUse(), p, folder, fd, &st); who != "" {
		return before, before, errors.New(who)
	}
	if err := unix.Fchmod(fd, after); err != nil {
		return before, before, plainErr(err)
	}
	return before, after, nil
}

func plainErr(err error) error {
	switch {
	case errors.Is(err, unix.ENOENT):
		return errors.New("doesn't exist")
	case errors.Is(err, unix.EPERM), errors.Is(err, unix.EACCES):
		return errors.New("permission denied")
	case errors.Is(err, unix.ELOOP):
		return errors.New("is a symbolic link; Rowsafe only changes the real file")
	case errors.Is(err, unix.EROFS):
		return errors.New("is on a read-only filesystem")
	}
	return err
}
