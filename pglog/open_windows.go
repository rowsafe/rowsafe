package pglog

import (
	"os"

	"golang.org/x/sys/windows"
)

// openLog opens a log file for reading and lets others rename and delete
// it meanwhile (FILE_SHARE_DELETE, which os.Open doesn't give): the reader
// keeps a log open between rounds, and must not stand in the way of a
// rotation or of someone cleaning up old logs.
func openLog(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}
