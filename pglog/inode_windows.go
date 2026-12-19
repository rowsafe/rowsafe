package pglog

import (
	"os"

	"golang.org/x/sys/windows"
)

// inode is Windows' file index (with the volume's serial number), so a
// log rotated under the same name is told apart from the old file. The
// file is opened sharing everything (PostgreSQL keeps writing it, and may
// rename or delete it) and closed at once. 0 when unknown.
func inode(path string, _ os.FileInfo) uint64 {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0
	}
	h, err := windows.CreateFile(p, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return 0
	}
	return fileID(info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow)
}
