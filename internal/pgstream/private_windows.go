package pgstream

import (
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/rowsafe/rowsafe/internal/secretstore"
)

// securityAttributes carries secretstore.SDDL, for creating a file or a
// directory with the agent's access list from the start.
func securityAttributes(dir bool) (*windows.SecurityAttributes, error) {
	sd, err := windows.SecurityDescriptorFromString(secretstore.SDDL(dir))
	if err != nil {
		return nil, err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return sa, nil
}

// createPrivate creates path (empty) with the agent's access list. An
// existing file is an error with excl, else it gets that access list.
func createPrivate(path string, excl bool) error {
	sa, err := securityAttributes(false)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	switch {
	case err == nil:
		return windows.CloseHandle(h)
	case errors.Is(err, windows.ERROR_FILE_EXISTS):
		if excl {
			return &os.PathError{Op: "open", Path: path, Err: os.ErrExist}
		}
		return secretstore.Restrict(path)
	default:
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
}

// openPrivate opens (creating) a file only the agent, SYSTEM and
// Administrators can use.
func openPrivate(path string, flag int) (*os.File, error) {
	if flag&os.O_CREATE != 0 {
		if err := createPrivate(path, flag&os.O_EXCL != 0); err != nil {
			return nil, err
		}
		flag &^= os.O_CREATE | os.O_EXCL
	}
	return os.OpenFile(path, flag, 0o600)
}

// writePrivateFile writes a file only the agent, SYSTEM and
// Administrators can use.
func writePrivateFile(path string, data []byte) error {
	f, err := openPrivate(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// mkdirPrivate makes a directory and its missing parents, each with the
// agent's access list (what is created in them inherits it). Directories
// that exist are left as they are, as os.MkdirAll does.
func mkdirPrivate(path string) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	var missing []string
	for p := path; ; {
		if fi, err := os.Stat(p); err == nil {
			if !fi.IsDir() {
				return &os.PathError{Op: "mkdir", Path: p, Err: windows.ERROR_DIRECTORY}
			}
			break
		}
		missing = append(missing, p)
		parent := filepath.Dir(p)
		if parent == p {
			break
		}
		p = parent
	}
	sa, err := securityAttributes(true)
	if err != nil {
		return err
	}
	for i := len(missing) - 1; i >= 0; i-- {
		p, err := windows.UTF16PtrFromString(missing[i])
		if err != nil {
			return err
		}
		if err := windows.CreateDirectory(p, sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return &os.PathError{Op: "mkdir", Path: missing[i], Err: err}
		}
	}
	return nil
}

// chmodPrivate gives an existing directory the agent's access list
// (replacing what it inherited; its contents inherit the new one).
func chmodPrivate(path string) error {
	return secretstore.Restrict(path)
}
