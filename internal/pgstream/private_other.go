//go:build !windows

package pgstream

import "os"

// openPrivate opens (creating) a file only its owner can read.
func openPrivate(path string, flag int) (*os.File, error) {
	return os.OpenFile(path, flag, 0o600)
}

// writePrivateFile writes a file only its owner can read.
func writePrivateFile(path string, data []byte) error {
	return os.WriteFile(path, data, 0o600)
}

// mkdirPrivate makes a directory (and its parents) only its owner can use.
func mkdirPrivate(path string) error {
	return os.MkdirAll(path, 0o700)
}

// chmodPrivate restricts an existing directory to its owner.
func chmodPrivate(path string) error {
	return os.Chmod(path, 0o700)
}
