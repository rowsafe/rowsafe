//go:build !windows

package secretstore

import (
	"fmt"
	"os"
)

// Seal: on Linux and macOS a secret file is protected by its mode (0600,
// the agent's user only), as it always was: the bytes are unchanged.
func Seal(_ string, plain []byte) ([]byte, error) { return plain, nil }

// Unseal returns the file's bytes.
func Unseal(_ string, data []byte) ([]byte, error) { return data, nil }

// Restrict: the file's mode does it (nothing to do).
func Restrict(string) error { return nil }

// CheckRestricted: on Linux and macOS, that nobody but the owner has access.
func CheckRestricted(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is open to other users (mode %v)", path, fi.Mode().Perm())
	}
	return nil
}
