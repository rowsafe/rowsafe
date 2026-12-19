//go:build !windows

package secretstore

// Seal: on Linux and macOS a secret file is protected by its mode (0600,
// the agent's user only), as it always was: the bytes are unchanged.
func Seal(_ string, plain []byte) ([]byte, error) { return plain, nil }

// Unseal returns the file's bytes.
func Unseal(_ string, data []byte) ([]byte, error) { return data, nil }

// Restrict: the file's mode does it (nothing to do).
func Restrict(string) error { return nil }
