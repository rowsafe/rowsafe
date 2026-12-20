// Package secretstore keeps the agent's small secrets on this server: its
// token (agent.json), the one-time enrollment token and, on Windows, the
// password of the agent's own PostgreSQL role, the backup storage's keys
// and the backups' passphrase.
//
// On Linux and macOS a secret is a file only the agent's user can read
// (mode 0600 in a 0700 folder), as before. On Windows it is also sealed
// with DPAPI (machine scope, bound to the secret's name) and the file is
// limited to SYSTEM, Administrators and the agent's service account
// (NT SERVICE\RowsafeAgent). Secrets are never put on a command line, in
// the environment of another program, or in a log.
package secretstore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// Names of the secrets `rowsafe-agent secret set` accepts.
const (
	// EnrollToken is the one-time rse_ token, until the agent has used it.
	EnrollToken = "enroll-token"
	// PGPassword is the password of the agent's own PostgreSQL role
	// (Windows: the agent signs in over TCP, there is no peer login).
	PGPassword = "pg-password"
	// The backup storage's keys and the backups' passphrase (Windows: the
	// installer stores them here instead of agent.env).
	RepoKey        = "repo-key"        // ROWSAFE_REPO_S3_KEY
	RepoKeySecret  = "repo-key-secret" // ROWSAFE_REPO_S3_KEY_SECRET
	RepoPassphrase = "repo-passphrase" // ROWSAFE_REPO_CIPHER_PASS
)

// Names are the secrets that can be set by name.
var Names = []string{EnrollToken, PGPassword, RepoKey, RepoKeySecret, RepoPassphrase}

// EnvVars are the environment variables the agent reads the named secrets
// into on Windows, where agent.env doesn't hold them (the enrollment
// token only until the agent has enrolled).
var EnvVars = map[string]string{
	EnrollToken:    "ROWSAFE_ENROLL_TOKEN",
	PGPassword:     "PGPASSWORD",
	RepoKey:        "ROWSAFE_REPO_S3_KEY",
	RepoKeySecret:  "ROWSAFE_REPO_S3_KEY_SECRET",
	RepoPassphrase: "ROWSAFE_REPO_CIPHER_PASS",
}

// maxSecret bounds a named secret.
const maxSecret = 4096

// Dir is where named secrets live in the agent's state folder.
func Dir(stateDir string) string { return filepath.Join(stateDir, "secrets") }

func path(stateDir, name string) (string, error) {
	if !slices.Contains(Names, name) {
		return "", fmt.Errorf("unknown secret %q (known: %v)", name, Names)
	}
	return filepath.Join(Dir(stateDir), name), nil
}

// Set stores a named secret, replacing the one before.
func Set(stateDir, name string, value []byte) error {
	p, err := path(stateDir, name)
	if err != nil {
		return err
	}
	if len(value) == 0 {
		return errors.New("the secret is empty")
	}
	if len(value) > maxSecret {
		return errors.New("the secret is too long")
	}
	if err := os.MkdirAll(Dir(stateDir), 0o700); err != nil {
		return err
	}
	if err := Restrict(Dir(stateDir)); err != nil {
		return err
	}
	return WriteFile(p, name, value)
}

// Get reads a named secret (an error wrapping os.ErrNotExist when unset).
func Get(stateDir, name string) ([]byte, error) {
	p, err := path(stateDir, name)
	if err != nil {
		return nil, err
	}
	return ReadFile(p, name)
}

// Delete removes a named secret (nil when it wasn't set).
func Delete(stateDir, name string) error {
	p, err := path(stateDir, name)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// WriteFile writes a secret file atomically: sealed for purpose (Seal),
// mode 0600, limited to the agent (Restrict) before it takes the name.
func WriteFile(path, purpose string, plain []byte) error {
	sealed, err := Seal(purpose, plain)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	done := false
	defer func() {
		if !done {
			os.Remove(tmp)
		}
	}()
	if err := Restrict(tmp); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(sealed); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	done = true
	return nil
}

// ReadFile reads a secret file written by WriteFile (or a plain one).
func ReadFile(path, purpose string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Unseal(purpose, data)
}
