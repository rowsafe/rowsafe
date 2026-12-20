package pgstream

import "os"

// Private files. Everything this package writes to disk is either
// customer data (WAL in the spool, a restored data directory, WAL handed to
// a restore) or a secret (wal-get.json holds the bucket's keys and the
// backup passphrase; state.json says where the WAL is). Every such file
// and directory is made here, and only here.
//
// On Linux and macOS the modes do the job (0600 files, 0700 directories,
// owned by the agent's user). On Windows they don't: os.Chmod only toggles
// the read-only bit, and a new file inherits its folder's ACL. The Windows
// agent must restrict these through ACLs (owner, SYSTEM and Administrators
// only), and this is the one place to do it; until then the folders the
// agent uses (its state directory, the drill and copy directories) must
// carry that ACL themselves so their files inherit it.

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
