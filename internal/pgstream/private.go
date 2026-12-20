package pgstream

// Private files. Everything this package writes to disk is either
// customer data (WAL in the spool, a restored data directory, WAL handed to
// a restore) or a secret (wal-get.json holds the bucket's keys and the
// backup passphrase; state.json says where the WAL is). Every such file
// and directory is made here, and only here.
//
// On Linux and macOS the modes do the job (0600 files, 0700 directories,
// owned by the agent's user): private_other.go. On Windows they don't
// (os.Chmod only toggles the read-only bit, and a new file inherits its
// folder's ACL), so private_windows.go creates each file and directory
// with an access list of its own, not inherited from a loose parent: SYSTEM,
// Administrators and the agent's service account (secretstore.AccessList).
