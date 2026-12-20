package main

import (
	"context"
	"fmt"
	"os"

	"github.com/rowsafe/rowsafe/internal/pgstream"
)

// walGet is PostgreSQL's restore_command for a restore of Rowsafe's own
// PostgreSQL backups (internal/pgstream):
//
//	rowsafe-agent wal-get --config <file> %f "%p"
//
// It writes WAL file %f from the bucket to %p. The bucket, its keys and the
// passphrase are in the config file (0600, next to the restored data
// directory), never on the command line. Exit 1: not in the bucket (the end
// of the WAL: recovery ends there); 200: an error PostgreSQL must not take
// for the end (it stops instead of finishing a restore early).
func walGet(ctx context.Context, args []string) int {
	if len(args) != 4 || args[0] != "--config" {
		fmt.Fprintln(os.Stderr, "usage: rowsafe-agent wal-get --config <file> <WAL file> <destination>")
		return pgstream.WALGetFatal
	}
	code, msg := pgstream.RunWALGet(ctx, args[1], args[2], args[3])
	if msg != "" {
		fmt.Fprintln(os.Stderr, "rowsafe-agent wal-get:", msg)
	}
	return code
}
