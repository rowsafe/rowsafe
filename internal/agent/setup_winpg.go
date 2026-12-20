package agent

import (
	"context"
	"fmt"

	"github.com/rowsafe/rowsafe/internal/pginspect"
	"github.com/rowsafe/rowsafe/internal/winpg"
	"github.com/rowsafe/rowsafe/protocol"
)

// windowsLocalHost is how the agent reaches PostgreSQL on Windows: TCP on
// the loopback address, as its own role with the password the installer
// stored (secretstore.PGPassword). It is the database's "socket
// directory" in Rowsafe, so every connection the agent makes (pgx reads a
// host that isn't a path as a TCP host) goes there.
const windowsLocalHost = "127.0.0.1"

// windowsInstallations finds PostgreSQL in the registry (tests replace it).
var windowsInstallations = winpg.Discover

// discoverWindows lists the running PostgreSQL servers the registry knows
// and the agent can sign in to.
func (s *Setup) discoverWindows(ctx context.Context) []Cluster {
	found, notes := windowsInstallations()
	for _, n := range notes {
		fmt.Fprintln(s.Notes, n)
	}
	var out []Cluster
	for _, in := range found {
		if in.State == winpg.StateStopped {
			fmt.Fprintf(s.Notes, "PostgreSQL %s (service %s) on port %d is not running; skipped.\n", in.Version, in.ServiceID, in.Port)
			continue
		}
		t := pginspect.Target{SocketDir: windowsLocalHost, Port: in.Port, User: s.cfg.PGUser}
		sum, err := summarizeCluster(ctx, t)
		if err != nil {
			fmt.Fprintf(s.Notes, "PostgreSQL on port %d: can't sign in as %s on %s (%v); skipped.\n", in.Port, s.cfg.PGUser, windowsLocalHost, firstLineOf(err.Error()))
			continue
		}
		if sum.InRecovery {
			fmt.Fprintf(s.Notes, "PostgreSQL %d on port %d is a replica (standby); skipped.\n", sum.Major(), in.Port)
			continue
		}
		out = append(out, Cluster{Engine: protocol.EnginePostgreSQL, Port: in.Port, SocketDir: windowsLocalHost,
			Major: sum.Major(), Version: sum.ServerVersion, DataDir: sum.DataDirectory, SizeBytes: sum.TotalSizeBytes,
			Databases: userDatabases(sum.Databases), Unit: in.ServiceID})
	}
	return out
}
