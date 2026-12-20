package localcp

import (
	"runtime"

	"github.com/rowsafe/rowsafe/protocol"
)

// On Windows (preview) the agent reaches PostgreSQL over TCP on the
// loopback address, and backs it up with Rowsafe's own backup method
// (internal/pgstream): full backups and WAL streamed all the time, no
// differential ones. The rest of this control plane is the same; what
// the agent can't do there it refuses with a plain reason.

// windowsHost is whether this control plane runs on Windows (tests set it).
var windowsHost = runtime.GOOS == "windows"

// windowsPGHost is a PostgreSQL database's "socket directory" on Windows.
const windowsPGHost = "127.0.0.1"

func windowsPG(engine string) bool {
	return windowsHost && protocol.NormalizeEngine(engine) == protocol.EnginePostgreSQL
}

// windowsPGDefaults: a full backup on Sundays and no differential ones
// (every change streams to the bucket as it happens).
func windowsPGDefaults(db *dbRec) {
	db.ScheduleDiff = ""
}
