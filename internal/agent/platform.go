package agent

import (
	"errors"

	"github.com/rowsafe/rowsafe/protocol"
	"github.com/rowsafe/rowsafe/release"
)

// Windows (preview): the agent runs as a Windows service, signs in to
// PostgreSQL over 127.0.0.1 as its own role, and backs up with Rowsafe's
// own PostgreSQL backup method (pgstream.go; pgBackRest has no Windows
// build): backups, restore to any second, Marks, Proof and Restore a copy,
// plus Pulse, the Apply fix actions that are plain SQL, and Databases &
// users (protocol.PlatformFeatures). Everything that needs systemd, sudo,
// Docker, root's helpers or pgBackRest is refused with a plain reason, and
// the heartbeat doesn't offer it (heartbeatLoop, Run).

// agentPlatform is release.Platform() (tests replace it).
var agentPlatform = release.Platform()

// fullPlatform reports whether the agent can do everything here (Linux,
// macOS), as opposed to the Windows preview.
func fullPlatform() bool { return !protocol.IsWindows(agentPlatform) }

// windowsTasks are the PostgreSQL tasks the agent runs on Windows (the
// stream method refuses what it can't do on top: streamRefusal).
var windowsTasks = map[string]bool{
	protocol.TaskInspect:          true,
	protocol.TaskAdopt:            true,
	protocol.TaskCheck:            true,
	protocol.TaskBackup:           true,
	protocol.TaskDrill:            true, // Proof
	protocol.TaskRestorePoint:     true, // Marks
	protocol.TaskRewindCopy:       true, // Restore a copy
	protocol.TaskRewindDrop:       true,
	protocol.TaskRewindCompare:    true,
	protocol.TaskRewindCleanup:    true,
	protocol.TaskMaintenance:      true, // Apply fix: plain SQL (internal/maintenance)
	protocol.TaskSecurityScan:     true,
	protocol.TaskDBAdmin:          true, // Databases & users: plain SQL (dbadmin.go)
	protocol.TaskBackupPassphrase: true,
}

// errNotOnWindows is the reason for everything else.
var errNotOnWindows = errors.New(protocol.WindowsUnavailable)

// platformRefusal refuses a task this platform can't run (nil: run it).
func platformRefusal(task *protocol.Task) error {
	if fullPlatform() {
		return nil
	}
	if windowsTasks[task.Type] && task.Database != nil && isPostgres(*task.Database) {
		return nil
	}
	return errNotOnWindows
}

// agentStatusCommand is how a person checks the agent runs.
func agentStatusCommand() string {
	if fullPlatform() {
		return "systemctl status rowsafe-agent"
	}
	return "rowsafe-agent.exe service status"
}
