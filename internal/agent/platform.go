package agent

import (
	"context"
	"errors"
	"fmt"

	"github.com/rowsafe/rowsafe/internal/pginspect"
	"github.com/rowsafe/rowsafe/protocol"
	"github.com/rowsafe/rowsafe/release"
)

// Windows (preview): the agent runs as a Windows service, signs in to
// PostgreSQL over 127.0.0.1 as its own role, and does Pulse (monitoring,
// health findings, alerts, slow queries), the Apply fix actions that are
// plain SQL, and Databases & users (protocol.PlatformFeatures). Everything
// that needs pgBackRest, systemd, sudo, Unix sockets, Docker or root's
// helpers is refused with a plain reason, and the heartbeat doesn't offer
// it (heartbeatLoop, Run).

// agentPlatform is release.Platform() (tests replace it).
var agentPlatform = release.Platform()

// fullPlatform reports whether the agent can do everything here (Linux,
// macOS), as opposed to the Windows preview.
func fullPlatform() bool { return !protocol.IsWindows(agentPlatform) }

// windowsTasks are the PostgreSQL tasks the agent runs on Windows.
var windowsTasks = map[string]bool{
	protocol.TaskInspect:     true, // read-only
	protocol.TaskAdopt:       true, // the plan only (adoptWindows)
	protocol.TaskCheck:       true, // connects and reports; backups aren't on (checkWindows)
	protocol.TaskMaintenance: true, // Apply fix: plain SQL (internal/maintenance)
	protocol.TaskDBAdmin:     true, // Databases & users: plain SQL (dbadmin.go)
}

// errNotOnWindows is the reason for everything else.
var errNotOnWindows = errors.New(protocol.PlatformUnavailable(protocol.PlatformWindows, ""))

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

// windowsNote is what the plan and the check say about backups on Windows.
const windowsNote = "Backups, restore tests and Rewind aren't available on Windows servers yet: " +
	"Rowsafe monitors this database, proposes fixes and manages its databases and users."

// adoptWindows is the adopt task on Windows: the plan changes nothing
// (there is no backup to turn on yet), and applying it is refused.
func (a *Agent) adoptWindows(ctx context.Context, db protocol.DatabaseSpec, p protocol.AdoptParams, tl *taskLog) (*protocol.AdoptResult, error) {
	in, err := pginspect.Inspect(ctx, a.target(db))
	if err != nil {
		return nil, err
	}
	tl.Printf("found PostgreSQL %s, data directory %s, %d databases, %s",
		in.ServerVersion, in.DataDirectory, len(in.Databases), humanBytes(in.TotalSizeBytes))
	res := &protocol.AdoptResult{Inspect: in, Warnings: []string{windowsNote}}
	if p.Apply {
		return res, fmt.Errorf("turning on backups: %w", errNotOnWindows)
	}
	tl.Printf("plan only: Windows preview, nothing to change")
	return res, nil
}

// checkWindows is the check task on Windows: PostgreSQL answers, but no
// backups run, so the database isn't reported as protected.
func (a *Agent) checkWindows(ctx context.Context, db protocol.DatabaseSpec, tl *taskLog) (*protocol.CheckResult, error) {
	in, err := pginspect.Inspect(ctx, a.target(db))
	if err != nil {
		return nil, err
	}
	tl.Printf("connected to PostgreSQL %s on port %d", in.ServerVersion, db.Port)
	return &protocol.CheckResult{Inspect: in}, fmt.Errorf("checking backups: %w", errNotOnWindows)
}

// agentStatusCommand is how a person checks the agent runs.
func agentStatusCommand() string {
	if fullPlatform() {
		return "systemctl status rowsafe-agent"
	}
	return "rowsafe-agent.exe service status"
}
