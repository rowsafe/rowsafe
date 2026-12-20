package agent

import (
	"os"
	"runtime"
	"strings"
)

// Default paths are Linux paths. On Windows each one has its place under
// %ProgramData%\Rowsafe (the agent's state, settings and logs) or
// %ProgramFiles%\Rowsafe (its binaries); every ROWSAFE_* variable still
// overrides them.

// windowsPlaces maps the Linux defaults to their Windows folders, longest
// prefix first.
var windowsPlaces = []struct{ unix, base, sub string }{
	{"/var/lib/rowsafe/drills", "ProgramData", `Rowsafe\drills`},
	{"/var/lib/rowsafe", "ProgramData", `Rowsafe\state`},
	{"/etc/rowsafe", "ProgramData", `Rowsafe\config`},
	{"/var/log/rowsafe", "ProgramData", `Rowsafe\logs`},
	{"/opt/rowsafe", "ProgramFiles", `Rowsafe`},
	{"/run", "ProgramData", `Rowsafe\run`},
}

// windowsBase is %ProgramData% or %ProgramFiles%, with Windows' defaults
// when the variable is missing.
func windowsBase(name string, getenv func(string) string) string {
	if v := strings.TrimRight(getenv(name), `\`); v != "" {
		return v
	}
	if name == "ProgramFiles" {
		return `C:\Program Files`
	}
	return `C:\ProgramData`
}

// platformPathFor is defaultPath for goos. A Linux path with no Windows
// place (a Linux-only helper such as /usr/bin/pgbackrest) goes under
// %ProgramData%\Rowsafe\unix, where nothing is installed, so the feature
// reads as absent.
func platformPathFor(goos string, getenv func(string) string, unix string) string {
	if goos != "windows" || unix == "" {
		return unix
	}
	for _, p := range windowsPlaces {
		if unix == p.unix || strings.HasPrefix(unix, p.unix+"/") {
			rest := strings.ReplaceAll(strings.TrimPrefix(unix, p.unix), "/", `\`)
			return windowsBase(p.base, getenv) + `\` + p.sub + rest
		}
	}
	return windowsBase("ProgramData", getenv) + `\Rowsafe\unix` + strings.ReplaceAll(unix, "/", `\`)
}

// defaultPath is a default path on the platform the agent runs on.
func defaultPath(unix string) string { return platformPathFor(runtime.GOOS, os.Getenv, unix) }

// platformDefault picks the Windows default on Windows.
func platformDefault(unix, windows string) string {
	if runtime.GOOS == "windows" {
		return windows
	}
	return unix
}

// DefaultStateDir is the agent's state folder: ROWSAFE_STATE_DIR, or the
// platform's default (/var/lib/rowsafe, %ProgramData%\Rowsafe\state).
func DefaultStateDir() string { return env("ROWSAFE_STATE_DIR", defaultPath("/var/lib/rowsafe")) }

// WindowsPGRole is the PostgreSQL role the agent signs in as on Windows
// (created by install.ps1, with its password in the secret store); on
// Linux the agent runs as the postgres user and signs in as postgres.
const WindowsPGRole = "rowsafe"
