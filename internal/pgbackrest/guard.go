package pgbackrest

import (
	"fmt"
	"regexp"
	"strings"
)

// The machine guard (protocol/machine.go). archive_command runs pgBackRest
// directly, outside the agent, so a copy of the server booted on another
// machine would push its WAL into the original's repository before (or
// without) its agent noticing. The guard in front of the push exits
// non-zero, and PostgreSQL keeps the WAL file and retries later (nothing is
// lost), while:
//
//   - the held file exists: the agent found itself on another machine (or
//     the control plane said so) and holds; or
//   - PostgreSQL started less than GuardWaitMinutes ago and the agent
//     hasn't vouched for this machine since (the seen file, which the agent
//     touches every few seconds while the machine is its own, is older
//     than postmaster.pid). A copy's PostgreSQL starts with the copied seen
//     file, older than its new postmaster.pid, so it waits for its agent's
//     verdict instead of pushing in the moments after boot. If the agent
//     doesn't start at all, archiving goes on after GuardWaitMinutes, so a
//     broken agent never fills the disk with WAL.
//
// archive_command runs in the data directory, where postmaster.pid is. Only
// POSIX sh, test and find are used (every PostgreSQL server has them).

// GuardWaitMinutes is how long after PostgreSQL starts archiving waits for
// the agent's verdict.
const GuardWaitMinutes = 5

var guardRE = regexp.MustCompile(`^test ! -e /[A-Za-z0-9/_.-]+ && \{ test /[A-Za-z0-9/_.-]+ -nt postmaster\.pid \|\| ` +
	`test -n "\$\(find postmaster\.pid -mmin \+[0-9]+ 2>/dev/null\)"; \} && `)

// Guard is the machine guard: the agent's held and seen files.
type Guard struct {
	HeldFile, SeenFile string
}

// prefix is the guard's part of archive_command, "" without a guard.
func (g *Guard) prefix() (string, error) {
	if g == nil {
		return "", nil
	}
	for _, p := range []string{g.HeldFile, g.SeenFile} {
		if !safePathRE.MatchString(p) || !strings.HasPrefix(p, "/") || strings.Contains(p, "..") {
			return "", fmt.Errorf("unsafe path for archive_command's guard: %q", p)
		}
	}
	return fmt.Sprintf(`test ! -e %s && { test %s -nt postmaster.pid || test -n "$(find postmaster.pid -mmin +%d 2>/dev/null)"; } && `,
		g.HeldFile, g.SeenFile, GuardWaitMinutes), nil
}

// Guarded puts the guard in front of a native archive_command (ArchiveCommand
// or SecondCopyArchiveCommand).
func (g *Guard) Guarded(cmd string) (string, error) {
	p, err := g.prefix()
	if err != nil {
		return "", err
	}
	return p + cmd, nil
}

// withoutGuard is cmd without a guard in front (any agent version's).
func withoutGuard(cmd string) string {
	if loc := guardRE.FindStringIndex(cmd); loc != nil {
		return cmd[loc[1]:]
	}
	return cmd
}

// HasGuard reports whether cmd starts with a machine guard.
func HasGuard(cmd string) bool { return guardRE.MatchString(cmd) }
