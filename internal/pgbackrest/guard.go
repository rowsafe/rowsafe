package pgbackrest

import (
	"fmt"
	"os"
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
//   - the agent hasn't vouched for this boot of this machine: the seen file
//     holds the boot the agent last checked the machine in (BootKey: the
//     kernel's boot ID and the start time of process 1, which a container
//     has of its own), and a copy starts with the original's, from another
//     boot. A restart of PostgreSQL on the same machine never waits. So that
//     an agent that doesn't start at all can't fill the disk with WAL, the
//     wait ends GuardWaitMinutes after PostgreSQL started.
//
// archive_command runs in the data directory, where postmaster.pid is. Only
// POSIX sh, cat, cut, test and find are used (every PostgreSQL server has
// them), and no single quote.

// GuardWaitMinutes is how long after PostgreSQL starts archiving waits for
// the agent's verdict at most.
const GuardWaitMinutes = 5

// Where the boot is read from (Guard's defaults).
const (
	BootIDFile   = "/proc/sys/kernel/random/boot_id"
	InitStatFile = "/proc/1/stat"
)

var guardRE = regexp.MustCompile(`^test ! -e /[A-Za-z0-9/_.-]+ && \{ test "\$\(cat /[A-Za-z0-9/_.-]+ 2>/dev/null\)" = ` +
	`"\$\(cat /[A-Za-z0-9/_.-]+ 2>/dev/null\)/\$\(cut -d" " -f22 /[A-Za-z0-9/_.-]+ 2>/dev/null\)" \|\| ` +
	`test -n "\$\(find postmaster\.pid -mmin \+[0-9]+ 2>/dev/null\)"; \} && `)

// Guard is the machine guard: the agent's held and seen files, and where
// the boot is read from ("": BootIDFile, InitStatFile; tests change them).
type Guard struct {
	HeldFile, SeenFile       string
	BootIDFile, InitStatFile string
}

func (g *Guard) bootFiles() (string, string) {
	id, st := g.BootIDFile, g.InitStatFile
	if id == "" {
		id = BootIDFile
	}
	if st == "" {
		st = InitStatFile
	}
	return id, st
}

// BootKey is this boot as the guard sees it: "<boot ID>/<field 22 of
// process 1's stat>", read exactly like the guard's cat and cut (either
// part empty when unreadable, the same for both).
func (g *Guard) BootKey() string {
	idFile, statFile := g.bootFiles()
	id, _ := os.ReadFile(idFile)
	var start string
	if st, err := os.ReadFile(statFile); err == nil {
		line, _, _ := strings.Cut(string(st), "\n")
		if f := strings.Split(line, " "); len(f) >= 22 {
			start = f[21]
		}
	}
	return strings.TrimRight(string(id), "\n") + "/" + start
}

// prefix is the guard's part of archive_command, "" without a guard.
func (g *Guard) prefix() (string, error) {
	if g == nil {
		return "", nil
	}
	idFile, statFile := g.bootFiles()
	for _, p := range []string{g.HeldFile, g.SeenFile, idFile, statFile} {
		if !safePathRE.MatchString(p) || strings.Contains(p, "..") {
			return "", fmt.Errorf("unsafe path for archive_command's guard: %q", p)
		}
	}
	return fmt.Sprintf(`test ! -e %s && { test "$(cat %s 2>/dev/null)" = "$(cat %s 2>/dev/null)/$(cut -d" " -f22 %s 2>/dev/null)" || `+
		`test -n "$(find postmaster.pid -mmin +%d 2>/dev/null)"; } && `,
		g.HeldFile, g.SeenFile, idFile, statFile, GuardWaitMinutes), nil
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
