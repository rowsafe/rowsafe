// Package winpg finds PostgreSQL servers installed on Windows. The
// installers (EDB's, and the ones built on it) record each server under
// HKLM\SOFTWARE\PostgreSQL:
//
//	Installations\<id>   Base Directory, Data Directory, Version, Service ID, Super User
//	Services\<service>   Data Directory, Port, Database Superuser, Display Name, Service Account
//
// The agent reaches each one over TCP on 127.0.0.1 at its port (Windows
// has no Unix sockets for PostgreSQL), and finds pg_ctl and psql in
// <Base Directory>\bin. Reading the registry goes through Registry, so the
// parsing is tested on any OS.
package winpg

import (
	"bufio"
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Root is where the installers write, under HKEY_LOCAL_MACHINE.
const Root = `SOFTWARE\PostgreSQL`

// Registry is the part of the registry discovery reads.
type Registry interface {
	// SubKeys lists the subkeys of path (under HKLM); a missing key
	// lists none.
	SubKeys(path string) ([]string, error)
	// Values reads path's values: strings as string, DWORD and QWORD as
	// uint64; a missing key reads none.
	Values(path string) (map[string]any, error)
}

// Service states (ServiceState).
const (
	StateRunning = "running"
	StateStopped = "stopped"
	StateUnknown = "unknown"
)

// Installation is one PostgreSQL server found in the registry.
type Installation struct {
	Key       string // the Installations (or Services) subkey
	ServiceID string // its Windows service, e.g. postgresql-x64-17
	Version   string // e.g. 17.2
	Major     int
	BaseDir   string // e.g. C:\Program Files\PostgreSQL\17
	DataDir   string
	Port      int
	Superuser string // the installer's superuser, postgres by default
	State     string // State* (filled in by Discover on Windows)
}

// Bin is a PostgreSQL program in <Base Directory>\bin ("" when the base
// directory is unknown).
func (i Installation) Bin(tool string) string {
	if i.BaseDir == "" {
		return ""
	}
	if !strings.HasSuffix(strings.ToLower(tool), ".exe") {
		tool += ".exe"
	}
	return i.BaseDir + `\bin\` + tool
}

// HBAFile is pg_hba.conf in the data directory (the installers' place).
func (i Installation) HBAFile() string {
	if i.DataDir == "" {
		return ""
	}
	return i.DataDir + `\pg_hba.conf`
}

func str(v map[string]any, names ...string) string {
	for _, n := range names {
		if s, ok := v[n].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func num(v map[string]any, name string) int {
	switch x := v[name].(type) {
	case uint64:
		if x > 0 && x < 65536 {
			return int(x)
		}
	case uint32:
		if x > 0 && x < 65536 {
			return int(x)
		}
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(x)); err == nil && n > 0 && n < 65536 {
			return n
		}
	}
	return 0
}

var majorRE = regexp.MustCompile(`^(\d+)(?:\.(\d+))?`)

// MajorOf is a version's major number: 17 for "17.2", 9 for "9.6.24"
// (9.6 and older count as 9), 0 when unreadable.
func MajorOf(version string) int {
	m := majorRE.FindStringSubmatch(strings.TrimSpace(version))
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// majorFromPath reads the major version from a folder named after it
// (C:\Program Files\PostgreSQL\17).
func majorFromPath(dir string) int {
	if dir == "" {
		return 0
	}
	return MajorOf(filepath.Base(strings.ReplaceAll(strings.TrimRight(dir, `\`), `\`, "/")))
}

// Find reads every installation in r. Entries under Installations are
// joined with their Services entry (port, superuser); a Services entry
// without an installation (another installer) is listed too. The second
// return value explains what was skipped, for a person.
func Find(r Registry) ([]Installation, []string) {
	var out []Installation
	var notes []string
	seen := map[string]bool{} // services already listed
	keys, _ := r.SubKeys(Root + `\Installations`)
	slices.Sort(keys)
	for _, k := range keys {
		v, err := r.Values(Root + `\Installations\` + k)
		if err != nil {
			notes = append(notes, fmt.Sprintf("PostgreSQL installation %s: unreadable (%v); skipped.", k, err))
			continue
		}
		in := Installation{Key: k, ServiceID: str(v, "Service ID"), Version: str(v, "Version"),
			BaseDir: str(v, "Base Directory"), DataDir: str(v, "Data Directory"), Superuser: str(v, "Super User")}
		if in.ServiceID != "" {
			if sv, err := r.Values(Root + `\Services\` + in.ServiceID); err == nil {
				in.Port = num(sv, "Port")
				in.DataDir = cmp.Or(in.DataDir, str(sv, "Data Directory"))
				in.Superuser = cmp.Or(in.Superuser, str(sv, "Database Superuser"))
			}
			seen[strings.ToLower(in.ServiceID)] = true
		}
		out = append(out, in)
	}
	svcs, _ := r.SubKeys(Root + `\Services`)
	slices.Sort(svcs)
	for _, s := range svcs {
		if seen[strings.ToLower(s)] {
			continue
		}
		v, err := r.Values(Root + `\Services\` + s)
		if err != nil {
			continue
		}
		out = append(out, Installation{Key: s, ServiceID: s, DataDir: str(v, "Data Directory"),
			Port: num(v, "Port"), Superuser: str(v, "Database Superuser"), Version: str(v, "Product Version", "Version")})
	}
	for i := range out {
		in := &out[i]
		if in.Port == 0 && in.DataDir != "" {
			in.Port = portFromConf(filepath.Join(in.DataDir, "postgresql.conf"))
		}
		if in.Port == 0 {
			in.Port = 5432
		}
		in.Major = MajorOf(in.Version)
		if in.Major == 0 {
			in.Major = cmp.Or(majorFromPath(in.BaseDir), majorFromPath(in.DataDir))
		}
		in.Superuser = cmp.Or(in.Superuser, "postgres")
		in.State = StateUnknown
		if in.DataDir == "" {
			notes = append(notes, fmt.Sprintf("PostgreSQL %s (%s): no data directory in the registry.", cmp.Or(in.Version, "?"), in.Key))
		}
	}
	return out, notes
}

// portFromConf reads "port = N" from postgresql.conf (0 when it isn't set
// there or the file can't be read).
func portFromConf(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	return ParsePort(bufio.NewScanner(f))
}

var portRE = regexp.MustCompile(`^\s*port\s*=?\s*'?(\d{1,5})'?\s*(?:#.*)?$`)

// ParsePort finds the last port setting in postgresql.conf's lines.
func ParsePort(sc *bufio.Scanner) int {
	port := 0
	for sc.Scan() {
		if m := portRE.FindStringSubmatch(sc.Text()); m != nil {
			if n, _ := strconv.Atoi(m[1]); n > 0 && n < 65536 {
				port = n
			}
		}
	}
	return port
}
