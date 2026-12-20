package secretstore

import (
	"bytes" //nolint:gosec // the service SID algorithm is SHA-1, defined by Windows
	"strings"

	"github.com/rowsafe/rowsafe/protocol"
)

// sealedMagic starts a DPAPI-sealed file (Windows).
var sealedMagic = []byte("RSDPAPI1\n")

// entropy binds a sealed secret to its purpose, so one secret's file can't
// be swapped in for another's.
func entropy(purpose string) []byte { return []byte("rowsafe-agent secret v1: " + purpose) }

// isSealed reports whether data is a sealed file, and returns the blob.
func isSealed(data []byte) ([]byte, bool) {
	if !bytes.HasPrefix(data, sealedMagic) {
		return nil, false
	}
	return data[len(sealedMagic):], true
}

// ServiceName is the agent's Windows service.
const ServiceName = protocol.WindowsServiceName

// ServiceSID is the SID of a Windows service's virtual account
// (protocol.ServiceSID).
func ServiceSID(service string) string { return protocol.ServiceSID(service) }

// Well-known SIDs of the accounts a secret file is limited to.
const (
	SIDSystem         = protocol.SIDSystem
	SIDAdministrators = protocol.SIDAdministrators
)

// AccessEntry is one entry of the access list a secret file gets.
type AccessEntry struct {
	SID     string
	Account string // for people reading a plan
}

// AccessList is who may read and write the agent's secrets on Windows:
// SYSTEM, Administrators and the agent's service account; nobody else
// (inherited entries are removed).
func AccessList() []AccessEntry {
	return []AccessEntry{
		{SIDSystem, `NT AUTHORITY\SYSTEM`},
		{SIDAdministrators, `BUILTIN\Administrators`},
		{ServiceSID(ServiceName), `NT SERVICE\` + ServiceName},
	}
}

// DescribeAccess is the access list in plain words.
func DescribeAccess() string {
	var names []string
	for _, e := range AccessList() {
		names = append(names, e.Account)
	}
	return "only " + strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1] + " can read it"
}

// SDDL is AccessList as a security descriptor string: full control for
// each, protected from inheritance; for a directory, inherited by what is
// created in it. Used to create files and directories with it from the
// start (no moment with the parent's access list).
func SDDL(dir bool) string {
	flags := ""
	if dir {
		flags = "OICI"
	}
	var b strings.Builder
	b.WriteString("D:P")
	for _, e := range AccessList() {
		b.WriteString("(A;" + flags + ";FA;;;" + e.SID + ")")
	}
	return b.String()
}
