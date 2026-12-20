package protocol

import (
	"crypto/sha1" //nolint:gosec // the service SID algorithm is SHA-1, defined by Windows
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
)

// The agent's Windows service, and the accounts its files, secrets and
// named pipe are limited to (Windows).
const (
	WindowsServiceName = "RowsafeAgent"
	SIDSystem          = "S-1-5-18"     // NT AUTHORITY\SYSTEM
	SIDAdministrators  = "S-1-5-32-544" // BUILTIN\Administrators
)

// ServiceSID is the SID of a Windows service's virtual account (NT
// SERVICE\<name>): S-1-5-80- followed by the SHA-1 of the service name in
// upper case (UTF-16LE), read as five little-endian 32-bit numbers. It is
// the same on every machine and exists as soon as the service is created.
func ServiceSID(service string) string {
	u := utf16.Encode([]rune(strings.ToUpper(service)))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	sum := sha1.Sum(b) //nolint:gosec // see above
	parts := make([]string, 5)
	for i := range parts {
		parts[i] = fmt.Sprint(binary.LittleEndian.Uint32(sum[4*i:]))
	}
	return "S-1-5-80-" + strings.Join(parts, "-")
}

// LocalPipeSDDL is the named pipe's security descriptor: full access for
// SYSTEM, Administrators (an elevated prompt) and the agent's service, no
// one else, nothing inherited.
func LocalPipeSDDL() string {
	return "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;" + ServiceSID(WindowsServiceName) + ")"
}

// TrustedPipeOwner reports whether a pipe owned by sid can be the agent's:
// SYSTEM, Administrators or the agent's service (a pipe another account
// created first is never talked to).
func TrustedPipeOwner(sid string) bool {
	return sid == SIDSystem || sid == SIDAdministrators || sid == ServiceSID(WindowsServiceName)
}
