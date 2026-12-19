package secretstore

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // the service SID algorithm is SHA-1, defined by Windows
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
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
const ServiceName = "RowsafeAgent"

// ServiceSID is the security identifier of a Windows service's virtual
// account (NT SERVICE\name): S-1-5-80- followed by the SHA-1 of the
// service name in upper case (UTF-16LE), read as five little-endian
// 32-bit numbers. It is the same on every machine and exists as soon as
// the service is created.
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

// Well-known SIDs of the accounts a secret file is limited to.
const (
	SIDSystem         = "S-1-5-18"     // NT AUTHORITY\SYSTEM
	SIDAdministrators = "S-1-5-32-544" // BUILTIN\Administrators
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
