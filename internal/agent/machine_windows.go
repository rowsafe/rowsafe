package agent

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

// platformMachineID is Windows' MachineGuid, set at installation and,
// like /etc/machine-id, copied with a disk image.
func platformMachineID() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue("MachineGuid")
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(v))
}
