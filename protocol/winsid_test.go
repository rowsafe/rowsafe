package protocol

import (
	"strings"
	"testing"
)

func TestLocalPipe(t *testing.T) {
	for url, want := range map[string]string{"npipe://rowsafe": "rowsafe", "npipe://rowsafe-2.test": "rowsafe-2.test"} {
		if n, ok := LocalPipe(url); !ok || n != want {
			t.Errorf("%s: %q %v", url, n, ok)
		}
		if !IsLocal(url) {
			t.Errorf("%s not local", url)
		}
	}
	for _, url := range []string{"npipe://", `npipe://a\b`, "npipe://../x", "npipe://a/b", "unix://x", "https://api.rowsafe.sh"} {
		if _, ok := LocalPipe(url); ok {
			t.Errorf("%s accepted", url)
		}
	}
	if !IsLocal("unix:///var/lib/rowsafe/control.sock") || IsLocal("https://api.rowsafe.sh") || IsLocal("") {
		t.Error("IsLocal")
	}
	if PipePath("rowsafe") != `\\.\pipe\rowsafe` {
		t.Error(PipePath("rowsafe"))
	}
}

func TestServiceSIDAndPipeSDDL(t *testing.T) {
	// A known one: NT SERVICE\TrustedInstaller.
	if got := ServiceSID("TrustedInstaller"); got != "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" {
		t.Errorf("TrustedInstaller: %s", got)
	}
	sid := ServiceSID(WindowsServiceName)
	sddl := LocalPipeSDDL()
	if !strings.HasPrefix(sddl, "D:P(A;;GA;;;SY)(A;;GA;;;BA)") || !strings.HasSuffix(sddl, "(A;;GA;;;"+sid+")") {
		t.Errorf("sddl %s", sddl)
	}
	for _, s := range []string{SIDSystem, SIDAdministrators, sid} {
		if !TrustedPipeOwner(s) {
			t.Errorf("%s not trusted", s)
		}
	}
	for _, s := range []string{"S-1-5-32-545", "S-1-1-0", "S-1-5-21-1-2-3-1001", ""} {
		if TrustedPipeOwner(s) {
			t.Errorf("%s trusted", s)
		}
	}
}
