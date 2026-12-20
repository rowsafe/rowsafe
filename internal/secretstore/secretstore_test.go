package secretstore

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The algorithm matches Windows' own service SIDs (TrustedInstaller's is
// documented everywhere).
func TestServiceSID(t *testing.T) {
	if got, want := ServiceSID("TrustedInstaller"), "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"; got != want {
		t.Errorf("TrustedInstaller: %s, want %s", got, want)
	}
	if ServiceSID("rowsafeagent") != ServiceSID(ServiceName) {
		t.Error("service names are case-insensitive")
	}
	if !strings.HasPrefix(ServiceSID(ServiceName), "S-1-5-80-") || strings.Count(ServiceSID(ServiceName), "-") != 8 {
		t.Errorf("shape: %s", ServiceSID(ServiceName))
	}
}

func TestAccessList(t *testing.T) {
	l := AccessList()
	if len(l) != 3 || l[0].SID != SIDSystem || l[1].SID != SIDAdministrators || l[2].Account != `NT SERVICE\RowsafeAgent` {
		t.Errorf("%+v", l)
	}
	if got := DescribeAccess(); got != `only NT AUTHORITY\SYSTEM, BUILTIN\Administrators and NT SERVICE\RowsafeAgent can read it` {
		t.Error(got)
	}
}

func TestNamedSecrets(t *testing.T) {
	dir := t.TempDir()
	if _, err := Get(dir, PGPassword); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unset: %v", err)
	}
	if err := Set(dir, PGPassword, []byte("s3cret")); err != nil {
		t.Fatal(err)
	}
	got, err := Get(dir, PGPassword)
	if err != nil || string(got) != "s3cret" {
		t.Fatalf("%q %v", got, err)
	}
	fi, err := os.Stat(filepath.Join(Dir(dir), PGPassword))
	// Windows has no mode bits (its access list is checked on a real server).
	if err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0) {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
	if err := Set(dir, "../../etc/passwd", []byte("x")); err == nil {
		t.Error("unknown name accepted")
	}
	if err := Set(dir, EnrollToken, nil); err == nil {
		t.Error("empty secret accepted")
	}
	if err := Delete(dir, PGPassword); err != nil {
		t.Fatal(err)
	}
	if err := Delete(dir, PGPassword); err != nil {
		t.Fatal("deleting twice:", err)
	}
	if _, err := Get(dir, PGPassword); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("after delete: %v", err)
	}
}

func TestIsSealed(t *testing.T) {
	if _, ok := isSealed([]byte(`{"host_id":"h"}`)); ok {
		t.Error("plain JSON read as sealed")
	}
	if b, ok := isSealed(append(append([]byte{}, sealedMagic...), 1, 2)); !ok || len(b) != 2 {
		t.Error("sealed not recognized")
	}
	if string(entropy("a")) == string(entropy("b")) {
		t.Error("entropy ignores the purpose")
	}
}
