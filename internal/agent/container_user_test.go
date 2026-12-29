package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestContainerUserFiles(t *testing.T) {
	passwd := "root:x:0:0:root:/root:/bin/bash\npostgres:x:999:999::/var/lib/rowsafe:/usr/sbin/nologin\n_apt:x:42:65534::/nonexistent:/usr/sbin/nologin"
	got := passwdWith(passwd, 10002, 10003, "/var/lib/rowsafe")
	if want := "root:x:0:0:root:/root:/bin/bash\n_apt:x:42:65534::/nonexistent:/usr/sbin/nologin\n" +
		"postgres:x:10002:10003:PostgreSQL:/var/lib/rowsafe:/usr/sbin/nologin\n"; got != want {
		t.Errorf("passwd:\n%s", got)
	}
	group := "root:x:0:\npostgres:x:999:\n"
	if got := groupWith(group, 10003); got != "root:x:0:\npostgres:x:10003:\n" {
		t.Errorf("group:\n%s", got)
	}
	if got := groupWith(group, 0); got != group { // the gid has a name already
		t.Errorf("group 0:\n%s", got)
	}
}

func TestAdoptContainerUserLeavesOthersAlone(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LD_PRELOAD", "")
	// This process's uid has a name; and native mode is never touched.
	for _, mode := range []string{ModeDockerSidecar, ModeNative} {
		if err := AdoptContainerUser(Config{Mode: mode, StateDir: dir}); err != nil {
			t.Errorf("%s: %v", mode, err)
		}
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "*")); len(m) != 0 || os.Getenv("LD_PRELOAD") != "" || containerUserAdopted {
		t.Errorf("changed something: %v %q", m, os.Getenv("LD_PRELOAD"))
	}
}

func TestCheckOwnVolume(t *testing.T) {
	dir := t.TempDir()
	if err := checkOwnVolume(dir, "state", os.Geteuid(), os.Getegid()); err != nil {
		t.Errorf("our own: %v", err)
	}
	if err := checkOwnVolume(filepath.Join(dir, "none"), "state", 1, 1); err != nil {
		t.Errorf("not there yet: %v", err)
	}
	err := checkOwnVolume(dir, "state", os.Geteuid()+1, 10002)
	if err == nil || !strings.Contains(err.Error(), "chown") || !strings.Contains(err.Error(), "#run-as-another-user") {
		t.Errorf("another uid's: %v", err)
	}
}
