package pgstream

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rowsafe/rowsafe/internal/secretstore"
)

// On Windows, every private file and directory gets the agent's access
// list, not its (loose) parent's: a temporary folder lets Users in.
func TestPrivateACLs(t *testing.T) {
	dir := t.TempDir()
	spool := filepath.Join(dir, "spool", "wal")
	if err := mkdirPrivate(spool); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "state.json")
	if err := writePrivateFile(f, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	g, err := openPrivate(filepath.Join(spool, "000000010000000000000001.partial"), os.O_RDWR|os.O_CREATE|os.O_EXCL)
	if err != nil {
		t.Fatal(err)
	}
	g.Close()
	if _, err := openPrivate(g.Name(), os.O_RDWR|os.O_CREATE|os.O_EXCL); !os.IsExist(err) {
		t.Errorf("O_EXCL on an existing file: %v", err)
	}
	loose := filepath.Join(dir, "loose")
	if err := os.Mkdir(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := chmodPrivate(loose); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(dir, "spool"), spool, f, g.Name(), loose} {
		if err := secretstore.CheckRestricted(p); err != nil {
			t.Error(err)
		}
	}
	if b, err := os.ReadFile(f); err != nil || string(b) != `{}` {
		t.Errorf("%q %v", b, err)
	}
	if secretstore.CheckRestricted(dir) == nil {
		t.Error("the test's temporary folder looks restricted: the test proves nothing")
	}
}
