package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUpdateCLIHint(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(t.TempDir(), "rowsafe.list")
	oldCLI, oldList := aptCLI, aptCLIList
	t.Cleanup(func() { aptCLI, aptCLIList = oldCLI, oldList })

	aptCLI, aptCLIList = exe, list
	if got := updateCLIHint(); got != "curl -fsSL https://rowsafe.sh/cli | sh" {
		t.Fatalf("not from the package: %q", got)
	}
	if err := os.WriteFile(list, []byte("/usr/bin/rowsafe\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := updateCLIHint(); got != "sudo apt update && sudo apt install --only-upgrade rowsafe" {
		t.Fatalf("from the package: %q", got)
	}
	aptCLI = "/usr/bin/rowsafe-elsewhere"
	if got := updateCLIHint(); got != "curl -fsSL https://rowsafe.sh/cli | sh" {
		t.Fatalf("another copy than the package's: %q", got)
	}
}
