package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rowsafe/rowsafe/internal/pgstream"
	"github.com/rowsafe/rowsafe/internal/winpg"
)

func TestRotatingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "agent.log")
	r, err := openRotating(path, 20, 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"first line\n", "second line\n", "third line\n", "fourth line\n", "fifth line\n"} {
		if _, err := r.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	r.Close()
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	if got := read(path); got != "fifth line\n" {
		t.Errorf("current: %q", got)
	}
	if got := read(path + ".1"); got != "fourth line\n" {
		t.Errorf(".1: %q", got)
	}
	if got := read(path + ".2"); got != "third line\n" {
		t.Errorf(".2: %q", got)
	}
	if _, err := os.Stat(path + ".3"); err == nil {
		t.Error("kept more than 2 old files")
	}
	// Reopened, it appends.
	r, err = openRotating(path, 100, 2)
	if err != nil {
		t.Fatal(err)
	}
	r.Write([]byte("sixth\n"))
	r.Close()
	if got := read(path); !strings.HasPrefix(got, "fifth line\n") || !strings.HasSuffix(got, "sixth\n") {
		t.Errorf("append: %q", got)
	}
}

func TestParseAgentEnv(t *testing.T) {
	set := map[string]string{}
	pre := map[string]string{"ROWSAFE_URL": "https://already.example"}
	n := applyEnvFile([]byte("# comment\nROWSAFE_URL=https://api.example\nROWSAFE_STORAGE=rowsafe\nPGPASSWORD=nope\nPATH=x\nROWSAFE_LOG_DIR=\"C:\\\\x y\"\n"),
		func(k string) (string, bool) { v, ok := pre[k]; return v, ok },
		func(k, v string) error { set[k] = v; return nil })
	if n != 2 || set["ROWSAFE_STORAGE"] != "rowsafe" || set["ROWSAFE_LOG_DIR"] != `C:\\x y` {
		t.Errorf("%d %v", n, set)
	}
	if _, ok := set["ROWSAFE_URL"]; ok {
		t.Error("overrode the environment")
	}
	if _, ok := set["PGPASSWORD"]; ok {
		t.Error("took a non-Rowsafe variable")
	}
}

func TestReadSecretStdin(t *testing.T) {
	for in, want := range map[string]string{"s3cret\r\n": "s3cret", "s3cret": "s3cret", "a b\nignored\n": "a b"} {
		got, err := readSecretStdin(strings.NewReader(in))
		if err != nil || string(got) != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	if _, err := readSecretStdin(strings.NewReader("\r\n")); err == nil {
		t.Error("empty accepted")
	}
}

func TestGeneratePassphrase(t *testing.T) {
	a, err := generatePassphrase(40)
	b, _ := generatePassphrase(40)
	if err != nil || len(a) != 40 || a == b || strings.Trim(a, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") != "" {
		t.Errorf("%q %q %v", a, b, err)
	}
}

func TestSlotNameAgrees(t *testing.T) {
	if winpg.DefaultSlotName != pgstream.DefaultSlot {
		t.Errorf("the installer removes slot %q, backups use %q", winpg.DefaultSlotName, pgstream.DefaultSlot)
	}
}
