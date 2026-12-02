package pgbackrest

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGuardedArchiveCommand(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	if err := os.MkdirAll(filepath.Join(data, "pg_wal"), 0o700); err != nil {
		t.Fatal(err)
	}
	pushed := filepath.Join(dir, "pushed")
	bin := filepath.Join(dir, "pgbackrest")
	if err := os.WriteFile(bin, []byte(fmt.Sprintf("#!/bin/sh\necho x >>%s\n", pushed)), 0o755); err != nil {
		t.Fatal(err)
	}
	g := &Guard{HeldFile: filepath.Join(dir, "state", "machine-held"), SeenFile: filepath.Join(dir, "state", "machine-seen")}
	if err := os.MkdirAll(filepath.Dir(g.HeldFile), 0o700); err != nil {
		t.Fatal(err)
	}
	plain, err := ArchiveCommand(bin, "/etc/rowsafe/pgbackrest/app.conf", "app")
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := g.Guarded(plain)
	if err != nil {
		t.Fatal(err)
	}
	if !HasGuard(cmd) || HasGuard(plain) {
		t.Fatal("HasGuard is wrong")
	}
	pid := filepath.Join(data, "postmaster.pid")
	touch := func(p string, at time.Time) {
		t.Helper()
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
	pushes := func() int {
		b, _ := os.ReadFile(pushed)
		return len(b) / 2
	}
	now := time.Now()
	cases := []struct {
		name       string
		set        func()
		wantPushed bool
	}{
		{"the agent vouched after PostgreSQL started", func() {
			touch(pid, now.Add(-time.Minute))
			touch(g.SeenFile, now)
		}, true},
		{"held", func() {
			touch(g.HeldFile, now)
		}, false},
		{"held, long after the start", func() {
			touch(pid, now.Add(-time.Hour))
		}, false},
		{"just started, not vouched for since (a copy's first moments)", func() {
			os.Remove(g.HeldFile)
			touch(g.SeenFile, now.Add(-time.Hour))
			touch(pid, now)
		}, false},
		{"just started, no seen file at all", func() {
			os.Remove(g.SeenFile)
		}, false},
		{"started long ago and the agent never vouched (agent down): archiving goes on", func() {
			touch(pid, now.Add(-(GuardWaitMinutes+2)*time.Minute))
		}, true},
	}
	for _, c := range cases {
		c.set()
		before := pushes()
		err := runArchiveCommand(t, cmd, data, "000000010000000000000001")
		got := pushes() > before
		if got != c.wantPushed || (err == nil) != c.wantPushed {
			t.Fatalf("%s: pushed %v (err %v), want %v", c.name, got, err, c.wantPushed)
		}
	}

	// Rowsafe's own commands, guarded or not, are recognized; nothing else.
	second, err := SecondCopyArchiveCommand(bin, "/etc/rowsafe/pgbackrest/app.conf", "app", filepath.Join(dir, "queue"))
	if err != nil {
		t.Fatal(err)
	}
	guardedSecond, _ := g.Guarded(second)
	for _, c := range []string{plain, cmd, second, guardedSecond} {
		if !IsOwnArchiveCommand(c, bin, "/etc/rowsafe/pgbackrest/app.conf", "app") {
			t.Fatalf("IsOwnArchiveCommand doesn't recognize %q", c)
		}
	}
	for _, c := range []string{cmd + "; rm -rf /", "test ! -e /x && cp %p /mnt/%f", "rm -rf / && " + plain} {
		if IsOwnArchiveCommand(c, bin, "/etc/rowsafe/pgbackrest/app.conf", "app") {
			t.Fatalf("IsOwnArchiveCommand accepted %q", c)
		}
	}
	if _, err := (&Guard{HeldFile: "/tmp/x; rm -rf /", SeenFile: "/tmp/y"}).Guarded(plain); err == nil {
		t.Fatal("an unsafe guard path was accepted")
	}
}
