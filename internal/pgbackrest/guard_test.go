package pgbackrest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
	boot := filepath.Join(dir, "boot_id")
	stat := filepath.Join(dir, "stat")
	g := &Guard{HeldFile: filepath.Join(dir, "state", "machine-held"), SeenFile: filepath.Join(dir, "state", "machine-seen"),
		BootIDFile: boot, InitStatFile: stat}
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
	if !HasGuard(cmd) || HasGuard(plain) || strings.Contains(cmd, "'") {
		t.Fatalf("guarded command %q", cmd)
	}
	pid := filepath.Join(data, "postmaster.pid")
	write := func(p, content string, at time.Time) {
		t.Helper()
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
	// This boot: a machine's kernel and its process 1 (a container has one
	// of its own). The comm in parentheses has no space, as with init,
	// systemd, docker-init.
	setBoot := func(id, start string) {
		write(boot, id+"\n", time.Now())
		write(stat, "1 (init) S 0 1 1 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 "+start+" 1000 200 18446744073709551615\n", time.Now())
	}
	vouch := func() { write(g.SeenFile, g.BootKey(), time.Now()) }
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
		{"the agent vouched for this boot", func() {
			setBoot("b1", "42")
			write(pid, "", now.Add(-time.Minute))
			vouch()
		}, true},
		{"PostgreSQL restarted on the same boot: no wait", func() {
			write(pid, "", now)
		}, true},
		{"held", func() {
			write(g.HeldFile, "{}", now)
		}, false},
		{"held, long after the start", func() {
			write(pid, "", now.Add(-time.Hour))
		}, false},
		{"another boot (a copy's first moments): waits for its agent", func() {
			os.Remove(g.HeldFile)
			setBoot("b2", "42")
			write(pid, "", now)
		}, false},
		{"another container on the same kernel: waits for its agent", func() {
			setBoot("b1", "77")
		}, false},
		{"no seen file at all", func() {
			os.Remove(g.SeenFile)
		}, false},
		{"started long ago and the agent never vouched (agent down): archiving goes on", func() {
			write(pid, "", now.Add(-(GuardWaitMinutes+2)*time.Minute))
		}, true},
		{"the agent vouched for the new boot", func() {
			write(pid, "", now)
			vouch()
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
	if k := g.BootKey(); k != "b1/77" {
		t.Fatalf("BootKey %q", k)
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
