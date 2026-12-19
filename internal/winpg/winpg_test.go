package winpg

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeRegistry map[string]map[string]any

func (f fakeRegistry) SubKeys(path string) ([]string, error) {
	var out []string
	for k := range f {
		if rest, ok := strings.CutPrefix(k, path+`\`); ok && !strings.Contains(rest, `\`) {
			out = append(out, rest)
		}
	}
	return out, nil
}

func (f fakeRegistry) Values(path string) (map[string]any, error) {
	if v, ok := f[path]; ok {
		return v, nil
	}
	return map[string]any{}, nil
}

func TestFind(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "postgresql.conf"), []byte("#port = 5432\nport = 5434  # moved\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := fakeRegistry{
		Root + `\Installations\postgresql-x64-17`: {
			"Base Directory": `C:\Program Files\PostgreSQL\17`, "Data Directory": `C:\Program Files\PostgreSQL\17\data`,
			"Version": "17.2", "Service ID": "postgresql-x64-17", "Super User": "postgres", "Branding": "PostgreSQL 17",
		},
		Root + `\Services\postgresql-x64-17`: {"Port": uint64(5433), "Data Directory": `ignored`, "Database Superuser": "ignored"},
		// An older install without a version, port in postgresql.conf.
		Root + `\Installations\{B823632F-3B72-4514-8861-B961CE263224}`: {
			"Base Directory": `D:\PostgreSQL\9.6`, "Data Directory": dir, "Service ID": "postgresql-x64-9.6",
		},
		// A service another installer registered, no Installations entry.
		Root + `\Services\pgsql-custom`: {"Port": "6543", "Data Directory": `E:\pg`, "Database Superuser": "admin", "Product Version": "16.4"},
	}
	got, notes := Find(r)
	if len(got) != 3 || len(notes) != 0 {
		t.Fatalf("%d found, notes %v: %+v", len(got), notes, got)
	}
	pg17 := got[0]
	if pg17.Key != "postgresql-x64-17" || pg17.Port != 5433 || pg17.Major != 17 || pg17.Superuser != "postgres" ||
		pg17.DataDir != `C:\Program Files\PostgreSQL\17\data` || pg17.ServiceID != "postgresql-x64-17" {
		t.Errorf("17: %+v", pg17)
	}
	if b := pg17.Bin("pg_ctl"); b != `C:\Program Files\PostgreSQL\17\bin\pg_ctl.exe` {
		t.Errorf("bin: %s", b)
	}
	if h := pg17.HBAFile(); h != `C:\Program Files\PostgreSQL\17\data\pg_hba.conf` {
		t.Errorf("hba: %s", h)
	}
	old := got[1]
	if old.Port != 5434 || old.Major != 9 || old.Superuser != "postgres" {
		t.Errorf("old: %+v", old)
	}
	custom := got[2]
	if custom.ServiceID != "pgsql-custom" || custom.Port != 6543 || custom.Major != 16 || custom.Superuser != "admin" || custom.Bin("psql") != "" {
		t.Errorf("custom: %+v", custom)
	}
	for _, in := range got {
		if in.State != StateUnknown {
			t.Errorf("state %s", in.State)
		}
	}
}

func TestFindNothing(t *testing.T) {
	got, notes := Find(fakeRegistry{})
	if len(got) != 0 || len(notes) != 0 {
		t.Errorf("%v %v", got, notes)
	}
	got, notes = Find(fakeRegistry{Root + `\Installations\x`: {"Base Directory": `C:\PG\15`}})
	if len(got) != 1 || got[0].Port != 5432 || got[0].Major != 15 || len(notes) != 1 {
		t.Errorf("%+v %v", got, notes)
	}
}

func TestParsePort(t *testing.T) {
	for conf, want := range map[string]int{
		"":                                  0,
		"port = 5433":                       5433,
		"port=5433\n":                       5433,
		"  port = '6000' # comment":         6000,
		"#port = 5433":                      0,
		"port = 5433\nport = 5434":          5434,
		"sslport = 1\nport_x = 2":           0,
		"port = 99999":                      0,
		"listen_addresses = '*'\nport 5435": 5435,
	} {
		if got := ParsePort(bufio.NewScanner(strings.NewReader(conf))); got != want {
			t.Errorf("%q: %d, want %d", conf, got, want)
		}
	}
	if MajorOf("9.6.24") != 9 || MajorOf("17.2-1") != 17 || MajorOf("") != 0 {
		t.Error("MajorOf")
	}
}
