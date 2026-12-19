package agent

import (
	"runtime"
	"testing"
)

func TestPlatformPathFor(t *testing.T) {
	env := map[string]string{"ProgramData": `D:\PD`, "ProgramFiles": `D:\PF\`}
	getenv := func(k string) string { return env[k] }
	for unix, want := range map[string]string{
		"/var/lib/rowsafe":                          `D:\PD\Rowsafe\state`,
		"/var/lib/rowsafe/drills":                   `D:\PD\Rowsafe\drills`,
		"/etc/rowsafe/pgbackrest":                   `D:\PD\Rowsafe\config\pgbackrest`,
		"/etc/rowsafe/restart-allowed":              `D:\PD\Rowsafe\config\restart-allowed`,
		"/var/log/rowsafe":                          `D:\PD\Rowsafe\logs`,
		"/opt/rowsafe":                              `D:\PF\Rowsafe`,
		"/run/rowsafe-pg-restart":                   `D:\PD\Rowsafe\run\rowsafe-pg-restart`,
		"/usr/bin/pgbackrest":                       `D:\PD\Rowsafe\unix\usr\bin\pgbackrest`,
		"/usr/local/lib/rowsafe/rowsafe-pg-restart": `D:\PD\Rowsafe\unix\usr\local\lib\rowsafe\rowsafe-pg-restart`,
		"/etc/rowsafeX":                             `D:\PD\Rowsafe\unix\etc\rowsafeX`,
	} {
		if got := platformPathFor("windows", getenv, unix); got != want {
			t.Errorf("%s: %s, want %s", unix, got, want)
		}
		if got := platformPathFor("linux", getenv, unix); got != unix {
			t.Errorf("linux changed %s to %s", unix, got)
		}
	}
	if got := platformPathFor("windows", func(string) string { return "" }, "/var/lib/rowsafe"); got != `C:\ProgramData\Rowsafe\state` {
		t.Errorf("without ProgramData: %s", got)
	}
	if got := platformPathFor("windows", func(string) string { return "" }, "/opt/rowsafe"); got != `C:\Program Files\Rowsafe` {
		t.Errorf("without ProgramFiles: %s", got)
	}
}

// Linux keeps its defaults, and the environment still overrides them.
func TestConfigDefaultsUnchanged(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux and macOS defaults")
	}
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.StateDir != "/var/lib/rowsafe" || cfg.ConfigDir != "/etc/rowsafe/pgbackrest" || cfg.InstallDir != "/opt/rowsafe" ||
		cfg.PGUser != "postgres" || cfg.PgBackRestBin != "/usr/bin/pgbackrest" || cfg.Pooler.AllowFile != "/etc/rowsafe/pooler-allowed" {
		t.Errorf("%+v", cfg)
	}
	t.Setenv("ROWSAFE_STATE_DIR", "/srv/rowsafe")
	if DefaultStateDir() != "/srv/rowsafe" {
		t.Error("ROWSAFE_STATE_DIR")
	}
}
