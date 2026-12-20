package pglocal

import "testing"

func TestConfigHasNoFallbacks(t *testing.T) {
	t.Setenv("PGHOST", "localhost") // the Windows default: TLS plus a plain fallback
	t.Setenv("PGSSLMODE", "prefer")
	cfg, err := Config(`C:\ProgramData\Rowsafe\drills\t\socket`, 55432, "rowsafe", "postgres")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Fallbacks) != 0 || cfg.TLSConfig != nil || cfg.Port != 55432 || cfg.User != "rowsafe" || cfg.Database != "postgres" {
		t.Errorf("%+v", cfg)
	}
}
