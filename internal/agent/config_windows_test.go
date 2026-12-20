package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The Windows defaults load: every path check takes a Windows path.
func TestConfigFromEnvWindowsDefaults(t *testing.T) {
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "ROWSAFE_") {
			t.Setenv(k, "")
			os.Unsetenv(k)
		}
	}
	c, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(c.StateDir, filepath.Join(os.Getenv("ProgramData"), "Rowsafe")) {
		t.Errorf("state %q", c.StateDir)
	}
	t.Setenv("ROWSAFE_URL", "npipe://rowsafe")
	t.Setenv("ROWSAFE_PG_BACKUP_METHOD", "stream")
	if _, err := ConfigFromEnv(); err != nil {
		t.Errorf("without an account: %v", err)
	}
}
