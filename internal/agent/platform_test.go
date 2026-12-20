package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/rowsafe/rowsafe/internal/pginspect"
	"github.com/rowsafe/rowsafe/internal/winpg"
	"github.com/rowsafe/rowsafe/protocol"
)

func onWindows(t *testing.T) {
	t.Helper()
	old := agentPlatform
	agentPlatform = "windows/amd64"
	t.Cleanup(func() { agentPlatform = old })
}

func TestPlatformRefusal(t *testing.T) {
	pg := &protocol.DatabaseSpec{ID: "db", Port: 5432, SocketDir: "127.0.0.1"}
	my := &protocol.DatabaseSpec{ID: "db", Engine: protocol.EngineMySQL, Port: 3306}
	if err := platformRefusal(&protocol.Task{Type: protocol.TaskBackup, Database: pg}); err != nil {
		t.Fatalf("Linux refused a backup: %v", err)
	}
	onWindows(t)
	for _, typ := range []string{protocol.TaskInspect, protocol.TaskAdopt, protocol.TaskCheck, protocol.TaskBackup, protocol.TaskDrill,
		protocol.TaskRestorePoint, protocol.TaskRewindCopy, protocol.TaskMaintenance, protocol.TaskDBAdmin} {
		if err := platformRefusal(&protocol.Task{Type: typ, Database: pg}); err != nil {
			t.Errorf("%s refused on Windows: %v", typ, err)
		}
		if err := platformRefusal(&protocol.Task{Type: typ, Database: my}); err == nil {
			t.Errorf("MySQL %s accepted on Windows", typ)
		}
		if err := platformRefusal(&protocol.Task{Type: typ}); err == nil {
			t.Errorf("%s without a database accepted on Windows", typ)
		}
	}
	for _, typ := range []string{protocol.TaskRestart, protocol.TaskRewindRows, protocol.TaskRewindInPlace, protocol.TaskPGUpdate, protocol.TaskUpgrade, protocol.TaskPooling,
		protocol.TaskSettings, protocol.TaskSecurityFix, protocol.TaskPermissions, protocol.TaskAgentContainerUpdate,
		protocol.TaskServerFirewall, protocol.TaskAutoSecurityUpdates, protocol.TaskFilesBackup, protocol.TaskStandbyCreate} {
		err := platformRefusal(&protocol.Task{Type: typ, Database: pg})
		if !errors.Is(err, errNotOnWindows) {
			t.Errorf("%s not refused on Windows: %v", typ, err)
		}
	}
	if !strings.Contains(errNotOnWindows.Error(), "Windows") {
		t.Error(errNotOnWindows)
	}
}

// runTask refuses before anything else runs.
func TestRunTaskRefusesOnWindows(t *testing.T) {
	onWindows(t)
	a := &Agent{}
	_, err := a.runTask(context.Background(), &protocol.Task{Type: protocol.TaskRestart, Database: &protocol.DatabaseSpec{ID: "db", Port: 5432}}, &taskLog{})
	if !errors.Is(err, errNotOnWindows) {
		t.Fatalf("got %v", err)
	}
	_, err = a.runTask(context.Background(), &protocol.Task{Type: protocol.TaskStandbyPrepare, Database: &protocol.DatabaseSpec{ID: "db", Port: 5432}}, &taskLog{})
	if !errors.Is(err, errNotOnWindows) {
		t.Fatalf("standby: got %v", err)
	}
}

// On Windows the clusters come from the registry and are reached over
// 127.0.0.1; other engines aren't looked for.
func TestSetupDiscoverWindows(t *testing.T) {
	onWindows(t)
	oldInst, oldSum := windowsInstallations, summarizeCluster
	defer func() { windowsInstallations, summarizeCluster = oldInst, oldSum }()
	windowsInstallations = func() ([]winpg.Installation, []string) {
		return []winpg.Installation{
			{ServiceID: "postgresql-x64-17", Version: "17.2", Port: 5432, State: winpg.StateRunning},
			{ServiceID: "postgresql-x64-16", Version: "16.6", Port: 5433, State: winpg.StateStopped},
			{ServiceID: "postgresql-x64-15", Version: "15.10", Port: 5434, State: winpg.StateUnknown},
		}, []string{"PostgreSQL ? (x): no data directory in the registry."}
	}
	var seen []string
	summarizeCluster = func(_ context.Context, tg pginspect.Target) (pginspect.Summary, error) {
		seen = append(seen, fmt.Sprintf("%s:%d %s", tg.SocketDir, tg.Port, tg.User))
		if tg.Port == 5434 {
			return pginspect.Summary{}, errors.New("password authentication failed for user \"rowsafe\"")
		}
		return pginspect.Summary{ServerVersion: "17.2", VersionNum: 170002, DataDirectory: `C:\Program Files\PostgreSQL\17\data`,
			Databases: []protocol.DatabaseSize{{Name: "postgres"}, {Name: "shop"}}}, nil
	}
	s, _, notes := testSetup(t, newFakeSetupAPI())
	s.cfg.PGUser = WindowsPGRole
	cs, err := s.Discover(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	WriteClusters(&out, cs)
	want := "5432\t127.0.0.1\t17\t-\tC:\\Program Files\\PostgreSQL\\17\\data\t0\tshop\tno\t-\tshop\t0 B\tpostgresql-x64-17\t-\tpostgresql\n"
	if out.String() != want {
		t.Errorf("discover:\n%q\nwant:\n%q", out.String(), want)
	}
	if strings.Join(seen, ",") != "127.0.0.1:5432 rowsafe,127.0.0.1:5434 rowsafe" {
		t.Errorf("connected to %v", seen)
	}
	for _, n := range []string{"no data directory", "port 5433 is not running", "port 5434: can't sign in as rowsafe"} {
		if !strings.Contains(notes.String(), n) {
			t.Errorf("notes lack %q:\n%s", n, notes)
		}
	}
}

func TestConfQuoteWindowsPath(t *testing.T) {
	if got := confQuote(`C:\ProgramData\Rowsafe\drills\task_1\socket`); got != `'C:\\ProgramData\\Rowsafe\\drills\\task_1\\socket'` {
		t.Errorf("%s", got)
	}
	if got := confQuote("it's"); got != "'it''s'" {
		t.Errorf("%s", got)
	}
}
