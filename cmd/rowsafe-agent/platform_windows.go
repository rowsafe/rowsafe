package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.org/x/term"

	"github.com/rowsafe/rowsafe/internal/agent"
	"github.com/rowsafe/rowsafe/internal/secretstore"
)

// Windows (preview): the agent is the Windows service RowsafeAgent, run
// as its virtual account NT SERVICE\RowsafeAgent. No service manager
// reads agent.env, so the agent does (%ProgramData%\Rowsafe\config\
// agent.env, ROWSAFE_* only), and takes its secrets from the secret store
// (DPAPI): the enrollment token until it has enrolled, and the password
// of its PostgreSQL role, which pgx and PostgreSQL's own programs read
// from PGPASSWORD in the agent's process (never a command line).

const (
	serviceName    = secretstore.ServiceName
	serviceManager = "the Windows service manager"
	// defaultSocketDir: PostgreSQL on Windows listens on TCP only.
	defaultSocketDir = "127.0.0.1"
	// exitRestart is the service's exit code when it stops to be started
	// again (an update): a failure to the service manager, whose recovery
	// actions start it again (SetRecoveryActionsOnNonCrashFailures).
	exitRestart = 1
	exitFailed  = 2
)

var defaultPGUser = agent.WindowsPGRole

// programData is %ProgramData%\Rowsafe.
func programData() string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "Rowsafe")
}

// windowsEnvFile is agent.env on Windows (ROWSAFE_ENV_FILE overrides it).
func windowsEnvFile() string {
	if p := os.Getenv("ROWSAFE_ENV_FILE"); p != "" {
		return p
	}
	return filepath.Join(programData(), "config", "agent.env")
}

// platformInit loads agent.env and the secrets into this process's
// environment, before the configuration is read.
func platformInit() {
	// The agent signs in to PostgreSQL as its own role with the password in
	// its secret store: libpq settings from the environment (an
	// administrator's prompt, or machine-wide variables the service
	// inherits) would point it elsewhere or send another role's password.
	for _, k := range libpqEnv {
		os.Unsetenv(k)
	}
	if data, err := os.ReadFile(windowsEnvFile()); err == nil {
		applyEnvFile(data, os.LookupEnv, os.Setenv)
	}
	state := agent.DefaultStateDir()
	_, err := os.Stat(filepath.Join(state, "agent.json"))
	enrolled := err == nil
	for name, env := range secretstore.EnvVars {
		if _, ok := os.LookupEnv(env); ok {
			continue
		}
		if name == secretstore.EnrollToken && enrolled {
			continue // used once: the agent has its own token now
		}
		if v, err := secretstore.Get(state, name); err == nil {
			os.Setenv(env, strings.TrimRight(string(v), "\r\n"))
		}
	}
}

// libpqEnv are the environment variables libpq and pgx read.
var libpqEnv = []string{"PGHOST", "PGHOSTADDR", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD", "PGPASSFILE",
	"PGSERVICE", "PGSERVICEFILE", "PGSSLMODE", "PGSSLCERT", "PGSSLKEY", "PGSSLROOTCERT", "PGSSLPASSWORD",
	"PGAPPNAME", "PGCONNECT_TIMEOUT", "PGOPTIONS", "PGTARGETSESSIONATTRS", "PGDATA"}

// windowsCommands are the commands the agent has on Windows.
var windowsCommands = []string{"run", "inspect", "setup", "selftest", "version", "key", "secret", "service",
	"postgres", "sql-shapes", "wal-get", "storage", "-h", "--help", "help"}

// platformCommand runs the Windows-only commands, the service itself, and
// refuses the commands that need Linux. ok is false for the rest.
func platformCommand(ctx context.Context, name string, args []string) (int, bool) {
	if !slices.Contains(windowsCommands, name) {
		fmt.Fprintf(os.Stderr, "rowsafe-agent %s isn't available on Windows yet (Rowsafe on Windows is a preview: monitoring, health fixes and Databases & users)\n", name)
		return 2, true
	}
	switch name {
	case "service":
		return serviceCmd(args), true
	case "secret":
		return secretCmd(args), true
	case "run":
		if isService, err := svc.IsWindowsService(); err == nil && isService {
			return runAsService(), true
		}
	}
	return 0, false
}

// logOutput is where the agent logs: a rotating file in the log folder
// (the service has no console), and the console too when there is one.
func logOutput(cfg agent.Config) io.Writer {
	f, err := openRotating(filepath.Join(cfg.LogDir, "agent.log"), 10<<20, 5)
	if err != nil {
		return os.Stderr
	}
	if isService, _ := svc.IsWindowsService(); isService {
		return f
	}
	return io.MultiWriter(os.Stderr, f)
}

// ---- the service

type agentService struct{ log *eventlog.Log }

func (s *agentService) event(kind string, msg string) {
	if s.log == nil {
		return
	}
	switch kind {
	case "error":
		_ = s.log.Error(3, msg)
	case "stop":
		_ = s.log.Info(2, msg)
	default:
		_ = s.log.Info(1, msg)
	}
}

func runAsService() int {
	s := &agentService{}
	if l, err := eventlog.Open(serviceName); err == nil {
		s.log = l
		defer l.Close()
	}
	if err := svc.Run(serviceName, s); err != nil {
		s.event("error", "the Rowsafe agent service couldn't run: "+err.Error())
		return exitFailed
	}
	return 0
}

// Execute is the service: the agent's run loop until the service manager
// stops it (or the machine shuts down).
func (s *agentService) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx) }()
	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	s.event("start", "The Rowsafe agent started (version "+agent.Version+").")
	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				cancel()
				// Running tasks get time to report (shutdownGrace in the
				// agent): tell the service manager the stop is progressing.
				tick := time.NewTicker(5 * time.Second)
				for cp := uint32(1); ; cp++ {
					changes <- svc.Status{State: svc.StopPending, CheckPoint: cp, WaitHint: 10000}
					select {
					case <-done:
						tick.Stop()
						s.event("stop", "The Rowsafe agent stopped.")
						return false, 0
					case <-tick.C:
					}
				}
			}
		case err := <-done:
			switch {
			case errors.Is(err, errRestart):
				s.event("stop", "The Rowsafe agent stops to start again ("+err.Error()+").")
				return true, exitRestart
			case err != nil:
				s.event("error", "The Rowsafe agent stopped: "+err.Error())
				return true, exitFailed
			}
			s.event("stop", "The Rowsafe agent stopped.")
			return false, 0
		}
	}
}

// ---- rowsafe-agent service ...

const serviceUsage = `rowsafe-agent service - the Rowsafe agent as a Windows service (as an administrator)

  rowsafe-agent service install     create (or update) the RowsafeAgent service: this binary,
                                    run as NT SERVICE\RowsafeAgent, started automatically
                                    (delayed) and again after a failure; creates the folders
                                    in %ProgramData%\Rowsafe, open only to SYSTEM,
                                    Administrators and the service
  rowsafe-agent service uninstall   stop and remove the service (files stay)
  rowsafe-agent service start|stop|status
`

func serviceCmd(args []string) int {
	if len(args) != 1 {
		fmt.Fprint(os.Stderr, serviceUsage)
		return 2
	}
	var err error
	switch args[0] {
	case "install":
		err = serviceInstall()
	case "uninstall":
		err = serviceUninstall()
	case "start":
		err = withService(func(s *mgr.Service) error { return s.Start() })
		if err == nil {
			err = waitState(svc.Running, time.Minute)
		}
	case "stop":
		err = serviceStop()
	case "status":
		var st string
		st, err = serviceStatus()
		if err == nil {
			fmt.Println(st)
		}
	case "-h", "--help", "help":
		fmt.Print(serviceUsage)
		return 0
	default:
		fmt.Fprint(os.Stderr, serviceUsage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", plainServiceError(err))
		return 1
	}
	return 0
}

func plainServiceError(err error) string {
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return "access denied: run this in a PowerShell opened as Administrator"
	}
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return "the RowsafeAgent service isn't installed (rowsafe-agent service install)"
	}
	return err.Error()
}

// agentDirs are the folders the service writes, open only to SYSTEM,
// Administrators and the service account.
func agentDirs(cfg agent.Config) []string {
	// Not the install folder (%ProgramFiles%\Rowsafe): it keeps Program
	// Files' own access list, so everyone can run rowsafe.exe and only
	// administrators change it.
	// %ProgramData%\Rowsafe first: what is created in it later (restored
	// copies, spools) inherits its access list.
	return []string{programData(), cfg.StateDir, filepath.Dir(cfg.ConfigDir), cfg.ConfigDir, cfg.LogDir, cfg.DrillDir}
}

func serviceInstall() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cfg, err := agent.ConfigFromEnv()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	conf := mgr.Config{
		DisplayName:      "Rowsafe agent",
		Description:      "Rowsafe protects this server's PostgreSQL: continuous backups, restore tests, monitoring and health fixes (https://rowsafe.sh).",
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
		ErrorControl:     mgr.ErrorNormal,
		ServiceStartName: `NT SERVICE\` + serviceName,
		SidType:          windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}
	s, err := m.OpenService(serviceName)
	if err == nil {
		cur, cerr := s.Config()
		if cerr != nil {
			s.Close()
			return cerr
		}
		conf.ServiceType = cur.ServiceType
		conf.BinaryPathName = syscall.EscapeArg(exe) + " run"
		if err := s.UpdateConfig(conf); err != nil {
			s.Close()
			return err
		}
		fmt.Println("Updated the RowsafeAgent service.")
	} else {
		s, err = m.CreateService(serviceName, exe, conf, "run")
		if err != nil {
			return err
		}
		fmt.Println("Created the RowsafeAgent service (runs as NT SERVICE\\RowsafeAgent).")
	}
	defer s.Close()
	// Started again after a failure, and after it exits to be started
	// again (self-update): 5 s, 30 s, then every 2 minutes; the count
	// resets after a day.
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 2 * time.Minute},
	}, uint32((24 * time.Hour).Seconds())); err != nil {
		return fmt.Errorf("setting the service's recovery actions: %w", err)
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("setting the service's recovery actions: %w", err)
	}
	if err := eventlog.InstallAsEventCreate(serviceName, eventlog.Error|eventlog.Warning|eventlog.Info); err != nil &&
		!strings.Contains(err.Error(), "exists") {
		fmt.Fprintln(os.Stderr, "note: the Windows Event Log source wasn't registered:", err)
	}
	for _, d := range agentDirs(cfg) {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := secretstore.Restrict(d); err != nil {
			return fmt.Errorf("limiting access to %s: %w", d, err)
		}
	}
	// agent.env, when it was written before the folders were limited (or
	// lives elsewhere, ROWSAFE_ENV_FILE): the same access list of its own.
	if _, err := os.Stat(windowsEnvFile()); err == nil {
		if err := secretstore.Restrict(windowsEnvFile()); err != nil {
			return fmt.Errorf("limiting access to %s: %w", windowsEnvFile(), err)
		}
	}
	fmt.Printf("Folders ready; %s.\n", secretstore.DescribeAccess())
	return nil
}

func withService(f func(*mgr.Service) error) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	return f(s)
}

func serviceStatus() (string, error) {
	var st svc.Status
	err := withService(func(s *mgr.Service) error {
		var err error
		st, err = s.Query()
		return err
	})
	if err != nil {
		return "", err
	}
	return stateName(st.State), nil
}

func stateName(s svc.State) string {
	switch s {
	case svc.Running:
		return "running"
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "starting"
	case svc.StopPending:
		return "stopping"
	}
	return fmt.Sprintf("state %d", s)
}

func waitState(want svc.State, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		var st svc.Status
		err := withService(func(s *mgr.Service) error {
			var err error
			st, err = s.Query()
			return err
		})
		if err != nil {
			return err
		}
		if st.State == want {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the service is %s after %s; see %s", stateName(st.State), timeout, filepath.Join(programData(), "logs", "agent.log"))
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func serviceStop() error {
	err := withService(func(s *mgr.Service) error {
		st, err := s.Query()
		if err != nil || st.State == svc.Stopped {
			return err
		}
		_, err = s.Control(svc.Stop)
		return err
	})
	if err != nil {
		return err
	}
	return waitState(svc.Stopped, 2*time.Minute)
}

func serviceUninstall() error {
	if err := serviceStop(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return err
	}
	err := withService(func(s *mgr.Service) error { return s.Delete() })
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		err = nil
	}
	_ = eventlog.Remove(serviceName)
	if err == nil {
		fmt.Println("Removed the RowsafeAgent service.")
	}
	return err
}

// ---- rowsafe-agent secret ...

const secretUsage = `rowsafe-agent secret - the agent's secrets on this server (as an administrator)

  rowsafe-agent secret set NAME [--prompt TEXT] [--confirm] [--min N]
                                            store NAME: typed (hidden) on a console, else one line
                                            of standard input (never an argument)
  rowsafe-agent secret generate repo-passphrase
                                            make and store a passphrase for the backups (40 letters
                                            and digits) and print it once, to keep
  rowsafe-agent secret delete NAME
  rowsafe-agent secret has NAME             exit 0 when NAME is set, 1 when not

NAME is enroll-token (the one-time rse_ token, until the agent has used it),
pg-password (the password of the agent's PostgreSQL role), repo-key and
repo-key-secret (the backup bucket's keys) or repo-passphrase (the backups'
encryption passphrase). Secrets are
sealed with Windows DPAPI for this machine; ` + "only SYSTEM, Administrators and NT SERVICE\\RowsafeAgent can read them." + `
`

func secretCmd(args []string) int {
	if len(args) < 2 {
		fmt.Fprint(os.Stderr, secretUsage)
		return 2
	}
	state := agent.DefaultStateDir()
	verb, name := args[0], args[1]
	fs := flag.NewFlagSet("secret "+verb, flag.ContinueOnError)
	prompt := fs.String("prompt", "", "set: what to ask for when typed (hidden)")
	twice := fs.Bool("confirm", false, "set: ask twice when typed")
	minLen := fs.Int("min", 1, "set: the shortest value accepted")
	if err := fs.Parse(args[2:]); err != nil || fs.NArg() > 0 {
		fmt.Fprint(os.Stderr, secretUsage)
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	switch verb {
	case "set":
		value, err := readSecretValue(*prompt, *twice, *minLen)
		if err == nil {
			err = secretstore.Set(state, name, value)
		}
		if err != nil {
			return fail(err)
		}
		return 0
	case "generate":
		// A passphrase for the backups (40 letters and digits): stored, then
		// printed once for the person to keep.
		if name != secretstore.RepoPassphrase {
			return fail(errors.New("only repo-passphrase can be generated"))
		}
		v, err := generatePassphrase(40)
		if err == nil {
			err = secretstore.Set(state, name, []byte(v))
		}
		if err != nil {
			return fail(err)
		}
		fmt.Println(v)
		return 0
	case "delete":
		if err := secretstore.Delete(state, name); err != nil {
			return fail(err)
		}
		return 0
	case "has":
		if _, err := secretstore.Get(state, name); err != nil {
			return 1
		}
		return 0
	}
	fmt.Fprint(os.Stderr, secretUsage)
	return 2
}

// readSecretValue reads a secret: typed (hidden, twice with confirm) on a
// console, else one line of standard input.
func readSecretValue(prompt string, twice bool, minLen int) ([]byte, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		v, err := readSecretStdin(os.Stdin)
		if err == nil && len(v) < minLen {
			err = fmt.Errorf("that is %d characters; use at least %d", len(v), minLen)
		}
		return v, err
	}
	if prompt == "" {
		prompt = "Value"
	}
	for range 5 {
		fmt.Fprintf(os.Stderr, "%s (hidden): ", prompt)
		a := readSecretLine()
		if len(a) < minLen {
			fmt.Fprintf(os.Stderr, "That is %d characters; use at least %d.\n", len(a), minLen)
			continue
		}
		if twice {
			fmt.Fprint(os.Stderr, "Type it again (hidden): ")
			if b := readSecretLine(); b != a {
				fmt.Fprintln(os.Stderr, "The two don't match. Try again.")
				continue
			}
		}
		return []byte(a), nil
	}
	return nil, errors.New("no value given")
}
