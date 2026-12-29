// Command rowsafe-agent runs on each database host as the postgres user.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/rowsafe/rowsafe/internal/agent"
	_ "github.com/rowsafe/rowsafe/internal/engine/mysql" // registers MySQL and MariaDB
	"github.com/rowsafe/rowsafe/internal/localcp"
	"github.com/rowsafe/rowsafe/internal/pginspect"
	"github.com/rowsafe/rowsafe/internal/repoput"
	"github.com/rowsafe/rowsafe/protocol"
	"github.com/rowsafe/rowsafe/release"
)

const usage = `rowsafe-agent - Rowsafe database host agent

Usage:
  rowsafe-agent run                         enroll if needed, then execute tasks
  rowsafe-agent inspect [--port 5432] [--socket-dir /var/run/postgresql]
                                            print what the agent sees (read-only)
  rowsafe-agent setup discover|plan|apply|wait|status ...
                                            turn on backups for this server's PostgreSQL
                                            (used by the installer; see setup --help)
  rowsafe-agent files discover|access|list|add ...
                                            the folders that go with a database
                                            (used by the installer; see files --help)
  rowsafe-agent postgres tune [--port 5432]
                                            Rowsafe's recommended settings for a new PostgreSQL
                                            (used by the installer; see postgres --help)
  rowsafe-agent mongodb status|login|initiate|save-uri ...
                                            MongoDB helpers for the installer (see mongodb --help)
  rowsafe-agent clickhouse status|login|save-login ...
                                            ClickHouse helpers for the installer (see clickhouse --help)
  rowsafe-agent redis status|login|save-login|download-backup ...
                                            Redis and Valkey helpers for the installer (see redis --help)
  rowsafe-agent opensearch status|login|save-login|hash|download-backup ...
                                            OpenSearch helpers for the installer (see opensearch --help)
  rowsafe-agent qdrant status|login|save-login|download-backup ...
                                            Qdrant helpers for the installer (see qdrant --help)
  rowsafe-agent meilisearch status|login|tls-front|download-backup ...
                                            Meilisearch helpers for the installer, its TLS front, and
                                            restores without Rowsafe (see meilisearch --help)
  rowsafe-agent sqlite find|status|restore ...
                                            SQLite helpers for the installer, and restores without
                                            Rowsafe (see sqlite --help)
  rowsafe-agent unseal < FILE > PLAIN       decrypt a file Rowsafe wrote to your bucket (MongoDB, ClickHouse, Redis, SQLite, Qdrant, Meilisearch)
  rowsafe-agent restore-mysql --engine mysql|mariadb --database NAME --dir DIR [--at TIME | --mark NAME]
                                            restore a MySQL/MariaDB database from your bucket into DIR
  rowsafe-agent key                         this server's key fingerprint: compare it with the one the Rowsafe
                                            dashboard shows before setting up a standby here
  rowsafe-agent permissions pair|owners|remove-owner FP|apply
                                            (root) passkeys that may change this server's permissions
                                            from the dashboard (see permissions --help)
  rowsafe-agent selftest                    check this binary can run here (used before self-update)
  rowsafe-agent storage test [--wait 60s] [--own-client]
                                            write, read back and delete a test file in the backup
                                            storage (Rowsafe Storage, your bucket or your SFTP server)
  rowsafe-agent health                      container health check (docker-sidecar mode)
  rowsafe-agent control-bridge [--socket PATH]
                                            (root) joins stdin/stdout to the agent's own control plane
                                            without an account: how the rowsafe CLI on another computer
                                            reaches this server over SSH (rowsafe add NAME ssh://HOST)
  rowsafe-agent version

Windows (preview; as an administrator):
  rowsafe-agent service install|uninstall|start|stop|status
                                            the RowsafeAgent Windows service
  rowsafe-agent secret set|delete|has NAME  the agent's secrets on this server (DPAPI); set reads
                                            standard input, never an argument

Runs as the postgres OS user. Configuration comes from the environment,
normally /etc/rowsafe/agent.env; see https://rowsafe.sh/docs/reference/agent-configuration. In Docker, see
https://rowsafe.sh/docs/guides/docker. On Windows it runs as the service
NT SERVICE\RowsafeAgent, with %ProgramData%\Rowsafe\config\agent.env.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if filepath.Base(os.Args[0]) == "rowsafe-permissions" { // root's copy (permissions.go)
		os.Exit(permissionsCmd(ctx, os.Args[1:]))
	}
	platformInit() // Windows: agent.env and the secret store (platform_windows.go)
	if code, ok := platformCommand(ctx, os.Args[1], os.Args[2:]); ok {
		os.Exit(code)
	}
	var err error
	switch os.Args[1] {
	case "run":
		if err = run(ctx); errors.Is(err, errRestart) {
			err = nil // the service manager starts the agent again
		}
	case "inspect":
		err = inspect(ctx, os.Args[2:])
	case "setup":
		os.Exit(setup(ctx, os.Args[2:]))
	case "files":
		os.Exit(filesCmd(ctx, os.Args[2:])) // files.go
	case "postgres": // PostgreSQL installer helpers (postgres.go)
		os.Exit(postgresCmd(ctx, os.Args[2:]))
	case "mongodb": // MongoDB installer helpers (mongodb.go)
		os.Exit(mongodbCmd(ctx, os.Args[2:]))
	case "clickhouse": // ClickHouse installer helpers (clickhouse.go)
		os.Exit(clickhouseCmd(ctx, os.Args[2:]))
	case "redis": // Redis and Valkey installer helpers (redis.go)
		os.Exit(redisCmd(ctx, os.Args[2:]))
	case "qdrant": // Qdrant installer helpers (qdrant.go)
		os.Exit(qdrantCmd(ctx, os.Args[2:]))
	case "meilisearch": // Meilisearch installer helpers and TLS front (meilisearch.go)
		os.Exit(meilisearchCmd(ctx, os.Args[2:]))
	case "sqlite": // SQLite installer helpers and restores (sqlite.go)
		os.Exit(sqliteCmd(ctx, os.Args[2:]))
	case "opensearch": // OpenSearch installer helpers (opensearch.go)
		os.Exit(opensearchCmd(ctx, os.Args[2:]))
	case "unseal":
		err = unseal()
	case "restore-mysql":
		err = restoreMySQL(ctx, os.Args[2:])
	case "key":
		err = keyCmd()
	case "permissions": // permissions.go
		os.Exit(permissionsCmd(ctx, os.Args[2:]))
	case "selftest":
		os.Exit(selftest(ctx))
	case "storage":
		err = storage(ctx, os.Args[2:])
	case "health":
		os.Exit(health())
	case "control-bridge": // the rowsafe CLI over SSH (internal/localcp/bridge.go)
		os.Exit(controlBridge(os.Args[2:]))
	case "sql-shapes": // internal: the index advisor's parser process
		os.Exit(sqlShapes())
	case "wal-get": // restore_command of Rowsafe's own PostgreSQL backups (walget.go)
		os.Exit(walGet(ctx, os.Args[2:]))
	case "version":
		fmt.Println(agent.Version)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	cfg, err := agent.ConfigFromEnv()
	if os.Geteuid() == 0 && sqliteContainer() {
		// The SQLite agent image shares an app's volume: when the app runs
		// as root, so must the agent to use its files (only in its own
		// container, never on the server).
	} else if os.Geteuid() == 0 {
		if err == nil && cfg.Sidecar() {
			return fmt.Errorf("refusing to run as root: run the agent container as the postgres user of the PostgreSQL image " +
				"(user: \"999:999\" for the Debian-based images, \"70:70\" for the Alpine ones; see https://rowsafe.sh/docs/guides/docker)")
		}
		return fmt.Errorf("refusing to run as root: run rowsafe-agent as the postgres user (see deploy/systemd/rowsafe-agent.service)")
	}
	if err != nil {
		return err
	}
	if err := cfg.ValidateRepo(); err != nil {
		return err
	}
	// A container that runs as a uid of its own gets a name for it before
	// anything is started (internal/agent/container_user.go).
	if err := agent.AdoptContainerUser(cfg); err != nil {
		return err
	}
	logger := slog.New(slog.NewJSONHandler(logOutput(cfg), nil)) // Windows: a log file too (platform_windows.go)
	logger.Info("rowsafe-agent starting", "version", agent.Version, "control_url", cfg.ControlURL, "mode", cfg.Mode, "platform", release.Platform())
	err = agent.New(cfg, logger).Run(ctx)
	if errors.Is(err, agent.ErrRestartForUpdate) {
		// Exit cleanly; systemd (Restart=always) starts the newly linked
		// version (Windows: the service's recovery actions start the new binary).
		logger.Info("exiting so " + serviceManager + " can start the new agent version")
		return fmt.Errorf("%w: a new agent version", errRestart)
	}
	if errors.Is(err, agent.ErrMachineHold) || errors.Is(err, agent.ErrMachineRelease) {
		// systemd (Restart=always) starts the agent again, held or not
		// (internal/agent/machine.go).
		logger.Info("exiting so "+serviceManager+" starts the agent again", "reason", err.Error())
		return fmt.Errorf("%w: %v", errRestart, err)
	}
	return err
}

// errRestart: run stopped so that the service manager starts the agent
// again (an update, a machine hold). Exit 0 under systemd (Restart=always);
// a failure for the Windows service manager, whose recovery actions start
// it again.
var errRestart = errors.New("restarting")

// otherEnginesOnly: this server has no PostgreSQL to back up (no server
// binaries), so pgBackRest isn't needed.
func otherEnginesOnly() bool {
	if os.Getenv("ROWSAFE_PG_BIN_DIR") != "" {
		return false
	}
	_, err := os.Stat("/usr/lib/postgresql")
	return err != nil
}

// sqliteContainer: the agent runs in a container with SQLite files to
// protect (ROWSAFE_SQLITE_PATHS), as the app's user.
func sqliteContainer() bool {
	if os.Getenv("ROWSAFE_SQLITE_PATHS") == "" {
		return false
	}
	_, err := os.Stat("/.dockerenv")
	return err == nil || os.Getenv("container") != ""
}

// selftest checks, from the new binary's point of view, everything it needs
// to take over: configuration, pgBackRest, the control plane and every local
// Postgres the running agent watches. It prints JSON and exits non-zero on
// any failure.
func selftest(ctx context.Context) int {
	res := agent.SelfTestResult{Version: agent.Version, Platform: release.Platform()}
	check := func(name string, err error) {
		if err != nil {
			res.Errors = append(res.Errors, name+": "+err.Error())
		} else {
			res.Checks = append(res.Checks, name)
		}
	}
	cfg, err := agent.ConfigFromEnv()
	check("config", err)
	if err == nil {
		check("repository settings", cfg.ValidateRepo())
		if cfg.SecondCopy() {
			check("second copy settings", cfg.Repo2.ValidateAs("ROWSAFE_REPO2_"))
		}
		// pgBackRest backs up PostgreSQL; a server with only other engines
		// (SQLite files, MongoDB, ClickHouse) runs without it, and so does
		// the Windows preview (no backups there yet).
		if _, err := os.Stat(cfg.PgBackRestBin); runtime.GOOS != "windows" && (err == nil || len(agent.WatchedTargets(cfg)) > 0 || !otherEnginesOnly()) {
			check("pgbackrest", exec.CommandContext(ctx, cfg.PgBackRestBin, "version").Run())
		}
		check("control plane", agent.CheckControlPlane(ctx, cfg))
		for _, t := range agent.WatchedTargets(cfg) {
			conn, err := t.Connect(ctx, "postgres")
			if err == nil {
				conn.Close(ctx)
			}
			check(fmt.Sprintf("postgres %s:%d", t.SocketDir, t.Port), err)
		}
	}
	res.OK = len(res.Errors) == 0
	json.NewEncoder(os.Stdout).Encode(res)
	if !res.OK {
		return 1
	}
	return 0
}

// health is the Docker HEALTHCHECK: the WAL spool pusher is running and no
// spool is stalled.
func health() int {
	cfg, err := agent.ConfigFromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, "unhealthy:", err)
		return 1
	}
	if !cfg.Sidecar() {
		fmt.Println("health checks are only kept in docker-sidecar mode")
		return 0
	}
	state, err := agent.CheckHealth(cfg, time.Now())
	if len(state) > 0 {
		fmt.Println(string(state))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "unhealthy:", err)
		return 1
	}
	return 0
}

func inspect(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ExitOnError)
	port := fs.Int("port", 5432, "Postgres port")
	socketDir := fs.String("socket-dir", defaultSocketDir, "Unix socket directory (Windows: 127.0.0.1)")
	user := fs.String("user", defaultPGUser, "database role")
	fs.Parse(args)
	res, err := pginspect.Inspect(ctx, pginspect.Target{SocketDir: *socketDir, Port: *port, User: *user})
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

// keyCmd prints the agent's key fingerprint (creating the key if needed):
// what a person compares with the dashboard before a primary seals its
// bucket settings to this server.
func keyCmd() error {
	cfg, err := agent.ConfigFromEnv()
	if err != nil {
		return err
	}
	fp, pub, err := agent.KeyFingerprint(cfg)
	if err != nil {
		return err
	}
	fmt.Printf("Fingerprint: %s\nPublic key:  %s\n", fp, pub)
	return nil
}

// storage runs `rowsafe-agent storage test` (and `storage put`, the
// installer's).
func storage(ctx context.Context, args []string) error {
	if len(args) == 2 && args[0] == "put" {
		return storagePut(ctx, args[1])
	}
	if len(args) == 0 || args[0] != "test" {
		return errors.New("usage: rowsafe-agent storage test [--wait 60s] [--own-client]")
	}
	fs := flag.NewFlagSet("storage test", flag.ContinueOnError)
	wait := fs.Duration("wait", 0, "Rowsafe Storage: how long to wait for the agent to enroll and get credentials")
	own := fs.Bool("own-client", false, "the engine backs up with its own tools: test with the agent's S3 client, not pgBackRest")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	cfg, err := agent.ConfigFromEnv()
	if err != nil {
		return err
	}
	// Rowsafe's own PostgreSQL backups (the stream method, Windows) use
	// the agent's S3 client too.
	return agent.StorageTest(ctx, cfg, os.Stdout, *wait, *own || cfg.PGBackupMethod == agent.PGBackupStream)
}

// storagePut is rowsafe-agent storage put NAME: stdin becomes NAME in the
// repository pgBackRest's environment (PGBACKREST_REPO1_*) describes, what
// `pgbackrest --no-config repo-put NAME` did before pgBackRest 2.60. The
// installer's storage test writes its test file with it.
func storagePut(ctx context.Context, name string) error {
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "..") {
		return errors.New("usage: rowsafe-agent storage put NAME (a file name in the repository) < file")
	}
	repo, err := repoput.FromEnv(os.Getenv)
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return repoput.Put(cctx, repo, name, data)
}

// controlBridge is rowsafe-agent control-bridge: the rowsafe CLI on
// another computer runs it over SSH to reach this server's control plane.
func controlBridge(args []string) int {
	fs := flag.NewFlagSet("control-bridge", flag.ContinueOnError)
	sock := fs.String("socket", protocol.LocalSocketPath, "the control plane's socket")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := localcp.Bridge(*sock, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "rowsafe:", err)
		return 1
	}
	return 0
}
