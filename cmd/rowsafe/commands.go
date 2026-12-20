package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rowsafe/rowsafe/client"
	"github.com/rowsafe/rowsafe/protocol"
)

// parse handles "NAME --flags" and "--flags NAME" orders.
func parse(fs *flag.FlagSet, args []string, wantName bool) (string, error) {
	acceptJSON(fs)
	var positional []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return "", flagError(err)
		}
		args = fs.Args()
		if len(args) > 0 {
			positional = append(positional, args[0])
			args = args[1:]
		}
	}
	if !wantName {
		if len(positional) > 0 {
			return "", usageErrorf("unexpected argument %q", positional[0])
		}
		return "", nil
	}
	if len(positional) != 1 {
		return "", newUsageError("expected exactly one database name")
	}
	return positional[0], nil
}

func hostsList(ctx context.Context, c *client.Client, args []string) error {
	if _, err := parse(flag.NewFlagSet("hosts list", flag.ContinueOnError), args, false); err != nil {
		return err
	}
	hosts, err := c.Hosts(ctx)
	if err != nil {
		return err
	}
	if jsonMode {
		return printJSON(orEmpty(hosts))
	}
	if len(hosts) == 0 {
		fmt.Println("No servers yet. Next: rowsafe hosts add root@SERVER   (installs Rowsafe there over SSH)")
		return nil
	}
	t := newTable("HOST", "LAST SEEN", "AGENT", "UPDATES", "PLATFORM", "ID")
	for _, h := range hosts {
		updates := h.UpdateChannel
		if h.PinnedVersion != "" {
			updates = "pinned to " + h.PinnedVersion
		}
		t.row(h.Hostname, ago(h.LastSeenAt), agentText(h), updates, orDash(h.Platform), h.ID)
	}
	t.flush()
	return nil
}

// agentText is a host's agent version, with its last update when that one
// didn't end on the version it runs (failed, rolled back or under way).
func agentText(h protocol.Host) string {
	v := orDash(h.AgentVersion)
	if r := h.LastUpdate; r != nil && !(r.State == protocol.UpdateConfirmed && r.ToVersion == h.AgentVersion) {
		v += " (" + updateText(r) + ")"
	}
	return v
}

// parseN is parse for commands with a fixed number of positional arguments.
func parseN(fs *flag.FlagSet, args []string, names ...string) ([]string, error) {
	acceptJSON(fs)
	var positional []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return nil, flagError(err)
		}
		args = fs.Args()
		if len(args) > 0 {
			positional = append(positional, args[0])
			args = args[1:]
		}
	}
	if len(positional) != len(names) {
		return nil, usageErrorf("expected %s", strings.Join(names, " "))
	}
	return positional, nil
}

func printHostPolicy(h protocol.Host) {
	pin := "none (follows its channel)"
	if h.PinnedVersion != "" {
		pin = h.PinnedVersion
	}
	fmt.Printf("%s: agent %s, channel %s, pinned to %s\n", h.Hostname, orDash(h.AgentVersion), h.UpdateChannel, pin)
}

func hostsPin(ctx context.Context, c *client.Client, args []string) error {
	pos, err := parseN(flag.NewFlagSet("hosts pin", flag.ContinueOnError), args, "HOST", "VERSION")
	if err != nil {
		return err
	}
	h, err := c.UpdateHost(ctx, pos[0], protocol.UpdateHostRequest{PinnedVersion: &pos[1]})
	if err != nil {
		return err
	}
	if jsonMode {
		return printJSON(h)
	}
	printHostPolicy(h)
	return nil
}

func hostsUnpin(ctx context.Context, c *client.Client, args []string) error {
	pos, err := parseN(flag.NewFlagSet("hosts unpin", flag.ContinueOnError), args, "HOST")
	if err != nil {
		return err
	}
	none := ""
	h, err := c.UpdateHost(ctx, pos[0], protocol.UpdateHostRequest{PinnedVersion: &none})
	if err != nil {
		return err
	}
	if jsonMode {
		return printJSON(h)
	}
	printHostPolicy(h)
	return nil
}

func hostsChannel(ctx context.Context, c *client.Client, args []string) error {
	pos, err := parseN(flag.NewFlagSet("hosts channel", flag.ContinueOnError), args, "HOST", "NAME")
	if err != nil {
		return err
	}
	h, err := c.UpdateHost(ctx, pos[0], protocol.UpdateHostRequest{UpdateChannel: &pos[1]})
	if err != nil {
		return err
	}
	if jsonMode {
		return printJSON(h)
	}
	printHostPolicy(h)
	return nil
}

// hostsPermissions: rowsafe hosts permissions HOST [--json]: what root
// allowed Rowsafe to do on the server. Root turns them on there (sudo
// rowsafe-allow NAME); a person turns one off in the dashboard.
func hostsPermissions(ctx context.Context, c *client.Client, args []string) error {
	fs := flag.NewFlagSet("hosts permissions", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	pos, err := parseN(fs, args, "HOST")
	if err != nil {
		return err
	}
	v, err := c.HostPermissions(ctx, pos[0])
	if err != nil {
		return apiErr(err)
	}
	if *asJSON {
		return printJSON(v)
	}
	fmt.Printf("What Rowsafe may do on %s, when a person clicks and confirms (root decides):\n\n", v.Hostname)
	t := newTable("PERMISSION", "STATE", "NOTE")
	for _, p := range v.Permissions {
		note := p.Reason
		if note == "" && p.Needs != "" {
			note = "needs " + p.Needs
		}
		t.row(p.Name, strings.ReplaceAll(p.State, "_", " "), orDash(note))
	}
	t.flush()
	switch {
	case v.Sidecar:
		fmt.Println("\nRowsafe runs in Docker here: these are set where its containers are defined.")
	case v.AllowCommand:
		fmt.Printf("\nTo allow one, as root on %s: sudo rowsafe-allow NAME\n", v.Hostname)
	}
	return nil
}

// hostsUpdate: rowsafe hosts update HOST [--version V] [--json]: offer the
// agent the newest release now, ahead of the staged rollout.
func hostsUpdate(ctx context.Context, c *client.Client, args []string) error {
	fs := flag.NewFlagSet("hosts update", flag.ContinueOnError)
	version := fs.String("version", "", "a specific release (default: the newest on the host's channel)")
	asJSON := fs.Bool("json", false, "print JSON")
	pos, err := parseN(fs, args, "HOST")
	if err != nil {
		return err
	}
	u, err := c.UpdateAgentNow(ctx, pos[0], *version)
	if err != nil {
		return apiErr(err)
	}
	if *asJSON {
		return printJSON(u)
	}
	switch {
	case u.Requested != "":
		how := "on its next heartbeat (within a minute)"
		if u.Container {
			how = "by replacing its container"
		}
		fmt.Printf("%s: the agent updates from %s to %s %s.\n", u.Hostname, orDash(u.Running), u.Requested, how)
	case !u.Behind:
		fmt.Printf("%s: the agent is up to date (%s).\n", u.Hostname, orDash(u.Running))
	default:
		fmt.Printf("%s: agent %s, %s.\n", u.Hostname, orDash(u.Running), orText(u.Status, "no update requested"))
	}
	return nil
}

func orgShow(ctx context.Context, c *client.Client, args []string) error {
	if _, err := parse(flag.NewFlagSet("org", flag.ContinueOnError), args, false); err != nil {
		return err
	}
	o, err := c.Org(ctx)
	if err != nil {
		return err
	}
	if jsonMode {
		return printJSON(o)
	}
	fmt.Printf("Organization: %s (%s)\n", o.Name, o.ID)
	fmt.Printf("Plan:         %s", o.Plan)
	if o.PlanPeriodEnd != nil {
		fmt.Printf(" (current period ends %s)", o.PlanPeriodEnd.Local().Format("2006-01-02"))
	}
	fmt.Println()
	fmt.Printf("Hosts:        %d of %d\n", o.Usage.Hosts, o.Limits.MaxHosts)
	fmt.Printf("Databases:    %d of %d\n", o.Usage.Databases, o.Limits.MaxDatabases)
	return nil
}

func apiKeysList(ctx context.Context, c *client.Client, args []string) error {
	if _, err := parse(flag.NewFlagSet("api-keys list", flag.ContinueOnError), args, false); err != nil {
		return err
	}
	keys, err := c.APIKeys(ctx)
	if err != nil {
		return err
	}
	if jsonMode {
		return printJSON(orEmpty(keys))
	}
	t := newTable("ID", "NAME", "ACCESS", "CREATED", "LAST USED")
	for _, k := range keys {
		access := "read-write"
		if k.ReadOnly {
			access = "read-only"
		}
		t.row(k.ID, k.Name, access, k.CreatedAt.Local().Format("2006-01-02 15:04"), ago(k.LastUsedAt))
	}
	t.flush()
	return nil
}

func apiKeysCreate(ctx context.Context, c *client.Client, args []string) error {
	fs := flag.NewFlagSet("api-keys create", flag.ContinueOnError)
	readOnly := fs.Bool("read-only", false, "the key can only read (GET requests)")
	pos, err := parseN(fs, args, "NAME")
	if err != nil {
		return err
	}
	k, err := c.CreateAPIKey(ctx, pos[0], *readOnly)
	if err != nil {
		return err
	}
	if jsonMode {
		return printJSON(k)
	}
	fmt.Printf("API key %q (%s):\n  %s\n\nThe key is shown once; store it now.\n", k.Name, k.ID, k.Key)
	return nil
}

func apiKeysRevoke(ctx context.Context, c *client.Client, args []string) error {
	pos, err := parseN(flag.NewFlagSet("api-keys revoke", flag.ContinueOnError), args, "ID")
	if err != nil {
		return err
	}
	if err := c.RevokeAPIKey(ctx, pos[0]); err != nil {
		return err
	}
	if jsonMode {
		return printJSON(map[string]string{"revoked": pos[0]})
	}
	fmt.Println("Revoked", pos[0])
	return nil
}

func hostsEnrollToken(ctx context.Context, c *client.Client, cfg config, args []string) error {
	fs := flag.NewFlagSet("enroll-token", flag.ContinueOnError)
	ttl := fs.Duration("ttl", time.Hour, "how long the token stays valid")
	if _, err := parse(fs, args, false); err != nil {
		return err
	}
	tok, err := c.CreateEnrollmentToken(ctx, *ttl)
	if err != nil {
		return err
	}
	if jsonMode {
		return printJSON(struct {
			protocol.EnrollmentToken
			InstallCommand string `json:"install_command"`
		}{tok, installCommand(cfg.URL, tok.Token)})
	}
	fmt.Printf("Enrollment token (single use, expires %s):\n  %s\n\n", tok.ExpiresAt.Local().Format(time.RFC1123), tok.Token)
	fmt.Printf("On the database server:\n  %s\n\n", installCommand(cfg.URL, tok.Token))
	fmt.Println("It installs the agent, sets up storage, finds PostgreSQL and shows the plan, then asks before turning")
	fmt.Println("on backups (and before restarting PostgreSQL, if that is needed). Nothing else to run here.")
	return nil
}

// installCommand is the one-liner that installs and enrolls an agent. It
// runs from a normal sudo-capable login (e.g. debian), not a root shell.
// ROWSAFE_URL is only needed for a control plane other than the default.
func installCommand(url, token string) string {
	env := ""
	if u := strings.TrimRight(url, "/"); u != "" && u != protocol.DefaultAPIURL {
		env = "ROWSAFE_URL=" + u + " "
	}
	return "curl -fsSL https://rowsafe.sh | sudo " + env + "sh -s " + token
}

func listCmd(ctx context.Context, c *client.Client, args []string) error {
	if _, err := parse(flag.NewFlagSet("ls", flag.ContinueOnError), args, false); err != nil {
		return err
	}
	dbs, err := c.Databases(ctx)
	if err != nil {
		return err
	}
	if jsonMode {
		return printJSON(orEmpty(dbs))
	}
	if len(dbs) == 0 {
		fmt.Println("No databases yet. Next: rowsafe hosts add root@SERVER   (installs Rowsafe there over SSH)")
		return nil
	}
	t := newTable("NAME", "STATUS", "LAST WAL ARCHIVED", "ENGINE", "SIZE", "HOST")
	for _, d := range dbs {
		engine, size := protocol.EngineDisplayName(d.Engine), "-"
		if d.Inspect != nil {
			engine += " " + d.Inspect.ServerVersion
			size = humanBytes(d.Inspect.TotalSizeBytes)
		}
		wal := "-"
		if d.Archiver != nil {
			wal = ago(d.Archiver.LastArchivedTime)
		}
		t.row(d.Name, strings.ReplaceAll(d.Status, "_", " "), wal, strings.TrimSpace(engine), size, d.Hostname)
	}
	t.flush()
	return nil
}

func showCmd(ctx context.Context, c *client.Client, args []string) error {
	name, err := dbArg(ctx, c, flag.NewFlagSet("show", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	d, err := c.Database(ctx, name)
	if err != nil {
		return err
	}
	if jsonMode {
		return printJSON(d)
	}
	// Status and what needs doing first, then backups, then the setup.
	fmt.Printf("Name:       %s (%s)\n", d.Name, d.ID)
	fmt.Printf("Status:     %s\n", statusText(d.Status))
	if in := d.Inspect; in != nil && len(in.PendingRestart) > 0 {
		fmt.Printf("Pending:    restart needed for %s\n", strings.Join(in.PendingRestart, ", "))
	}
	if backups, err := c.Backups(ctx, name, 1); err == nil && len(backups) > 0 {
		b := backups[0]
		fmt.Printf("Backup:     %s %s, %s\n", b.Type, b.Label, ago(&b.StoppedAt))
	}
	if drills, err := c.Drills(ctx, name, 1); err == nil && len(drills) > 0 {
		dr := drills[0]
		fmt.Printf("Proof:      restore test %s, %s\n", passFail(dr.Passed), ago(&dr.CreatedAt))
	}
	if a := d.Archiver; a != nil {
		fmt.Printf("WAL:        last archived %s, %d archived, %d failed", ago(a.LastArchivedTime), a.ArchivedCount, a.FailedCount)
		if a.LastFailedTime != nil {
			fmt.Printf(" (last failure %s)", ago(a.LastFailedTime))
		}
		fmt.Println()
		if a.Error != "" {
			fmt.Printf("            the agent can't read archiver stats right now: %s\n", firstLine(a.Error, 100))
		}
		switch a.BackupMethod {
		case protocol.BackupMethodStream:
			fmt.Println("Backups:    Rowsafe's own (base backups and WAL streamed by the agent)")
		case protocol.BackupMethodPgBackRest:
			fmt.Println("Backups:    pgBackRest")
		}
	}
	fmt.Printf("Host:       %s\n", d.Hostname)
	if in := d.Inspect; in != nil {
		fmt.Printf("%-11s %s, %s, data directory %s\n", protocol.EngineDisplayName(d.Engine)+":", in.ServerVersion, humanBytes(in.TotalSizeBytes), in.DataDirectory)
		if protocol.NormalizeEngine(d.Engine) == protocol.EnginePostgreSQL {
			fmt.Printf("Archiving:  archive_mode=%s archive_timeout=%ds\n", in.ArchiveMode, in.ArchiveTimeoutSeconds)
		}
	}
	fmt.Printf("Socket:     %s port %d\n", d.SocketDir, d.Port)
	fmt.Printf("Retention:  %d full backups\n", d.RetentionFull)
	fmt.Printf("Schedules:  full %q, diff %q, restore test %q (UTC)\n", d.ScheduleFull, d.ScheduleDiff, d.ScheduleDrill)
	if d.CanRestart {
		fmt.Println("Restart:    allowed from Rowsafe (rowsafe restart)")
	} else {
		if d.Archiver != nil && d.Archiver.Mode == "docker-sidecar" {
			fmt.Println("Restart:    not allowed from Rowsafe (Docker: add the container control service)")
		} else {
			fmt.Println("Restart:    not allowed from Rowsafe on this server (allowed at install time)")
		}
	}
	return nil
}

func adoptCmd(ctx context.Context, c *client.Client, args []string) error {
	fs := flag.NewFlagSet("adopt", flag.ContinueOnError)
	host := fs.String("host", "", "host ID or hostname (see `rowsafe hosts list`); optional with a single host")
	port := fs.Int("port", 5432, "the database's port (PostgreSQL 5432; other engines default to their own)")
	socketDir := fs.String("socket-dir", "/var/run/postgresql", "Unix socket directory")
	retention := fs.Int("retention-full", 2, "full backups to keep (PostgreSQL's weekly fulls: 2 = about 2 weeks of PITR; other engines default to their own)")
	noWait := fs.Bool("no-wait", false, "don't wait for the plan")
	engine := fs.String("engine", "", "database engine: "+adoptEngineList())
	path := fs.String("path", "", "SQLite: the database file's absolute path on the host (in Docker, inside the agent's container)")
	name, err := parse(fs, args, true)
	if err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	adoptDefaults(*engine, set, port, socketDir, retention)
	if *host, err = resolveHost(ctx, c, *host); err != nil {
		return err
	}
	if protocol.NormalizeEngine(*engine) == protocol.EngineSQLite {
		// A SQLite database is a file: its path, no port, the control
		// plane's daily full backups.
		if !protocol.SQLitePath(*path) {
			return newUsageError("--path is required for SQLite: the database file's absolute path, e.g. /srv/app/db/production.sqlite3")
		}
		*port, *socketDir = 0, *path
	} else if *path != "" {
		return newUsageError("--path is for SQLite databases (--engine sqlite)")
	}
	resp, err := c.CreateDatabase(ctx, protocol.CreateDatabaseRequest{
		HostID: *host, Name: name, Port: *port, SocketDir: *socketDir, RetentionFull: *retention, Engine: *engine,
	})
	if err != nil {
		return err
	}
	fmt.Printf("Registered %s (%s). Planning...\n\n", resp.Database.Name, resp.Database.ID)
	if *noWait {
		fmt.Printf("Task %s queued. Check it with `rowsafe task %s`.\n", resp.Task.ID, resp.Task.ID)
		return nil
	}
	return waitAndReport(ctx, c, resp.Task.ID, name)
}

// adoptEngineList is --engine's list for help, from protocol.Engines so a
// new engine shows up by itself: "postgresql (default), mysql, ... or
// sqlite".
func adoptEngineList() string {
	names := make([]string, 0, len(protocol.Engines))
	for _, e := range protocol.Engines {
		if e == protocol.EnginePostgreSQL {
			e += " (default)"
		}
		names = append(names, e)
	}
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " or " + names[len(names)-1]
}

// adoptDefaults replaces rowsafe adopt's PostgreSQL defaults (port 5432,
// its socket directory, 2 weekly fulls) for another engine, leaving the
// flags set on the command line (set) alone. MySQL and MariaDB get port
// 3306 and their socket; SQLite has a path instead (adoptCmd); every other
// engine (MongoDB, ClickHouse, Redis, Valkey, OpenSearch, Qdrant and any
// added later) is TCP on 127.0.0.1, and 0 lets the control plane fill in
// its own port and backup schedule.
func adoptDefaults(engine string, set map[string]bool, port *int, socketDir *string, retention *int) {
	switch e := protocol.NormalizeEngine(engine); e {
	case protocol.EnginePostgreSQL:
	case protocol.EngineMySQL, protocol.EngineMariaDB:
		if !set["port"] {
			*port = 3306
		}
		if !set["socket-dir"] {
			*socketDir = "/var/run/mysqld/mysqld.sock"
			if e == protocol.EngineMariaDB {
				*socketDir = "/run/mysqld/mysqld.sock" // the mariadb images' own path
			}
		}
	default:
		if !set["socket-dir"] {
			*socketDir = ""
		}
		if !set["port"] {
			*port = 0
		}
		if !set["retention-full"] {
			*retention = 0
		}
	}
}

func planCmd(ctx context.Context, c *client.Client, args []string) error {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	name, err := dbArg(ctx, c, fs, args)
	if err != nil {
		return err
	}
	t, err := c.CreateTask(ctx, name, protocol.TaskAdopt, protocol.AdoptParams{Apply: false})
	if err != nil {
		return err
	}
	return waitAndReport(ctx, c, t.ID, name)
}

func applyCmd(ctx context.Context, c *client.Client, args []string) error {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	force := fs.Bool("force", false, "replace an existing archive_command or archive_library")
	yes := fs.Bool("yes", false, "don't ask for confirmation")
	name, err := dbArg(ctx, c, fs, args)
	if err != nil {
		return err
	}
	d, err := c.Database(ctx, name)
	if err != nil {
		return err
	}
	if !*yes {
		fmt.Printf("This changes PostgreSQL settings on %s (%s) with ALTER SYSTEM and reloads it.\n", d.Hostname, d.Name)
		fmt.Println("It never restarts PostgreSQL. Review the plan first with `rowsafe plan`.")
		if err := confirmChange(false, "Apply?"); err != nil {
			return err
		}
	}
	t, err := c.CreateTask(ctx, name, protocol.TaskAdopt, protocol.AdoptParams{Apply: true, Force: *force})
	if err != nil {
		return err
	}
	return waitAndReport(ctx, c, t.ID, name)
}

func verifyCmd(ctx context.Context, c *client.Client, args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	name, err := dbArg(ctx, c, fs, args)
	if err != nil {
		return err
	}
	t, err := c.CreateTask(ctx, name, protocol.TaskCheck, nil)
	var ae *client.APIError
	if errors.As(err, &ae) && ae.Status == http.StatusConflict {
		// Usually Rowsafe's own check after a restart: wait for that one.
		open, lerr := c.AllTasks(ctx, client.TaskQuery{Database: name, Type: protocol.TaskCheck, Limit: 10})
		if lerr == nil {
			for _, o := range open {
				if o.Status == protocol.StatusQueued || o.Status == protocol.StatusRunning {
					fmt.Fprintf(os.Stderr, "Rowsafe is already checking %s (task %s); waiting for it.\n", name, o.ID)
					return waitAndReport(ctx, c, o.ID, name)
				}
			}
		}
	}
	if err != nil {
		return err
	}
	return waitAndReport(ctx, c, t.ID, name)
}

// restartCmd is rowsafe restart: restart a database's server (PostgreSQL,
// MySQL, ...) when a person asks. The agent does it only on servers where
// root allowed it at install time; Rowsafe never restarts it on its own.
func restartCmd(ctx context.Context, c *client.Client, args []string) error {
	fs := flag.NewFlagSet("restart", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "don't ask for confirmation")
	at := fs.String("at", "", `restart later: "2026-10-20 03:00" (your time zone), "03:00" (the next one), "in 2h", RFC 3339, or "window" (the server's maintenance window)`)
	cancel := fs.Bool("cancel", false, "cancel the scheduled restart")
	name, err := dbArg(ctx, c, fs, args)
	if err != nil {
		return err
	}
	if *cancel {
		if *at != "" {
			return newUsageError("pass --at or --cancel, not both")
		}
		return restartCancel(ctx, c, name)
	}
	d, err := c.Database(ctx, name)
	if err != nil {
		return err
	}
	if !d.CanRestart {
		return errors.New(restartNotAllowed(d))
	}
	if *at != "" {
		return restartLater(ctx, c, d, *at, *yes)
	}
	engine := protocol.EngineDisplayName(d.Engine)
	fmt.Printf("Database %s on %s (%s)\n", d.Name, d.Hostname, statusText(d.Status))
	fmt.Println(engine + " restarts: it takes a few seconds; open connections are dropped and apps reconnect.")
	if err := confirmChange(*yes, "Restart "+engine+" on "+d.Hostname+" now?"); err != nil {
		return err
	}
	t, err := c.CreateTask(ctx, d.Name, protocol.TaskRestart, map[string]string{"confirm": d.Name})
	var ae *client.APIError
	if errors.As(err, &ae) {
		switch ae.Status {
		case http.StatusForbidden:
			return errors.New(restartNotAllowed(d))
		case http.StatusConflict:
			return fmt.Errorf("not restarted: the agent on %s is offline, or a restart is already running (%s)", d.Hostname, ae.Msg)
		case http.StatusTooManyRequests:
			wait := "a moment"
			if ae.RetryAfter > 0 {
				wait = fmt.Sprintf("%d seconds", int(ae.RetryAfter.Seconds()))
			}
			return fmt.Errorf("not restarted: %s on %s was restarted in the last 2 minutes; try again in %s", engine, d.Hostname, wait)
		}
	}
	if err != nil {
		return err
	}
	if err := waitAndReport(ctx, c, t.ID, d.Name); err != nil {
		return err
	}
	if d.Status == protocol.DBAwaitingRestart {
		fmt.Printf("\nRowsafe now checks the backups by itself and starts them; follow it with `rowsafe status %s`.\n", d.Name)
	}
	return nil
}

// restartLater schedules a restart of d at the time --at names.
func restartLater(ctx context.Context, c *client.Client, d protocol.Database, at string, yes bool) error {
	when, err := parseRestartAt(at)
	if err != nil {
		return err
	}
	engine := protocol.EngineDisplayName(d.Engine)
	whenText := "in the server's next maintenance window"
	if when != protocol.RestartAtWindow {
		t, _ := time.Parse(time.RFC3339, when)
		whenText = "at " + describeTime(t)
	}
	fmt.Printf("Database %s on %s (%s)\n", d.Name, d.Hostname, statusText(d.Status))
	fmt.Printf("%s restarts %s: it takes a few seconds; open connections are dropped and apps reconnect.\n", engine, whenText)
	fmt.Println("Your team's email recipients hear about it now, an hour before, and after.")
	if err := confirmChange(yes, "Schedule the restart of "+engine+" on "+d.Hostname+" "+whenText+"?"); err != nil {
		return err
	}
	x, err := c.ScheduleRestart(ctx, d.Name, d.Name, when)
	var ae *client.APIError
	if errors.As(err, &ae) {
		switch ae.Status {
		case http.StatusForbidden:
			if strings.Contains(ae.Msg, "admins and owners") {
				return fmt.Errorf("not scheduled: %s", ae.Msg)
			}
			return errors.New(strings.Replace(restartNotAllowed(d), "not restarted", "not scheduled", 1))
		case http.StatusConflict:
			if strings.Contains(ae.Msg, "already scheduled") {
				return fmt.Errorf("not scheduled: a restart of %s is already scheduled. Cancel it first with `rowsafe restart %s --cancel`, then pick another time", d.Name, d.Name)
			}
			return fmt.Errorf("not scheduled: %s", ae.Msg)
		case http.StatusBadRequest:
			return fmt.Errorf("not scheduled: %s", ae.Msg)
		}
	}
	if err != nil {
		return err
	}
	if jsonMode {
		return printJSON(x)
	}
	fmt.Printf("Scheduled: %s restarts at %s. Cancel it with `rowsafe restart %s --cancel`.\n", engine, describeTime(x.At), d.Name)
	return nil
}

// restartCancel cancels name's scheduled restart.
func restartCancel(ctx context.Context, c *client.Client, name string) error {
	x, err := c.CancelScheduledRestart(ctx, name)
	var ae *client.APIError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound && strings.Contains(ae.Msg, "scheduled") {
		return fmt.Errorf("no restart of %s is scheduled; nothing to cancel", name)
	}
	if err != nil {
		return err
	}
	if jsonMode {
		return printJSON(x)
	}
	fmt.Printf("Cancelled the restart of %s planned for %s.\n", name, describeTime(x.At))
	return nil
}

// parseRestartAt reads --at for a restart: "window", "in 2h" (or "2h"),
// "03:00" (the next 03:00), "2026-10-20 03:00" in the local time zone, or
// RFC 3339. It returns params.at: "window" or an RFC 3339 time in UTC.
func parseRestartAt(s string) (string, error) {
	s = strings.TrimSpace(s)
	lower := strings.ToLower(s)
	if lower == protocol.RestartAtWindow {
		return protocol.RestartAtWindow, nil
	}
	n := now()
	var t time.Time
	if d, ok := restartIn(lower); ok {
		if d <= 0 {
			return "", usageErrorf("--at %q: pick a time in the future", s)
		}
		t = n.Add(d)
	} else if strings.HasSuffix(lower, " ago") {
		return "", usageErrorf("--at %q: pick a time in the future", s)
	} else {
		pt, err := parseRewindTime(s)
		if err != nil {
			return "", usageErrorf(`--at: can't read %q: use e.g. "2026-10-20 03:00" (your time zone), "03:00" (the next one), "in 2h", 2026-10-20T01:00:00Z or "window"`, s)
		}
		t = pt
		// "03:00" means the next 03:00.
		if _, err := time.ParseInLocation("15:04", s, time.Local); err == nil && !t.After(n) {
			t = t.AddDate(0, 0, 1)
		} else if _, err := time.ParseInLocation("15:04:05", s, time.Local); err == nil && !t.After(n) {
			t = t.AddDate(0, 0, 1)
		}
	}
	switch {
	case !t.After(n):
		return "", usageErrorf("--at: %s is in the past; pick a time in the future", describeTime(t))
	case t.After(n.Add(30 * 24 * time.Hour)):
		return "", usageErrorf("--at: a restart can be scheduled at most 30 days ahead (%s is further)", describeTime(t))
	}
	return t.UTC().Format(time.RFC3339), nil
}

var restartDaysRE = regexp.MustCompile(`^(\d+(?:\.\d+)?)d$`)

// restartIn reads "in 2h", "90m", "1h30m" or "2d".
func restartIn(s string) (time.Duration, bool) {
	s = strings.ReplaceAll(strings.TrimPrefix(s, "in "), " ", "")
	if m := restartDaysRE.FindStringSubmatch(s); m != nil {
		days, _ := strconv.ParseFloat(m[1], 64)
		return time.Duration(days * float64(24*time.Hour)), true
	}
	d, err := time.ParseDuration(s)
	return d, err == nil
}

// restartNotAllowed explains why Rowsafe can't restart d's database.
func restartNotAllowed(d protocol.Database) string {
	engine := protocol.EngineDisplayName(d.Engine)
	service, unit := engineServiceNames(d.Engine)
	if !protocol.EngineHas(d.Engine, protocol.FeatureRestart) {
		return fmt.Sprintf("not restarted: Rowsafe can't restart %s yet. Restart it yourself on %s.", engine, d.Hostname)
	}
	if d.Archiver != nil && d.Archiver.Mode == "docker-sidecar" {
		return fmt.Sprintf("not restarted: Rowsafe can't restart %s's container on %s yet.\n"+
			"Either restart it yourself: docker compose restart %s (your %s service's name)\n"+
			"or allow it: add the container control service to your compose file; the database's Settings in the dashboard show the lines "+
			"(https://rowsafe.sh/docs/guides/docker#let-rowsafe-restart-the-container).", engine, d.Hostname, service, engine)
	}
	return fmt.Sprintf("not restarted: %s doesn't allow restarts from Rowsafe (only root can allow it, at install time).\n"+
		"Either restart %s yourself, on %s:\n  sudo systemctl restart %s\n"+
		"or allow it: run sudo rowsafe-allow restart on %s (an older Rowsafe: re-run the install command there with --allow-restart).", d.Hostname, engine, d.Hostname, unit, d.Hostname)
}

// engineServiceNames are an engine's usual compose service and systemd
// unit names, for messages.
func engineServiceNames(engine string) (service, unit string) {
	switch protocol.NormalizeEngine(engine) {
	case protocol.EngineMySQL:
		return "mysql", "mysql"
	case protocol.EngineMariaDB:
		return "mariadb", "mariadb"
	case protocol.EngineMongoDB:
		return "mongo", "mongod"
	case protocol.EngineClickHouse:
		return "clickhouse", "clickhouse-server"
	case protocol.EngineRedis:
		return "redis", "redis-server"
	case protocol.EngineValkey:
		return "valkey", "valkey-server"
	case protocol.EngineOpenSearch:
		return "opensearch", "opensearch"
	case protocol.EngineQdrant:
		return "qdrant", "qdrant"
	case protocol.EngineMeilisearch:
		return "meilisearch", "meilisearch"
	}
	return "postgres", "postgresql"
}

func backupCmd(ctx context.Context, c *client.Client, args []string) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	typ := fs.String("type", "full", "full, diff or incr")
	second := fs.Bool("second-copy", false, "a full backup to the second copy (rowsafe secondcopy)")
	noWait := fs.Bool("no-wait", false, "return once queued")
	name, err := dbArg(ctx, c, fs, args)
	if err != nil {
		return err
	}
	params := protocol.BackupParams{Type: *typ}
	if *second {
		params.Repo = protocol.RepoSecond
	}
	t, err := c.CreateTask(ctx, name, protocol.TaskBackup, params)
	if err != nil {
		return err
	}
	if *noWait {
		if jsonMode {
			return printJSON(t)
		}
		fmt.Println("Queued", t.ID)
		return nil
	}
	return waitAndReport(ctx, c, t.ID, name)
}

func backupsCmd(ctx context.Context, c *client.Client, args []string) error {
	fs := flag.NewFlagSet("backups", flag.ContinueOnError)
	second := fs.Bool("second-copy", false, "the backups in the second copy")
	name, err := dbArg(ctx, c, fs, args)
	if err != nil {
		return err
	}
	var backups []protocol.Backup
	switch {
	case *second && !onServer:
		return errors.New("the second copy's backups: rowsafe storage " + name + " lists them")
	case *second:
		backups, err = c.SecondCopyBackups(ctx, name, 50)
	default:
		backups, err = c.Backups(ctx, name, 50)
	}
	if err != nil {
		return err
	}
	if jsonMode {
		return printJSON(orEmpty(backups))
	}
	if len(backups) == 0 {
		fmt.Printf("No backups of %s yet. Back up now: rowsafe backup %s\n", name, name)
		return nil
	}
	t := newTable("FINISHED", "TYPE", "DB SIZE", "STORED", "DURATION", "LABEL")
	for _, b := range backups {
		t.row(b.StoppedAt.Local().Format("2006-01-02 15:04"), b.Type, humanBytes(b.SizeBytes), humanBytes(b.RepoSizeBytes),
			b.StoppedAt.Sub(b.StartedAt).Round(time.Second).String(), b.Label)
	}
	t.flush()
	return nil
}

func proofCmd(ctx context.Context, c *client.Client, args []string) error {
	if fromBucket(args) { // another server's backups, from the bucket (restore_bucket.go)
		return proofFromBucketCmd(ctx, c, args)
	}
	fs := flag.NewFlagSet("proof", flag.ContinueOnError)
	second := fs.Bool("second-copy", false, "restore the latest backup in the second copy")
	noWait := fs.Bool("no-wait", false, "return once queued")
	name, err := dbArg(ctx, c, fs, args)
	if err != nil {
		return err
	}
	var params any
	if *second {
		params = protocol.DrillParams{Repo: protocol.RepoSecond}
	}
	t, err := c.CreateTask(ctx, name, protocol.TaskDrill, params)
	if err != nil {
		// One is already on its way (the first one after the first backup,
		// or the weekly one): wait for that one instead.
		if !*noWait && !*second {
			if id := openDrill(ctx, c, name, err); id != "" {
				fmt.Fprintf(os.Stderr, "A restore test of %s is already queued or running; waiting for it.\n", name)
				return waitAndReport(ctx, c, id, name)
			}
		}
		return err
	}
	if *noWait {
		if jsonMode {
			return printJSON(t)
		}
		fmt.Printf("Queued the restore test of %s (task %s). See the result with `rowsafe proofs %s`.\n", name, t.ID, name)
		return nil
	}
	return waitAndReport(ctx, c, t.ID, name)
}

// openTaskRE finds the task in "A drill task is already queued or running
// for NAME (task_...)" (the local control plane names it).
var openTaskRE = regexp.MustCompile(`already queued or running.*\((task_[A-Za-z0-9]+)\)`)

// openDrill is the restore test already queued or running for name when
// creating one failed with err because of it, or "". The local control
// plane names the task in its message; the hosted one only says there is
// one ("a drill task is already queued or running for NAME", 409), so it
// is looked up in the database's tasks.
func openDrill(ctx context.Context, c *client.Client, name string, err error) string {
	if m := openTaskRE.FindStringSubmatch(err.Error()); m != nil {
		return m[1]
	}
	var ae *client.APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusConflict || !strings.Contains(strings.ToLower(ae.Msg), "already queued or running") {
		return ""
	}
	tasks, lerr := c.Tasks(ctx, name, 20)
	if lerr != nil {
		return ""
	}
	// Newest first: the open one is near the top. A running one wins over
	// one queued behind it, and a restore test of the second copy
	// (rowsafe proof --second-copy) is a different test.
	id := ""
	for _, t := range tasks {
		if t.Type != protocol.TaskDrill || (t.Status != protocol.StatusQueued && t.Status != protocol.StatusRunning) {
			continue
		}
		var p protocol.DrillParams
		if len(t.Params) > 0 && json.Unmarshal(t.Params, &p) == nil && p.Repo == protocol.RepoSecond {
			continue
		}
		if t.Status == protocol.StatusRunning {
			return t.ID
		}
		if id == "" {
			id = t.ID
		}
	}
	return id
}

func proofsCmd(ctx context.Context, c *client.Client, args []string) error {
	name, err := dbArg(ctx, c, flag.NewFlagSet("proofs", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	drills, err := c.Drills(ctx, name, 20)
	if err != nil {
		return err
	}
	if jsonMode {
		return printJSON(orEmpty(drills))
	}
	if len(drills) == 0 {
		fmt.Printf("No restore tests of %s yet. Run one now: rowsafe proof %s\n", name, name)
		return nil
	}
	t := newTable("RESULT", "WHEN", "BACKUP", "RECOVERED TO", "DURATION", "DATABASES")
	for _, d := range drills {
		recovered := "-"
		if d.Result.RecoveredTo != nil {
			recovered = d.Result.RecoveredTo.Local().Format("2006-01-02 15:04:05")
		}
		t.row(passFail(d.Passed), d.CreatedAt.Local().Format("2006-01-02 15:04"), d.Result.BackupLabel, recovered,
			(time.Duration(d.Result.DurationSeconds) * time.Second).String(), fmt.Sprint(len(d.Result.Databases)))
	}
	t.flush()
	return nil
}

func tasksList(ctx context.Context, c *client.Client, args []string) error {
	fs := flag.NewFlagSet("tasks", flag.ContinueOnError)
	status := fs.String("status", "", "only tasks in this status (queued, running, succeeded, failed, lost, cancelled)")
	typ := fs.String("type", "", "only tasks of this type (inspect, adopt, check, backup, drill (the restore test), restore_point, restart)")
	limit := fs.Int("limit", 30, "how many tasks to show")
	acceptJSON(fs)
	var positional []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return flagError(err)
		}
		if args = fs.Args(); len(args) > 0 {
			positional, args = append(positional, args[0]), args[1:]
		}
	}
	if len(positional) > 1 {
		return newUsageError("expected at most one database name")
	}
	q := client.TaskQuery{Status: *status, Type: *typ, Limit: *limit}
	if len(positional) == 1 {
		q.Database = positional[0]
	}
	tasks, err := c.AllTasks(ctx, q)
	if err != nil {
		return err
	}
	if jsonMode {
		return printJSON(orEmpty(tasks))
	}
	t := newTable("ID", "DATABASE", "TYPE", "STATUS", "CREATED", "DURATION", "ERROR")
	for _, task := range tasks {
		dur := "-"
		if task.StartedAt != nil && task.FinishedAt != nil {
			dur = task.FinishedAt.Sub(*task.StartedAt).Round(time.Second).String()
		}
		kind := task.Type
		if task.Scheduled {
			kind += " (scheduled)"
		}
		t.row(task.ID, orDash(task.DatabaseName), kind, task.Status, task.CreatedAt.Local().Format("2006-01-02 15:04"), dur,
			firstLine(task.Error, 60))
	}
	t.flush()
	return nil
}

func auditList(ctx context.Context, c *client.Client, args []string) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	limit := fs.Int("limit", 50, "how many events to show")
	if _, err := parse(fs, args, false); err != nil {
		return err
	}
	events, err := c.AuditEvents(ctx, *limit)
	if err != nil {
		return err
	}
	if jsonMode {
		return printJSON(orEmpty(events))
	}
	t := newTable("WHEN", "ACTOR", "ACTION", "TARGET", "DETAIL")
	for _, e := range events {
		t.row(e.At.Local().Format("2006-01-02 15:04:05"), e.Actor, e.Action, orDash(e.Target), firstLine(string(e.Detail), 80))
	}
	t.flush()
	return nil
}

func setCmd(ctx context.Context, c *client.Client, args []string) error {
	fs := flag.NewFlagSet("set", flag.ContinueOnError)
	retention := fs.Int("retention-full", 0, "full backups to keep (1-52)")
	full := fs.String("full-schedule", "", "cron for full backups, UTC (e.g. \"0 1 * * 0\")")
	diff := fs.String("diff-schedule", "", "cron for differential backups, UTC; \"\" disables them")
	proof := fs.String("proof-schedule", "", "cron for the restore test, UTC")
	name, err := dbArg(ctx, c, fs, args)
	if err != nil {
		return err
	}
	var req protocol.UpdateDatabaseRequest
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "retention-full":
			req.RetentionFull = retention
		case "full-schedule":
			req.ScheduleFull = full
		case "diff-schedule":
			req.ScheduleDiff = diff
		case "proof-schedule":
			req.ScheduleDrill = proof
		}
	})
	if req == (protocol.UpdateDatabaseRequest{}) {
		return errors.New("nothing to change: pass --retention-full, --full-schedule, --diff-schedule or --proof-schedule")
	}
	d, err := c.UpdateDatabase(ctx, name, req)
	if err != nil {
		return err
	}
	if jsonMode {
		return printJSON(d)
	}
	diffText := d.ScheduleDiff
	if diffText == "" {
		diffText = "off"
	}
	fmt.Printf("%s: keep %d full backups; full %q, diff %q, restore test %q (UTC)\n",
		d.Name, d.RetentionFull, d.ScheduleFull, diffText, d.ScheduleDrill)
	return nil
}

func removeCmd(ctx context.Context, c *client.Client, args []string) error {
	fs := flag.NewFlagSet("remove", flag.ContinueOnError)
	keep := fs.Bool("keep-archiving", false, "remove an adopted database; its host keeps archiving WAL to the repository")
	yes := fs.Bool("yes", false, "don't ask for confirmation")
	name, err := parse(fs, args, true)
	if err != nil {
		return err
	}
	d, err := c.Database(ctx, name)
	if err != nil {
		return err
	}
	if !*yes {
		fmt.Printf("Rowsafe will stop backing up, testing restores and monitoring %s on %s. Nothing on the server is changed.\n", d.Name, d.Hostname)
		if *keep {
			fmt.Println("PostgreSQL keeps archiving WAL to the repository. To turn that off, follow the Rollback")
			fmt.Println("section of https://rowsafe.sh/docs/guides/adopt#rollback")
		}
		if err := confirmChange(false, "Remove "+d.Name+"?"); err != nil {
			return err
		}
	}
	if err := c.DeleteDatabase(ctx, name, *keep); err != nil {
		var ae *client.APIError
		if errors.As(err, &ae) && ae.Status == http.StatusConflict && strings.Contains(ae.Msg, "keep_archiving") {
			return fmt.Errorf("%w\n\nRe-run with --keep-archiving to remove it and leave archiving on", err)
		}
		return err
	}
	fmt.Printf("Removed %s. Its backup history stays in the repository.\n", d.Name)
	return nil
}

func hostsRemove(ctx context.Context, c *client.Client, args []string) error {
	fs := flag.NewFlagSet("hosts remove", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "don't ask for confirmation")
	pos, err := parseN(fs, args, "HOST")
	if err != nil {
		return err
	}
	if !*yes {
		fmt.Printf("This revokes the agent on %s; it stops working until the host is enrolled again.\n", pos[0])
		fmt.Println("WAL archiving on the host is not affected. Uninstall the agent afterwards (https://rowsafe.sh/docs/guides/agent-updates#uninstall).")
		if err := confirmChange(false, "Remove host "+pos[0]+"?"); err != nil {
			return err
		}
	}
	if err := c.DeleteHost(ctx, pos[0]); err != nil {
		return err
	}
	fmt.Println("Removed", pos[0])
	return nil
}

func taskShow(ctx context.Context, c *client.Client, args []string) error {
	fs := flag.NewFlagSet("task", flag.ContinueOnError)
	pos, err := parseN(fs, args, "ID")
	if err != nil {
		return err
	}
	t, err := c.Task(ctx, pos[0])
	if err != nil {
		return err
	}
	if jsonMode {
		return printJSON(t)
	}
	printTask(t)
	return nil
}

func waitAndReport(ctx context.Context, c *client.Client, taskID, dbName string) error {
	last, shownID := "", false
	t, err := waitTask(ctx, c, taskID, func(t protocol.TaskView) {
		if t.Status != last {
			last = t.Status
			if t.Status == protocol.StatusQueued {
				fmt.Fprintf(os.Stderr, "Waiting for the agent to pick up the %s (task %s)...\n", taskName(t.Type), t.ID)
				shownID = true
			} else if t.Status == protocol.StatusRunning {
				if !shownID {
					fmt.Fprintf(os.Stderr, "Running (task %s)...\n", t.ID)
				} else {
					fmt.Fprintf(os.Stderr, "Running...\n")
				}
				shownID = true
			}
		}
	})
	if err != nil {
		return err
	}
	if !shownID {
		// Done before any progress line: scripts still find the task's ID.
		fmt.Fprintf(os.Stderr, "(task %s)\n", t.ID)
	}
	if jsonMode {
		// The task as it ended; a task that didn't succeed exits 1.
		if err := printJSON(t); err != nil {
			return err
		}
		if t.Status != protocol.StatusSucceeded {
			return exitError(1)
		}
		return nil
	}
	// The task's ID went to stderr while waiting: lead with what it did.
	printed := printTaskResult(t)
	ok := t.Status == protocol.StatusSucceeded
	if !printed && (!ok || t.Type != protocol.TaskCheck) {
		what := taskName(t.Type)
		fmt.Printf("%s%s %s (task %s).\n", strings.ToUpper(what[:1]), what[1:], doneText(t.Status), t.ID)
	}
	printTaskTrouble(t)
	if !ok {
		return exitError(1)
	}
	switch t.Type {
	case protocol.TaskAdopt:
		var res protocol.AdoptResult
		if json.Unmarshal(t.Result, &res) == nil {
			switch {
			case !res.Applied:
				fmt.Printf("\nNext: rowsafe apply %s\n", dbName)
			case res.RestartRequired && onServer && inSidecar():
				fmt.Printf("\nNext: PostgreSQL needs a quick restart for backups to start. Restart its container when it suits you:\n"+
					"  docker compose restart postgres (your PostgreSQL service)\n"+
					"Rowsafe notices the restart by itself and finishes; rowsafe verify %s checks right away.\n", dbName)
			case res.RestartRequired && onServer:
				fmt.Printf("\nNext: PostgreSQL needs a quick restart for backups to start. Restart it when it suits you:\n"+
					"  sudo rowsafe restart %s (asks first), or sudo systemctl restart postgresql\n"+
					"Rowsafe notices the restart by itself and finishes; sudo rowsafe verify %s checks right away.\n", dbName, dbName)
			case res.RestartRequired:
				fmt.Printf("\nNext: PostgreSQL needs a quick restart for backups to start. Restart it when it suits you:\n"+
					"  `rowsafe restart %s`, Restart PostgreSQL in the dashboard, or on the server: sudo systemctl restart postgresql\n"+
					"Rowsafe notices the restart by itself and finishes; `rowsafe verify %s` checks right away.\n", dbName, dbName)
			default:
				fmt.Printf("\nVerification queued automatically. Follow it with `rowsafe tasks %s`.\n", dbName)
			}
		}
	case protocol.TaskCheck:
		fmt.Printf("WAL archiving works on %s. Its first full backup is queued.\n", dbName)
		fmt.Printf("\nNext: rowsafe tasks %s   (follow it)\n", dbName)
	case protocol.TaskRestorePoint:
		var r protocol.RestorePointResult
		label := "LABEL"
		if json.Unmarshal(t.Result, &r) == nil && r.Name != "" {
			label = r.Name
		}
		fmt.Printf("\nTo go back to it: rowsafe rewind copy %s --mark %s (a copy next to production), or Rewind in the dashboard\n", dbName, label)
	}
	return nil
}

// doneText is a finished task's status in words.
func doneText(status string) string {
	switch status {
	case protocol.StatusSucceeded:
		return "done"
	case protocol.StatusLost:
		return "LOST (the agent stopped answering)"
	}
	return strings.ToUpper(status)
}

// stdin is where confirm reads the answer; tests replace it.
var stdin io.Reader = os.Stdin

// taskName is a task type in words.
func taskName(typ string) string {
	switch typ {
	case protocol.TaskAdopt:
		return "setup"
	case protocol.TaskDrill:
		return "restore test"
	case protocol.TaskRestorePoint:
		return "restore point"
	case protocol.TaskCheck:
		return "WAL check"
	case protocol.TaskRestart:
		return "restart"
	case protocol.TaskMaintenance:
		return "fix"
	case protocol.TaskIndexAdvisor:
		return "index check"
	case protocol.TaskSettings:
		return "settings change"
	case protocol.TaskSecurityScan:
		return "security check"
	case protocol.TaskSecurityFix:
		return "security fix"
	case protocol.TaskSecurityUpdates:
		return "security updates"
	case protocol.TaskReboot:
		return "reboot"
	case protocol.TaskRewindCopy, protocol.TaskRewindDrop, protocol.TaskRewindCompare, protocol.TaskRewindRows,
		protocol.TaskRewindInPlace, protocol.TaskRewindUndo, protocol.TaskRewindCleanup:
		return rewindTaskName(typ)
	}
	return typ
}

// confirm asks a yes/no question on stderr, so --json output on stdout
// stays JSON. Without a terminal it never waits for an answer: it says how
// to confirm (--yes) and answers no. New code uses confirmChange.
func confirm(prompt string) bool {
	if !stdinIsTerminal() {
		fmt.Fprintln(os.Stderr, "No terminal to ask on: pass --yes to confirm.")
		return false
	}
	fmt.Fprintf(os.Stderr, "%s [y/N] ", prompt)
	line := strings.TrimSpace(readLine())
	return strings.EqualFold(line, "y") || strings.EqualFold(line, "yes")
}

func marksCmd(ctx context.Context, c *client.Client, args []string) error {
	name, err := dbArg(ctx, c, flag.NewFlagSet("marks", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	points, err := c.RestorePoints(ctx, name)
	if err != nil {
		return err
	}
	if jsonMode {
		return printJSON(orEmpty(points))
	}
	if len(points) == 0 {
		fmt.Printf("No Marks on %s yet. Make one: rowsafe mark %s LABEL\n", name, name)
		return nil
	}
	t := newTable("NAME", "STATUS", "CREATED", "RESTORE FROM BACKUP", "LSN", "BY")
	for _, p := range points {
		created := "-"
		if p.CreatedAt != nil {
			created = p.CreatedAt.Local().Format("2006-01-02 15:04:05")
		}
		t.row(p.Name, p.Status, created, orDash(p.RestoreFromBackup), orDash(p.LSN), p.CreatedBy)
	}
	t.flush()
	return nil
}
