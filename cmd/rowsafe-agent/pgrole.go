package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/term"

	"github.com/rowsafe/rowsafe/internal/agent"
	"github.com/rowsafe/rowsafe/internal/secretstore"
	"github.com/rowsafe/rowsafe/internal/winpg"
)

// postgresRole is `rowsafe-agent postgres role` (the Windows installer).
func postgresRole(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("postgres role", flag.ContinueOnError)
	port := fs.Int("port", 5432, "PostgreSQL's port (on 127.0.0.1)")
	user := fs.String("user", "postgres", "PostgreSQL's superuser")
	planOnly := fs.Bool("plan", false, "only show what would change")
	remove := fs.Bool("remove", false, "remove the role, its pg_hba lines and Rowsafe's replication slot instead")
	yes := fs.Bool("yes", false, "make the changes without asking")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *port <= 0 || *port > 65535 {
		fmt.Fprint(os.Stderr, postgresUsage)
		return 2
	}
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprintf(os.Stderr, "Password of PostgreSQL's %s on port %d (used for this step only; not stored, not sent anywhere): ", *user, *port)
	}
	superPW := readSecretLine()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	conn, err := winpg.Superuser(ctx, *port, *user, superPW)
	superPW = ""
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", plainPGError(err, *user, *port))
		return 1
	}
	defer conn.Close(context.WithoutCancel(ctx))
	if *remove {
		return removeRole(ctx, conn, *planOnly, *yes)
	}
	plan, err := winpg.PlanRole(ctx, conn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: reading PostgreSQL's roles and pg_hba.conf:", err)
		return 1
	}
	fmt.Println("Rowsafe will:")
	for _, c := range plan.Changes() {
		fmt.Println("  - " + c)
	}
	for _, l := range plan.AddHBA {
		fmt.Println("      " + l)
	}
	if *planOnly {
		return 0
	}
	if !*yes && !confirm(os.Stdin, os.Stdout, "Make these changes?") {
		fmt.Println("OK, nothing was changed.")
		return 3
	}
	pw, err := winpg.NewPassword()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	logf := func(f string, a ...any) { fmt.Println("  ok: " + fmt.Sprintf(f, a...)) }
	if err := winpg.ApplyRole(ctx, conn, plan, pw, logf); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if err := winpg.CheckRole(ctx, *port, pw); err != nil {
		fmt.Fprintln(os.Stderr, "error: the role is set up, but signing in with it from 127.0.0.1 failed:", err)
		return 1
	}
	logf("the agent can sign in from 127.0.0.1, and stream WAL")
	if err := secretstore.Set(agent.DefaultStateDir(), secretstore.PGPassword, []byte(pw)); err != nil {
		fmt.Fprintln(os.Stderr, "error: keeping the role's password on this server failed (run this again):", err)
		return 1
	}
	logf("its password is kept in the agent's secret store (%s)", secretstore.DescribeAccess())
	return 0
}

// removeRole is `postgres role --remove` (the Windows installer's -Uninstall).
func removeRole(ctx context.Context, conn *pgx.Conn, planOnly, yes bool) int {
	plan, err := winpg.PlanRemove(ctx, conn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	changes := plan.Changes()
	if len(changes) == 0 {
		fmt.Println("Nothing of Rowsafe's is left in this PostgreSQL.")
		return 0
	}
	fmt.Println("Rowsafe will:")
	for _, c := range changes {
		fmt.Println("  - " + c)
	}
	if planOnly {
		return 0
	}
	if !yes && !confirm(os.Stdin, os.Stdout, "Make these changes?") {
		fmt.Println("OK, nothing was changed.")
		return 3
	}
	logf := func(f string, a ...any) { fmt.Println("  ok: " + fmt.Sprintf(f, a...)) }
	if err := winpg.ApplyRemove(ctx, conn, plan, logf); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	_ = secretstore.Delete(agent.DefaultStateDir(), secretstore.PGPassword)
	return 0
}

// postgresFind is `rowsafe-agent postgres find`: the PostgreSQL servers
// installed on this Windows machine, one tab-separated line each:
// port version major service state data_dir base_dir ("-" when unknown).
func postgresFind() int {
	found, notes := winpg.Discover()
	for _, n := range notes {
		fmt.Fprintln(os.Stderr, n)
	}
	dash := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	for _, in := range found {
		fmt.Printf("%d\t%s\t%d\t%s\t%s\t%s\t%s\n", in.Port, dash(in.Version), in.Major, dash(in.ServiceID), in.State, dash(in.DataDir), dash(in.BaseDir))
	}
	return 0
}

// plainPGError says why signing in as the superuser failed.
func plainPGError(err error, user string, port int) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && (pe.Code == "28P01" || pe.Code == "28000") {
		return fmt.Sprintf("PostgreSQL refused the password of %s (or doesn't let %s in from 127.0.0.1). Try again. (PostgreSQL said: %s)", user, user, pe.Message)
	}
	if strings.Contains(err.Error(), "connect") || strings.Contains(err.Error(), "refused") {
		return fmt.Sprintf("can't reach PostgreSQL on 127.0.0.1:%d (is it running?): %v", port, err)
	}
	return err.Error()
}

// confirm asks a yes/no question (yes by default).
func confirm(in io.Reader, out io.Writer, q string) bool {
	fmt.Fprintf(out, "%s [Y/n] ", q)
	line, _ := bufio.NewReader(in).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "", "y", "yes":
		return true
	}
	return false
}
