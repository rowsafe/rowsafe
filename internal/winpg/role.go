package winpg

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // PostgreSQL's md5 password verifier
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/rowsafe/rowsafe/protocol"
)

// The agent's own PostgreSQL role on Windows, set up by the installer as
// the PostgreSQL superuser (whose password the person types on this
// server; it is used for these steps only, never stored or sent): a LOGIN
// role with SUPERUSER and REPLICATION, with a random password the agent
// keeps in its secret store. pg_hba.conf gets two lines for it from
// 127.0.0.1 when no rule lets it in yet.
//
// Why superuser: it is what the agent has on Linux (it signs in as the
// postgres role over the socket), and what the features Windows offers
// need on every supported version (13-18). REPLICATION alone covers the
// WAL stream and base backups, but turning backups on (ALTER SYSTEM and a
// reload; GRANT ALTER SYSTEM ON PARAMETER exists only from 15), Marks
// (pg_create_restore_point), Apply fix (VACUUM and dropping indexes in
// tables other roles own: pg_maintain exists only from 17; ending
// sessions of superusers), Databases & users (roles and owners in every
// database), the security checks (pg_hba_file_rules) and Proof's checks
// inside the restored copy all need it or a per-version patchwork of
// grants that would still leave features broken. The password never
// leaves this server and is only usable from it when the installer's
// 127.0.0.1 lines are what lets it in.

// RoleName is the agent's role.
const RoleName = "rowsafe"

// Loopback is where the agent signs in from.
const Loopback = "127.0.0.1"

// RoleState is the agent's role as PostgreSQL has it.
type RoleState struct {
	Exists, Login, Superuser, Replication bool
}

// HBARule is one line of pg_hba_file_rules.
type HBARule struct {
	Line     int
	Type     string
	Database []string
	User     []string
	Address  string
	Netmask  string
	Method   string
	Error    string
}

// RolePlan is what setting up the role changes.
type RolePlan struct {
	Role      RoleState
	HBAFile   string
	Method    string   // scram-sha-256, or md5 when password_encryption is md5
	AddHBA    []string // lines to put at the top of pg_hba.conf ("" none)
	NeedsRepl bool     // no pg_hba rule lets the role stream WAL from 127.0.0.1
	NeedsConn bool     // nor sign in
}

// Changes are the plan in plain words, one per change.
func (p RolePlan) Changes() []string {
	var out []string
	switch {
	case !p.Role.Exists:
		out = append(out, "create the PostgreSQL role "+RoleName+" (LOGIN SUPERUSER REPLICATION) with a random password Rowsafe keeps on this server")
	default:
		out = append(out, "give the PostgreSQL role "+RoleName+" LOGIN SUPERUSER REPLICATION and a new random password Rowsafe keeps on this server")
	}
	if len(p.AddHBA) > 0 {
		out = append(out, fmt.Sprintf("add %d lines at the top of %s so it can sign in from this server only (127.0.0.1), keep a copy of the file, and reload PostgreSQL's settings (no restart)", len(p.AddHBA), p.HBAFile))
	}
	return out
}

// loopbackConfig is 127.0.0.1 on port, TLS if the server offers it, else
// plain, and no other host or port (pgx.ParseConfig("") alone would add
// localhost:5432 as a fallback).
func loopbackConfig(port int) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig(fmt.Sprintf("host=%s port=%d sslmode=prefer dbname=postgres", Loopback, port))
	if err != nil {
		return nil, err
	}
	return cfg, nil
}

// Superuser connects as the PostgreSQL superuser over 127.0.0.1.
func Superuser(ctx context.Context, port int, user, password string) (*pgx.Conn, error) {
	cfg, err := loopbackConfig(port)
	if err != nil {
		return nil, err
	}
	cfg.User, cfg.Password = user, password
	cfg.ConnectTimeout = 15 * time.Second
	cfg.RuntimeParams["application_name"] = "rowsafe-installer"
	return pgx.ConnectConfig(ctx, cfg)
}

// PlanRole reads what the agent's role needs.
func PlanRole(ctx context.Context, conn *pgx.Conn) (RolePlan, error) {
	var p RolePlan
	err := conn.QueryRow(ctx, `SELECT rolcanlogin, rolsuper, rolreplication FROM pg_roles WHERE rolname = $1`, RoleName).
		Scan(&p.Role.Login, &p.Role.Superuser, &p.Role.Replication)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return p, err
	default:
		p.Role.Exists = true
	}
	var enc string
	if err := conn.QueryRow(ctx, `SELECT current_setting('hba_file'), current_setting('password_encryption')`).Scan(&p.HBAFile, &enc); err != nil {
		return p, err
	}
	p.Method = "scram-sha-256"
	if enc == "md5" {
		p.Method = "md5"
	}
	rows, err := conn.Query(ctx, `SELECT line_number, type, coalesce(database, '{}'), coalesce(user_name, '{}'),
		coalesce(address, ''), coalesce(netmask, ''), coalesce(auth_method, ''), coalesce(error, '')
		FROM pg_hba_file_rules ORDER BY line_number`)
	if err != nil {
		return p, err
	}
	var rules []HBARule
	for rows.Next() {
		var r HBARule
		var line *int32
		if err := rows.Scan(&line, &r.Type, &r.Database, &r.User, &r.Address, &r.Netmask, &r.Method, &r.Error); err != nil {
			rows.Close()
			return p, err
		}
		if line != nil {
			r.Line = int(*line)
		}
		rules = append(rules, r)
	}
	if err := rows.Err(); err != nil {
		return p, err
	}
	// EDB's installer (initdb's own pg_hba.conf, scram-sha-256) already has
	// "host all all 127.0.0.1/32" and "host replication all 127.0.0.1/32":
	// with it nothing is added (checked on GitHub's windows-2025 runner,
	// PostgreSQL 17, scripts/test-windows.ps1). The lines matter where
	// someone narrowed pg_hba.conf (the replication lines removed, or rules
	// for named roles only), and are added only then: a rule that already
	// lets the role in is never duplicated, and one that rejects it first
	// wins over lines added below it, so they go at the top.
	p.NeedsConn = !LetsIn(rules, "postgres")
	p.NeedsRepl = !LetsIn(rules, "replication")
	p.AddHBA = HBALines(p.NeedsRepl, p.NeedsConn, p.Method)
	return p, nil
}

// passwordMethods let the agent in with its password.
var passwordMethods = []string{"scram-sha-256", "md5", "password", "trust"}

// LetsIn reports whether the first pg_hba rule that matches a TCP
// connection of the agent's role from 127.0.0.1 to database ("replication"
// for a replication connection) lets it in with a password. A hostssl or
// hostnossl rule counts as matching (the agent may or may not use TLS), so
// a reject behind one is found too.
func LetsIn(rules []HBARule, database string) bool {
	for _, r := range rules {
		if r.Error != "" || !strings.HasPrefix(r.Type, "host") {
			continue
		}
		if !matchesAddress(r.Address, r.Netmask) || !matchesDatabase(r.Database, database) || !matchesUser(r.User) {
			continue
		}
		return slices.Contains(passwordMethods, r.Method)
	}
	return false
}

func matchesDatabase(dbs []string, database string) bool {
	for _, d := range dbs {
		switch {
		case d == database:
			return true
		case d == "all" && database != "replication":
			return true
		case d == "sameuser" && database == RoleName:
			return true
		}
	}
	return false
}

func matchesUser(users []string) bool {
	for _, u := range users {
		if u == "all" || u == RoleName {
			return true
		}
		// +group: the role isn't a member of any group yet.
	}
	return false
}

func matchesAddress(addr, mask string) bool {
	switch addr {
	case "all", "samehost", "samenet":
		return true
	case "":
		return false
	}
	ip := net.ParseIP(addr)
	if ip == nil {
		return addr == "localhost" // a host name rule; localhost resolves to 127.0.0.1
	}
	m := net.ParseIP(mask)
	if m == nil {
		return ip.Equal(net.ParseIP(Loopback))
	}
	if v4 := m.To4(); v4 != nil {
		n := net.IPNet{IP: ip.To4(), Mask: net.IPMask(v4)}
		return ip.To4() != nil && n.Contains(net.ParseIP(Loopback))
	}
	return false
}

// HBALines are the lines that let the agent in from 127.0.0.1.
func HBALines(repl, conn bool, method string) []string {
	if !repl && !conn {
		return nil
	}
	out := []string{"# Rowsafe: its agent signs in from this server only (rowsafe-agent.exe postgres role)."}
	if repl {
		out = append(out, fmt.Sprintf("host    replication     %s         %s/32            %s", RoleName, Loopback, method))
	}
	if conn {
		out = append(out, fmt.Sprintf("host    all             %s         %s/32            %s", RoleName, Loopback, method))
	}
	return out
}

// WithHBALines puts lines at the top of pg_hba.conf's content, with the
// file's own line endings.
func WithHBALines(content []byte, lines []string) []byte {
	if len(lines) == 0 {
		return content
	}
	nl := "\n"
	if bytes.Contains(content, []byte("\r\n")) {
		nl = "\r\n"
	}
	return append([]byte(strings.Join(lines, nl)+nl+nl), content...)
}

// NewPassword is a random password for the agent's role (43 characters of
// A-Z, a-z, 0-9, - and _).
func NewPassword() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// ApplyRole creates (or updates) the role with password and changes
// pg_hba.conf as planned (a copy of it first; put back when PostgreSQL
// can't read the new one). logf reports each step.
func ApplyRole(ctx context.Context, conn *pgx.Conn, p RolePlan, password string, logf func(string, ...any)) error {
	verb := "ALTER"
	if !p.Role.Exists {
		verb = "CREATE"
	}
	// The password goes as its verifier (SCRAM, or md5 where
	// password_encryption is md5), so not even PostgreSQL's log (with
	// log_statement = ddl) shows it. The statement is made by PostgreSQL
	// itself (format with %I and %L) from parameters: no SQL is built from
	// strings here.
	verifier, err := Verifier(p.Method, password)
	if err != nil {
		return err
	}
	var stmt string
	if err := conn.QueryRow(ctx, `SELECT format('`+verb+` ROLE %I WITH LOGIN SUPERUSER REPLICATION PASSWORD %L', $1::text, $2::text)`,
		RoleName, verifier).Scan(&stmt); err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, stmt, pgx.QueryExecModeSimpleProtocol); err != nil {
		return fmt.Errorf("setting up the role %s: %w", RoleName, err)
	}
	logf("role %s ready", RoleName)
	if len(p.AddHBA) == 0 {
		return nil
	}
	orig, err := os.ReadFile(p.HBAFile)
	if err != nil {
		return fmt.Errorf("reading %s: %w", p.HBAFile, err)
	}
	backup := p.HBAFile + ".rowsafe-" + time.Now().UTC().Format("20060102-150405") + ".bak"
	if err := os.WriteFile(backup, orig, 0o600); err != nil {
		return fmt.Errorf("keeping a copy of %s: %w", p.HBAFile, err)
	}
	logf("kept a copy of pg_hba.conf: %s", backup)
	// Written in place, so the file keeps its own access list.
	if err := writeInPlace(p.HBAFile, WithHBALines(orig, p.AddHBA)); err != nil {
		return fmt.Errorf("writing %s: %w", p.HBAFile, err)
	}
	restore := func(why error) error {
		if err := writeInPlace(p.HBAFile, orig); err != nil {
			return fmt.Errorf("%w; putting %s back failed too (%v): copy %s over it", why, p.HBAFile, err, backup)
		}
		_, _ = conn.Exec(ctx, `SELECT pg_reload_conf()`)
		return fmt.Errorf("%w; %s was put back as it was", why, p.HBAFile)
	}
	var bad string
	if err := conn.QueryRow(ctx, `SELECT coalesce(string_agg(line_number || ': ' || error, '; '), '') FROM pg_hba_file_rules WHERE error IS NOT NULL`).Scan(&bad); err != nil {
		return restore(err)
	}
	if bad != "" {
		return restore(fmt.Errorf("PostgreSQL can't read the new pg_hba.conf (%s)", bad))
	}
	if _, err := conn.Exec(ctx, `SELECT pg_reload_conf()`); err != nil {
		return restore(err)
	}
	logf("added %d lines to %s and reloaded PostgreSQL's settings", len(p.AddHBA), p.HBAFile)
	return nil
}

func writeInPlace(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// CheckRole signs in as the agent's role, normally and for replication,
// the way the agent will.
func CheckRole(ctx context.Context, port int, password string) error {
	var last error
	for i := range 10 { // pg_reload_conf is asynchronous: give it a moment
		if i > 0 {
			time.Sleep(500 * time.Millisecond)
		}
		if last = checkOnce(ctx, port, password); last == nil {
			return nil
		}
	}
	return last
}

func checkOnce(ctx context.Context, port int, password string) error {
	cfg, err := loopbackConfig(port)
	if err != nil {
		return err
	}
	cfg.User, cfg.Password = RoleName, password
	cfg.ConnectTimeout = 10 * time.Second
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return fmt.Errorf("signing in as %s: %w", RoleName, err)
	}
	c.Close(ctx)
	rc := cfg.Config.Copy()
	rc.RuntimeParams["replication"] = "database"
	pc, err := pgconn.ConnectConfig(ctx, rc)
	if err != nil {
		return fmt.Errorf("a replication connection as %s: %w", RoleName, err)
	}
	return pc.Close(ctx)
}

// Verifier is what PostgreSQL stores for password: a SCRAM-SHA-256
// verifier (RFC 5803, 4096 iterations, as PostgreSQL makes them), or the
// md5 one ("md5" + md5(password + role)) for method md5.
func Verifier(method, password string) (string, error) {
	if method == "md5" {
		sum := md5.Sum([]byte(password + RoleName)) //nolint:gosec // PostgreSQL's md5 verifier format
		return "md5" + hex.EncodeToString(sum[:]), nil
	}
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", err
	}
	return scramVerifier(password, salt[:], 4096)
}

func scramVerifier(password string, salt []byte, iter int) (string, error) {
	salted, err := pbkdf2.Key(sha256.New, password, salt, iter, 32)
	if err != nil {
		return "", err
	}
	mac := func(key []byte, msg string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(msg))
		return h.Sum(nil)
	}
	clientKey := mac(salted, "Client Key")
	stored := sha256.Sum256(clientKey)
	serverKey := mac(salted, "Server Key")
	b64 := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iter, b64(salt), b64(stored[:]), b64(serverKey)), nil
}

// ---- removing it (the installer's -Uninstall)

// hbaMarker starts the lines HBALines adds.
const hbaMarker = "# Rowsafe: its agent signs in from this server only"

// WithoutHBALines removes the lines HBALines added (the marker line, the
// rowsafe lines right after it, and the blank line that followed).
func WithoutHBALines(content []byte) ([]byte, bool) {
	nl := "\n"
	if bytes.Contains(content, []byte("\r\n")) {
		nl = "\r\n"
	}
	lines := strings.Split(string(content), nl)
	var out []string
	removed := false
	for i := 0; i < len(lines); i++ {
		if !strings.HasPrefix(lines[i], hbaMarker) {
			out = append(out, lines[i])
			continue
		}
		removed = true
		for i+1 < len(lines) && isAgentHBALine(lines[i+1]) {
			i++
		}
		if i+1 < len(lines) && strings.TrimSpace(lines[i+1]) == "" {
			i++
		}
	}
	return []byte(strings.Join(out, nl)), removed
}

func isAgentHBALine(l string) bool {
	f := strings.Fields(l)
	return len(f) == 5 && f[0] == "host" && (f[1] == "replication" || f[1] == "all") && f[2] == RoleName && f[3] == Loopback+"/32"
}

// RemovePlan is what removing the agent's role changes.
type RemovePlan struct {
	Slot     bool   // the replication slot rowsafe exists (it keeps WAL until dropped)
	Role     bool   // the role exists
	HBAFile  string // pg_hba.conf
	HBALines bool   // it has the installer's lines
}

// Changes are the plan in plain words.
func (p RemovePlan) Changes() []string {
	var out []string
	if p.Slot {
		out = append(out, "drop the replication slot "+DefaultSlotName+" (PostgreSQL stops keeping WAL for Rowsafe)")
	}
	if p.HBALines {
		out = append(out, "remove Rowsafe's lines from "+p.HBAFile+" (a copy first) and reload PostgreSQL's settings")
	}
	if p.Role {
		out = append(out, "drop the PostgreSQL role "+RoleName)
	}
	return out
}

// DefaultSlotName is the replication slot Rowsafe's backups stream from.
const DefaultSlotName = protocol.PGStreamSlot

// PlanRemove reads what removing the role would change.
func PlanRemove(ctx context.Context, conn *pgx.Conn) (RemovePlan, error) {
	var p RemovePlan
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_replication_slots WHERE slot_name = $1),
		EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $2), current_setting('hba_file')`, DefaultSlotName, RoleName).
		Scan(&p.Slot, &p.Role, &p.HBAFile); err != nil {
		return p, err
	}
	if data, err := os.ReadFile(p.HBAFile); err == nil {
		_, p.HBALines = WithoutHBALines(data)
	}
	return p, nil
}

// ApplyRemove drops the slot, the pg_hba lines and the role.
func ApplyRemove(ctx context.Context, conn *pgx.Conn, p RemovePlan, logf func(string, ...any)) error {
	if p.Slot {
		if _, err := conn.Exec(ctx, `SELECT pg_drop_replication_slot($1)`, DefaultSlotName); err != nil {
			return fmt.Errorf("dropping the replication slot %s (stop the Rowsafe agent first): %w", DefaultSlotName, err)
		}
		logf("dropped the replication slot %s", DefaultSlotName)
	}
	if p.HBALines {
		orig, err := os.ReadFile(p.HBAFile)
		if err != nil {
			return err
		}
		backup := p.HBAFile + ".rowsafe-" + time.Now().UTC().Format("20060102-150405") + ".bak"
		if err := os.WriteFile(backup, orig, 0o600); err != nil {
			return fmt.Errorf("keeping a copy of %s: %w", p.HBAFile, err)
		}
		without, _ := WithoutHBALines(orig)
		if err := writeInPlace(p.HBAFile, without); err != nil {
			return err
		}
		if _, err := conn.Exec(ctx, `SELECT pg_reload_conf()`); err != nil {
			return err
		}
		logf("removed Rowsafe's lines from %s (copy: %s)", p.HBAFile, backup)
	}
	if p.Role {
		var stmt string
		if err := conn.QueryRow(ctx, `SELECT format('DROP ROLE %I', $1::text)`, RoleName).Scan(&stmt); err != nil {
			return err
		}
		if _, err := conn.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("dropping the role %s (it may own databases or objects: give them another owner first): %w", RoleName, err)
		}
		logf("dropped the role %s", RoleName)
	}
	return nil
}
