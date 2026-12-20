// Package pglocal builds pgx configurations for a PostgreSQL server on this
// machine: a socket folder (or, on Windows, a loopback address) and a port.
package pglocal

import "github.com/jackc/pgx/v5"

// Config is a configuration for the server at host and port, signing in as
// user to dbname. libpq's environment fills in the rest (the password), but
// none of its fallback hosts: pgx.ParseConfig("") on Windows (and on Linux
// when no default socket folder exists) adds "localhost:5432" as a
// fallback, and a connection that fails for any other reason than the
// password (a scratch cluster still starting up, say) would then reach
// production instead. No TLS: a socket or loopback connection doesn't
// need it.
func Config(host string, port int, user, dbname string) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		return nil, err
	}
	Pin(cfg, host, port)
	cfg.User, cfg.Database = user, dbname
	return cfg, nil
}

// Pin points cfg at host and port only.
func Pin(cfg *pgx.ConnConfig, host string, port int) {
	cfg.Host, cfg.Port = host, uint16(port)
	cfg.TLSConfig, cfg.Fallbacks = nil, nil
}
