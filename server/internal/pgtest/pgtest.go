// Package pgtest lets database tests run on PostgreSQL instead of SQLite.
package pgtest

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// DSNEnv names the PostgreSQL server for the tests, as a postgres:// URL of a
// user that may create databases.
const DSNEnv = "WAF_TEST_PGSQL_DSN"

// Enabled reports whether the tests run on PostgreSQL.
func Enabled() bool {
	return strings.TrimSpace(os.Getenv(DSNEnv)) != ""
}

// Store returns the driver and the DSN for a test's store: an empty
// PostgreSQL database that is dropped after the test, or SQLite, which needs
// no DSN, when DSNEnv is not set.
func Store(t testing.TB) (driver, dsn string) {
	t.Helper()
	if !Enabled() {
		return "sqlite", ""
	}
	base := strings.TrimSpace(os.Getenv(DSNEnv))
	target, err := url.Parse(base)
	if err != nil {
		t.Fatalf("%s: %v", DSNEnv, err)
	}
	name := fmt.Sprintf("tukuyomi_test_%d", time.Now().UnixNano())
	exec(t, base, "CREATE DATABASE "+name)
	t.Cleanup(func() { exec(t, base, "DROP DATABASE "+name+" WITH (FORCE)") })
	target.Path = "/" + name
	return "pgsql", target.String()
}

func exec(t testing.TB, dsn, statement string) {
	t.Helper()
	// The handler package, which opens the store, registers the driver.
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(statement); err != nil {
		t.Fatalf("%s: %v", statement, err)
	}
}
